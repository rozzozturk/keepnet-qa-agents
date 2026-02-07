import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
STATE_CHANGING = {"post", "put", "patch", "delete"}


class OpenAPILoadError(RuntimeError):
    pass


def load_openapi(path: Optional[str] = None) -> Dict[str, Any]:
    candidates: List[str] = []
    if path:
        candidates.append(path)
    env_path = os.getenv("OPENAPI_PATH")
    if env_path:
        candidates.append(env_path)
    candidates.extend([
        "./swagger.json",
        "/Users/rozerinozturk/Downloads/swagger.json",
    ])
    for c in candidates:
        p = Path(c)
        if p.is_file():
            with p.open("r", encoding="utf-8") as f:
                return json.load(f)
    raise OpenAPILoadError(
        "OpenAPI file not found. Set OPENAPI_PATH or place swagger.json in the repo."
    )


def is_state_changing(method: str) -> bool:
    return method.lower() in STATE_CHANGING


def iter_operations(spec: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    paths = spec.get("paths", {})
    for path, path_item in paths.items():
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            yield {
                "path": path,
                "method": method.lower(),
                "operation": op,
                "path_item": path_item,
                "tags": op.get("tags", []),
            }


def requires_auth(operation: Dict[str, Any], spec: Dict[str, Any]) -> bool:
    if "security" in operation:
        return len(operation.get("security") or []) > 0
    return len(spec.get("security") or []) > 0


def _resolve_ref(spec: Dict[str, Any], ref: str) -> Dict[str, Any]:
    if not ref.startswith("#/"):
        raise OpenAPILoadError(f"Only local refs supported: {ref}")
    node: Any = spec
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def _merge_all_of(spec: Dict[str, Any], schemas: List[Dict[str, Any]]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {"type": "object", "properties": {}, "required": []}
    for s in schemas:
        rs = resolve_schema(spec, s)
        if rs.get("type"):
            merged["type"] = rs.get("type")
        for k, v in rs.get("properties", {}).items():
            merged.setdefault("properties", {})[k] = v
        merged["required"] = list(dict.fromkeys(merged.get("required", []) + rs.get("required", [])))
    return merged


def resolve_schema(spec: Dict[str, Any], schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not schema:
        return {}
    if "$ref" in schema:
        return resolve_schema(spec, _resolve_ref(spec, schema["$ref"]))
    if "allOf" in schema:
        return _merge_all_of(spec, schema["allOf"])
    if "oneOf" in schema:
        return resolve_schema(spec, schema["oneOf"][0])
    if "anyOf" in schema:
        return resolve_schema(spec, schema["anyOf"][0])
    return schema


def _schema_from_content(content: Dict[str, Any]) -> Dict[str, Any]:
    if not content:
        return {}
    if "application/json" in content:
        return content["application/json"].get("schema", {})
    # fallback to first content type
    for v in content.values():
        return v.get("schema", {})
    return {}


def minimal_value_for_schema(spec: Dict[str, Any], schema: Dict[str, Any]) -> Any:
    s = resolve_schema(spec, schema)
    if not s:
        return None
    if "enum" in s and s["enum"]:
        return s["enum"][0]
    t = s.get("type")
    if t == "string":
        fmt = s.get("format")
        if fmt == "uuid":
            return "00000000-0000-0000-0000-000000000000"
        if fmt == "date-time":
            return "1970-01-01T00:00:00Z"
        if fmt == "date":
            return "1970-01-01"
        if fmt == "email":
            return "test@example.com"
        if fmt == "uri":
            return "https://example.com"
        min_len = s.get("minLength", 1)
        return "x" * max(1, min_len)
    if t == "integer":
        return 0
    if t == "number":
        return 0.0
    if t == "boolean":
        return False
    if t == "array":
        items = s.get("items", {})
        if s.get("minItems", 0) > 0:
            return [minimal_value_for_schema(spec, items)]
        return []
    if t == "object" or ("properties" in s):
        props = s.get("properties", {})
        required = s.get("required", [])
        obj: Dict[str, Any] = {}
        for name in required:
            if name in props:
                obj[name] = minimal_value_for_schema(spec, props[name])
            else:
                obj[name] = None
        return obj
    return None


def minimal_request_body(spec: Dict[str, Any], operation: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    body = operation.get("requestBody")
    if not body:
        return None, None
    if "$ref" in body:
        body = _resolve_ref(spec, body["$ref"])
    content = body.get("content", {})
    schema = _schema_from_content(content)
    if not schema:
        return None, None
    payload = minimal_value_for_schema(spec, schema)
    if payload is None:
        return None, None
    content_type = "application/json" if "application/json" in content else next(iter(content.keys()))
    return payload, content_type


def expected_status(operation: Dict[str, Any]) -> Optional[int]:
    statuses, allow_any_2xx = expected_statuses(operation)
    if statuses:
        return sorted(statuses)[0]
    if allow_any_2xx:
        return 200
    return None


def _parse_status_list(value: Any) -> Tuple[Set[int], bool]:
    """
    Parses x-qa-* status lists. Supports:
    - ints (200)
    - strings ("200", "2XX")
    - list of the above
    Returns: (codes, allow_any_2xx)
    """
    codes: Set[int] = set()
    allow_any_2xx = False
    if value is None:
        return codes, allow_any_2xx
    items = value if isinstance(value, list) else [value]
    for it in items:
        if isinstance(it, int):
            codes.add(it)
            continue
        if not isinstance(it, str):
            continue
        s = it.strip().upper()
        if s == "2XX":
            allow_any_2xx = True
            continue
        if s.isdigit():
            codes.add(int(s))
    return codes, allow_any_2xx


def expected_statuses(operation: Dict[str, Any]) -> Tuple[Set[int], bool]:
    """
    Returns (allowed_status_codes, allow_any_2xx).
    - Uses OpenAPI responses 2xx codes.
    - Honors x-qa-allowed-statuses extension (optional).
    """
    responses = operation.get("responses", {}) or {}
    codes: Set[int] = set()
    allow_any_2xx = False

    for code in responses.keys():
        if code == "default":
            continue
        if isinstance(code, str) and code.upper().endswith("XX") and code.startswith("2"):
            allow_any_2xx = True
            continue
        if isinstance(code, str) and code.isdigit():
            code_i = int(code)
            if 200 <= code_i < 300:
                codes.add(code_i)

    ext_codes, ext_any = _parse_status_list(operation.get("x-qa-allowed-statuses"))
    codes.update(ext_codes)
    allow_any_2xx = allow_any_2xx or ext_any
    return codes, allow_any_2xx


def is_status_allowed(operation: Dict[str, Any], status: int) -> bool:
    """
    Returns True if status is allowed by spec (2xx) or x-qa-allowed-statuses.
    """
    codes, allow_any_2xx = expected_statuses(operation)
    if allow_any_2xx and 200 <= status < 300:
        return True
    return status in codes


def qa_public(operation: Dict[str, Any]) -> bool:
    """
    Optional override: treat as public even if spec security is present.
    """
    return bool(operation.get("x-qa-public") is True)


def auth_expected_statuses(operation: Dict[str, Any]) -> Tuple[Set[int], bool]:
    """
    Expected statuses for NO-TOKEN calls when auth is required.
    Default: 401 or 403.
    Override with x-qa-auth-expected (list or scalar; supports 2XX).
    """
    ext_codes, ext_any = _parse_status_list(operation.get("x-qa-auth-expected"))
    if ext_codes or ext_any:
        return ext_codes, ext_any
    return {401, 403}, False


def response_expects_json(operation: Dict[str, Any], status: int) -> bool:
    responses = operation.get("responses", {}) or {}
    key = str(status)
    if key in responses:
        content = responses[key].get("content", {}) or {}
        return "application/json" in content

    # Wildcard 2XX response
    if 200 <= status < 300:
        for k, v in responses.items():
            if isinstance(k, str) and k.upper().endswith("XX") and k.startswith("2"):
                content = v.get("content", {}) or {}
                return "application/json" in content
    return False


def collect_parameters(path_item: Dict[str, Any], operation: Dict[str, Any]) -> List[Dict[str, Any]]:
    params = []
    params.extend(path_item.get("parameters", []) or [])
    params.extend(operation.get("parameters", []) or [])
    return params


def build_params(spec: Dict[str, Any], params: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    path_params: Dict[str, Any] = {}
    query_params: Dict[str, Any] = {}
    header_params: Dict[str, Any] = {}

    # Optional seed overrides (manual, gated flows).
    # Allows injecting real IDs for data-dependent endpoints without hardcoding.
    # Priority:
    # 1) KEEPNET_SEED_PARAM_OVERRIDES='{\"resourceId\":\"...\"}' (JSON)
    # 2) KEEPNET_SEED_<PARAMNAME_UPPER>=...
    seed_overrides: Dict[str, Any] = {}
    raw_json = os.getenv("KEEPNET_SEED_PARAM_OVERRIDES", "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                seed_overrides = parsed
        except Exception:
            # Keep silent: seed overrides are optional and must never break runs.
            seed_overrides = {}

    for p in params:
        if "$ref" in p:
            p = _resolve_ref(spec, p["$ref"])
        location = p.get("in")
        name = p.get("name")
        required = p.get("required", False) or (location == "path")
        if not required or not name:
            continue

        # Seed override (string) if present
        env_key = f"KEEPNET_SEED_{name.upper()}"
        if name in seed_overrides:
            value = seed_overrides[name]
        elif os.getenv(env_key):
            value = os.getenv(env_key)
        else:
            schema = p.get("schema")
            if not schema and "content" in p:
                schema = _schema_from_content(p.get("content", {}))
            value = minimal_value_for_schema(spec, schema or {})
            if value is None:
                value = "x"

        if location == "path":
            path_params[name] = value
        elif location == "query":
            query_params[name] = value
        elif location == "header":
            header_params[name] = value
    return path_params, query_params, header_params


def format_url(base_url: str, path: str, path_params: Dict[str, Any]) -> str:
    url = base_url.rstrip("/") + path
    for k, v in path_params.items():
        url = url.replace("{" + k + "}", str(v))
    return url
