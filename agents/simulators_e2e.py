from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class SimulatorLookups:
    category_id: Optional[Any] = None
    method_type_id: Optional[Any] = None

    # Domain-record related
    dns_service_provider_id: Optional[Any] = None
    proxy_status_id: Optional[Any] = None
    record_type_id: Optional[Any] = None

    # Landing-page-template related
    domain_record_id: Optional[Any] = None
    difficulty_type_id: Optional[Any] = None
    extension_type_id: Optional[Any] = None
    parameter_type_id: Optional[Any] = None
    path_type_id: Optional[Any] = None
    url_schema_type_id: Optional[Any] = None

    # Campaign related
    schedule_type_id: Optional[Any] = None


def unwrap_data(obj: Any) -> Any:
    if isinstance(obj, dict) and "data" in obj:
        return obj.get("data")
    return obj


def first_in_list_by_field(obj: Any, list_key: str, field: str) -> Optional[Any]:
    """
    Looks for obj['data'][list_key][0][field] based on common Keepnet form-details shapes.
    """
    data = unwrap_data(obj)
    if not isinstance(data, dict):
        return None
    lst = data.get(list_key)
    if not isinstance(lst, list) or not lst:
        return None
    first = lst[0]
    if isinstance(first, dict) and field in first:
        return first.get(field)
    return None


def deep_find_first_key(obj: Any, key_lower: str) -> Optional[Any]:
    """
    Recursively finds the first scalar value for a given key (case-insensitive).
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() == key_lower:
                if isinstance(v, (str, int, float, bool)) or v is None:
                    return v
            found = deep_find_first_key(v, key_lower)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for it in obj:
            found = deep_find_first_key(it, key_lower)
            if found is not None:
                return found
    return None


def extract_resource_id(obj: Any) -> Optional[Any]:
    """
    Best-effort: many responses wrap objects in {data:{resourceId:...}} or {data:{id:...}}.
    """
    for key in ("resourceId", "id"):
        v = deep_find_first_key(obj, key.lower())
        if v is not None:
            return v
    return None


def apply_overrides(payload: Any, overrides: Dict[str, Any]) -> Any:
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    for k, v in overrides.items():
        if v is not None:
            out[k] = v
    return out

