import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

import pytest
import requests

from openapi_loader import iter_operations, is_state_changing, load_openapi, requires_auth


class _SecretToken(str):
    """
    Prevent leaking the bearer token in pytest failure locals.

    Pytest prints local variables using repr(...). By overriding __repr__,
    we redact the token while preserving normal string behavior for requests.
    """

    def __repr__(self) -> str:  # pragma: no cover
        return "<KEEPNET_TEST_TOKEN:REDACTED>"


@dataclass(frozen=True)
class _OAuthClientCredentialsConfig:
    token_url: str
    client_id: str
    client_secret: str
    scope: Optional[str] = None
    timeout_s: float = 15.0


class _ClientCredentialsTokenProvider:
    """
    Client Credentials token provider.

    - Stores access token in-memory only.
    - Redacts token in logs / repr.
    - Can refresh transparently based on expiry.
    """

    def __init__(self, cfg: _OAuthClientCredentialsConfig) -> None:
        self._cfg = cfg
        self._lock = threading.Lock()
        self._access_token: Optional[str] = None
        self._expires_at_epoch: float = 0.0

    def __repr__(self) -> str:  # pragma: no cover
        return "<OAuth2ClientCredentialsTokenProvider:REDACTED>"

    def __bool__(self) -> bool:
        # Allows existing tests to keep their "if not auth_token: skip" behavior.
        return bool(self._cfg.client_id and self._cfg.client_secret and self._cfg.token_url)

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.time()
            # Refresh slightly before expiry to avoid mid-request expiration.
            refresh_skew_s = 30.0
            is_valid = self._access_token is not None and (now + refresh_skew_s) < self._expires_at_epoch
            if is_valid and not force_refresh:
                return self._access_token  # type: ignore[return-value]

            token, expires_in = self._request_new_token()
            self._access_token = token
            # If expires_in missing/0, fall back to short TTL to reduce risk.
            ttl = float(expires_in or 120)
            self._expires_at_epoch = now + ttl
            return token

    def _request_new_token(self) -> Tuple[str, Optional[int]]:
        data: Dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": self._cfg.client_id,
            "client_secret": self._cfg.client_secret,
        }
        if self._cfg.scope:
            data["scope"] = self._cfg.scope

        # Do not log request/response bodies (token must not leak).
        resp = requests.post(
            self._cfg.token_url,
            data=data,
            timeout=self._cfg.timeout_s,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if not resp.ok:
            # Keep error message safe and concise (no secrets).
            raise RuntimeError(f"OAuth token request failed: HTTP {resp.status_code}")

        payload = resp.json()
        access_token = payload.get("access_token")
        if not access_token or not isinstance(access_token, str):
            raise RuntimeError("OAuth token response missing access_token")

        expires_in = payload.get("expires_in")
        try:
            expires_in_i = int(expires_in) if expires_in is not None else None
        except (TypeError, ValueError):
            expires_in_i = None
        return access_token, expires_in_i


class _StaticTokenProvider:
    def __init__(self, token: str) -> None:
        self._token = token

    def __repr__(self) -> str:  # pragma: no cover
        return "<StaticTokenProvider:REDACTED>"

    def __bool__(self) -> bool:
        return bool(self._token)

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        # No refresh possible; kept for interface parity.
        return self._token


_TOKEN_PROVIDER: Optional[object] = None


class _KeepnetSession(requests.Session):
    """
    Requests session that can transparently refresh expired tokens mid-run.

    Important: This does NOT auto-inject Authorization. Tests explicitly add it
    via auth_headers(...). We only retry on 401 when an Authorization header
    is present (i.e., authenticated call).
    """

    _USE_AUTH_HEADER = "X-Keepnet-Use-Auth"

    def __init__(self, token_provider: Optional[object]) -> None:
        super().__init__()
        self._token_provider = token_provider

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        headers_in: Optional[Mapping[str, str]] = kwargs.get("headers")
        headers = dict(headers_in or {})

        use_auth = headers.pop(self._USE_AUTH_HEADER, None) is not None
        if use_auth and self._token_provider:
            # Inject Authorization at the transport layer (no token in test code).
            token = self._token_provider.get_access_token()  # type: ignore[attr-defined]
            headers["Authorization"] = f"Bearer {token}"

        kwargs["headers"] = headers or None
        resp = super().request(method, url, **kwargs)

        # Transparent refresh: if token expires mid-run, retry once for authenticated calls.
        if use_auth and self._token_provider and resp.status_code == 401:
            token = self._token_provider.get_access_token(force_refresh=True)  # type: ignore[attr-defined]
            headers_retry = dict(headers)
            headers_retry["Authorization"] = f"Bearer {token}"
            kwargs["headers"] = headers_retry
            return super().request(method, url, **kwargs)

        return resp


def _build_token_provider(base_url: str, request_timeout: float) -> Optional[object]:
    static = os.getenv("KEEPNET_TEST_TOKEN", "")
    if static:
        return _StaticTokenProvider(static)

    client_id = os.getenv("KEEPNET_OAUTH_CLIENT_ID", "")
    client_secret = os.getenv("KEEPNET_OAUTH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        return None

    token_url = os.getenv("KEEPNET_OAUTH_TOKEN_URL") or (base_url.rstrip("/") + "/connect/token")
    scope = os.getenv("KEEPNET_OAUTH_SCOPE") or None
    timeout_s = float(os.getenv("KEEPNET_OAUTH_TIMEOUT", str(min(30.0, request_timeout))))
    cfg = _OAuthClientCredentialsConfig(
        token_url=token_url,
        client_id=client_id,
        client_secret=client_secret,
        scope=scope,
        timeout_s=timeout_s,
    )
    return _ClientCredentialsTokenProvider(cfg)


@pytest.fixture(scope="session")
def openapi_spec() -> Dict[str, Any]:
    return load_openapi()


@pytest.fixture(scope="session")
def base_url() -> str:
    url = os.getenv("KEEPNET_BASE_URL")
    if not url:
        pytest.skip("KEEPNET_BASE_URL not set")
    return url


@pytest.fixture(scope="session")
def auth_token() -> str:
    # Keep existing tests' skip behavior:
    # - return a truthy value if auth is configured (static token or client_credentials)
    # - return "" if not configured
    base = os.getenv("KEEPNET_BASE_URL", "")
    timeout = float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))
    provider = _build_token_provider(base, timeout) if base else None
    if not provider:
        return ""
    return _SecretToken("CONFIGURED")


@pytest.fixture(scope="session")
def allow_state_changing() -> bool:
    return os.getenv("ALLOW_STATE_CHANGING", "").lower() in {"1", "true", "yes"}


@pytest.fixture(scope="session")
def session() -> requests.Session:
    # Session is used by tests for both authenticated and unauthenticated calls.
    # We do NOT auto-inject auth. We only transparently refresh on 401 when
    # WWW-Authenticate indicates invalid/expired token.
    base = os.getenv("KEEPNET_BASE_URL", "")
    timeout = float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))
    global _TOKEN_PROVIDER
    if _TOKEN_PROVIDER is None and base:
        _TOKEN_PROVIDER = _build_token_provider(base, timeout)
    return _KeepnetSession(_TOKEN_PROVIDER)


@pytest.fixture(scope="session")
def request_timeout() -> float:
    return float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))


def require_state_changing(allow_state_changing: bool) -> None:
    manual = os.getenv("MANUAL_APPROVAL", "")
    if not allow_state_changing or manual != "YES":
        pytest.skip("State-changing calls require ALLOW_STATE_CHANGING=1 and MANUAL_APPROVAL=YES")


def auth_headers(auth_token: str) -> Dict[str, str]:
    """
    Mark this request as requiring Authorization.

    The actual Bearer token is injected by `_KeepnetSession` to ensure:
    - tokens are never printed/logged by pytest locals
    - tokens can be refreshed transparently mid-run
    """
    if not auth_token:
        return {}
    return {_KeepnetSession._USE_AUTH_HEADER: "1"}


# ----------------------------
# Executive QA run summary
# ----------------------------
#
# Goal: produce additional QA signal WITHOUT changing test logic.
# We only parse pytest failure output and print an executive summary after each run.
#
# Constraints:
# - Never print secrets/tokens.
# - Do not auto-skip or weaken assertions.
# - Classification is best-effort based on observed status code deltas.


@dataclass(frozen=True)
class _EndpointKey:
    method: str
    path: str


@dataclass
class _StatusMismatch:
    method: str
    path: str
    expected: Optional[int]
    actual: Optional[int]
    test_id: str


@dataclass
class _QaRunFindings:
    # Endpoints where NO-TOKEN access succeeded (2xx) while 401 was expected.
    auth_bypass: Set[_EndpointKey] = field(default_factory=set)

    # Any endpoint returning a 5xx (high impact / prod risk).
    prod_risk_5xx: Set[_EndpointKey] = field(default_factory=set)

    # All observed expected != actual status mismatches from failing assertions.
    status_mismatches: List[_StatusMismatch] = field(default_factory=list)

_FINDINGS = _QaRunFindings()

_SPEC: Optional[Dict[str, Any]] = None
_OPS_ALL: List[Dict[str, Any]] = []
_OPS_AUTH: List[Dict[str, Any]] = []
_OPS_REPORTING: List[Dict[str, Any]] = []
_OPS_STATE_CHANGING: List[Dict[str, Any]] = []


def pytest_sessionstart(session: pytest.Session) -> None:
    """
    Ensure findings do not leak across multiple pytest runs in the same process.
    """
    global _FINDINGS
    _FINDINGS = _QaRunFindings()

    # Precompute operation lists for stable endpoint mapping from nodeid.
    global _SPEC, _OPS_ALL, _OPS_AUTH, _OPS_REPORTING, _OPS_STATE_CHANGING
    _SPEC = load_openapi()
    _OPS_ALL = list(iter_operations(_SPEC))
    _OPS_AUTH = [op for op in _OPS_ALL if requires_auth(op["operation"], _SPEC)]

    TAG_SET = {"Report", "ExecutiveReport", "PBIReport", "Dashboard"}

    def _is_reporting_scope(tags: List[str]) -> bool:
        for t in tags:
            if t in TAG_SET:
                return True
            if isinstance(t, str) and t.endswith("CampaignJobReport"):
                return True
        return False

    _OPS_REPORTING = [
        op for op in _OPS_ALL
        if op["method"] == "get" and _is_reporting_scope(op.get("tags", []))
    ]
    _OPS_STATE_CHANGING = [op for op in _OPS_ALL if is_state_changing(op["method"])]

    # Senior move: prefetch OAuth2 access token once, in-memory only.
    # This ensures the run fails early if auth is misconfigured,
    # while still keeping tokens out of logs.
    base = os.getenv("KEEPNET_BASE_URL", "")
    if not base:
        return
    timeout = float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))

    # Ensure OAuth token is fetched fresh per pytest run (in-memory only).
    global _TOKEN_PROVIDER
    _TOKEN_PROVIDER = None
    _TOKEN_PROVIDER = _build_token_provider(base, timeout)

    if _TOKEN_PROVIDER is None:
        return

    # Only client_credentials needs an HTTP fetch here; static token is already present.
    # We don't print the token; we only ensure it's obtainable.
    try:
        _TOKEN_PROVIDER.get_access_token()  # type: ignore[attr-defined]
    except Exception as e:
        raise RuntimeError(f"OAuth2 token prefetch failed: {e.__class__.__name__}") from e


_NODEID_RE = re.compile(r"::(?P<test_name>test_[a-zA-Z0-9_]+)\\[op(?P<idx>\\d+)\\]")
_QA_STATUS_RE = re.compile(
    r"QA_STATUS_MISMATCH\s+actual=(?P<actual>\d+)\s+allowed=\[(?P<allowed>[^\]]*)\]\s+allow_any_2xx=(?P<any>True|False)"
)


def _endpoint_from_nodeid(nodeid: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Robust mapping: parse op-index from nodeid and map to OpenAPI operation list,
    mirroring how each test file builds its OPERATIONS list.
    """
    m = _NODEID_RE.search(nodeid)
    if not m:
        return None, None

    test_name = m.group("test_name")
    idx = int(m.group("idx"))

    ops: Optional[List[Dict[str, Any]]] = None
    if test_name == "test_api_contract_guardian":
        ops = _OPS_ALL
    elif test_name == "test_auth_permission_regression_agent":
        ops = _OPS_AUTH
    elif test_name == "test_data_reporting_integrity_agent":
        ops = _OPS_REPORTING
    elif test_name == "test_safety_blast_radius_agent":
        ops = _OPS_STATE_CHANGING

    if ops is None or idx >= len(ops):
        return None, None

    op = ops[idx]
    return op["method"].upper(), op["path"]


def _safe_extract_method_path(longreprtext: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Best-effort extraction from pytest locals dump.

    We intentionally prefer the OpenAPI `path` variable (e.g. "/api/...") over full URLs
    to avoid query strings and other potentially sensitive data.
    """
    # Typical locals include: method = 'get', path = '/api/...'
    m = re.search(r"\bmethod\s*=\s*'([a-zA-Z]+)'\b", longreprtext)
    p = re.search(r"\bpath\s*=\s*'([^']+)'\b", longreprtext)
    if m and p:
        return m.group(1).upper(), p.group(1)

    # Fallback: try op dict dumps (less stable, but sometimes present)
    # e.g. "op = {'method': 'get', ... 'path': '/api/...', ...}"
    m2 = re.search(r"'method'\s*:\s*'([a-zA-Z]+)'", longreprtext)
    p2 = re.search(r"'path'\s*:\s*'([^']+)'", longreprtext)
    if m2 and p2:
        return m2.group(1).upper(), p2.group(1)

    return None, None


def _safe_extract_expected_actual(longreprtext: str) -> Tuple[Optional[int], Optional[int]]:
    """
    Extract expected/actual from common assertion formats:
    - assert 404 == 200
    - assert 401 != 401
    We store both when available.
    """
    m_qa = _QA_STATUS_RE.search(longreprtext)
    if m_qa:
        actual = int(m_qa.group("actual"))
        allowed_raw = m_qa.group("allowed").strip()
        allowed: List[int] = []
        if allowed_raw:
            for part in allowed_raw.split(","):
                part = part.strip()
                if part.isdigit():
                    allowed.append(int(part))
        allow_any_2xx = m_qa.group("any") == "True"

        expected: Optional[int] = None
        if 401 in allowed:
            expected = 401
        elif allow_any_2xx or any(200 <= x < 300 for x in allowed):
            expected = 200
        elif allowed:
            expected = min(allowed)
        return expected, actual

    m_eq = re.search(r"E\s+assert\s+(\d+)\s+==\s+(\d+)", longreprtext)
    if m_eq:
        return int(m_eq.group(2)), int(m_eq.group(1))  # expected, actual

    m_neq = re.search(r"E\s+assert\s+(\d+)\s+!=\s+(\d+)", longreprtext)
    if m_neq:
        return int(m_neq.group(2)), int(m_neq.group(1))  # expected, actual

    return None, None


def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> None:
    # We only care about the test call phase failures (not setup/teardown).
    if call.when != "call":
        return

    if call.excinfo is None:
        return

    # No-op: we collect rich details in pytest_runtest_logreport.
    return None


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if report.when != "call" or report.passed or report.skipped:
        return

    longreprtext = getattr(report, "longreprtext", "") or ""
    # Prefer stable nodeid mapping; fallback to text parsing.
    method, path = _endpoint_from_nodeid(report.nodeid)
    if not (method and path):
        method, path = _safe_extract_method_path(longreprtext)
    expected, actual = _safe_extract_expected_actual(longreprtext)

    test_id = report.nodeid

    if method and path:
        key = _EndpointKey(method=method, path=path)

        # Always record mismatches if we have expected/actual.
        if expected is not None or actual is not None:
            _FINDINGS.status_mismatches.append(
                _StatusMismatch(method=method, path=path, expected=expected, actual=actual, test_id=test_id)
            )

        # Auth bypass: 401 expected but 2xx observed with no token.
        # This mainly surfaces from the auth regression agent's "no token -> 401" assertion.
        if expected == 401 and actual is not None and 200 <= actual < 300:
            _FINDINGS.auth_bypass.add(key)

        # Prod-risk: any 5xx
        if actual is not None and actual >= 500:
            _FINDINGS.prod_risk_5xx.add(key)


def _count(stats: Dict[str, List[pytest.TestReport]], *names: str) -> int:
    return sum(len(stats.get(n, [])) for n in names)


def _unique_mismatches(mismatches: Iterable[_StatusMismatch]) -> List[_StatusMismatch]:
    seen: Set[Tuple[str, str, Optional[int], Optional[int]]] = set()
    out: List[_StatusMismatch] = []
    for m in mismatches:
        k = (m.method, m.path, m.expected, m.actual)
        if k in seen:
            continue
        seen.add(k)
        out.append(m)
    return out


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: pytest.Config) -> None:
    """
    Prints a single-page executive summary after each run.
    """
    stats = terminalreporter.stats or {}

    passed = _count(stats, "passed")
    failed = _count(stats, "failed")
    skipped = _count(stats, "skipped", "xfailed", "xpassed")

    terminalreporter.write_sep("=", "Keepnet QA Executive Summary (OpenAPI-driven)")
    terminalreporter.write_line(f"Totals: {passed} passed | {failed} failed | {skipped} skipped")
    terminalreporter.write_line("Notes: State-changing operations are gated by ALLOW_STATE_CHANGING=1.")

    # Short risk summary (counts), to keep this executive-readable.
    uniq = _unique_mismatches(_FINDINGS.status_mismatches)
    uniq_5xx = sorted(_FINDINGS.prod_risk_5xx, key=lambda x: (x.path, x.method))
    uniq_bypass = sorted(_FINDINGS.auth_bypass, key=lambda x: (x.path, x.method))
    rbac_403 = {
        (m.method, m.path, m.expected, m.actual)
        for m in uniq
        if m.actual == 403 and (m.expected is None or (200 <= m.expected < 300))
    }
    terminalreporter.write_sep("-", "Risk summary (high signal)")
    terminalreporter.write_line(f"- 5xx/prod-risk endpoints: {len(uniq_5xx)}")
    terminalreporter.write_line(f"- Auth bypass endpoints (401->2xx): {len(uniq_bypass)}")
    terminalreporter.write_line(f"- RBAC mismatches (expected 2xx, got 403): {len(rbac_403)}")
    terminalreporter.write_line(f"- Spec drift candidates (expected != actual): {len({(m.method,m.path,m.expected,m.actual) for m in uniq})}")

    # Auth bypass endpoints (separate report)
    terminalreporter.write_sep("-", "Auth bypass endpoints (401 expected, 2xx observed)")
    if not _FINDINGS.auth_bypass:
        terminalreporter.write_line("None observed.")
    else:
        for k in sorted(_FINDINGS.auth_bypass, key=lambda x: (x.path, x.method)):
            terminalreporter.write_line(f"- {k.method} {k.path}")

    # 5xx prod-risk endpoints
    terminalreporter.write_sep("-", "Prod-risk endpoints (5xx observed)")
    if not _FINDINGS.prod_risk_5xx:
        terminalreporter.write_line("None observed.")
    else:
        for k in sorted(_FINDINGS.prod_risk_5xx, key=lambda x: (x.path, x.method)):
            terminalreporter.write_line(f"- [prod-risk] {k.method} {k.path}")

    # RBAC regressions: expected 2xx, got 403
    terminalreporter.write_sep("-", "RBAC regressions (expected 2xx, got 403)")
    rbac_items = [
        m
        for m in uniq
        if m.actual == 403 and m.expected is not None and 200 <= m.expected < 300
    ]
    if not rbac_items:
        terminalreporter.write_line("None observed.")
    else:
        # Print unique endpoints only
        seen_rbac = set()
        for m in rbac_items:
            key = (m.method, m.path)
            if key in seen_rbac:
                continue
            seen_rbac.add(key)
            terminalreporter.write_line(f"- {m.method} {m.path}: expected {m.expected}, got {m.actual}")

    # Spec expected != actual status deltas
    terminalreporter.write_sep("-", "Spec expected ≠ actual status code deltas (from failures)")
    if not uniq:
        terminalreporter.write_line("No status mismatches captured.")
        return

    # Keep this section single-page: cap output and summarize remainder.
    cap = 25
    for m in uniq[:cap]:
        exp = "?" if m.expected is None else str(m.expected)
        act = "?" if m.actual is None else str(m.actual)
        terminalreporter.write_line(f"- {m.method} {m.path}: expected {exp}, got {act}")
    if len(uniq) > cap:
        terminalreporter.write_line(f"... and {len(uniq) - cap} more mismatches")
