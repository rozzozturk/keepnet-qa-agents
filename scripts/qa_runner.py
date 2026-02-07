#!/usr/bin/env python3
"""
Mode-based QA runner with strict risk classification + artifacts.

Modes:
- continuous: lightweight risk probe (<2 minutes). No full pytest suite.
- daily: full read-only pytest suite.
- nightly: full read-only pytest suite + trend comparison vs last nightly state.

Risk classes (strict):
- prod-risk: any 5xx observed
- auth-bypass: 401 expected, 2xx observed on no-token scenario
- rbac-regression: expected 2xx, got 403
- spec-drift: expected != actual status code

Artifacts (per run):
- JSON summary (machine-readable)
- short summary (max 5 lines)
- last-known-risk state persisted per mode (for diff + notifications)

Security:
- Tokens are fetched per run (via OAuth2 client_credentials) and stored in-memory only.
- No secrets/tokens in logs, summaries, or artifacts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.request import Request, urlopen

import requests

# Slack notifier (optional; Incoming Webhook URL via SLACK_WEBHOOK_URL)
try:
    from scripts.slack_notifier import SlackIssue, SlackNotifier  # type: ignore
except Exception:  # pragma: no cover
    SlackIssue = None  # type: ignore
    SlackNotifier = None  # type: ignore

# Ensure repo root is on sys.path when running as "python scripts/qa_runner.py"
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from openapi_loader import (  # noqa: E402
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    iter_operations,
    load_openapi,
    qa_public,
    requires_auth,
)


STATE_CHANGING_METHODS = {"post", "put", "patch", "delete"}


def count_readonly_ops(openapi_path: str) -> int:
    spec = load_openapi(openapi_path)
    return sum(1 for op in iter_operations(spec) if op["method"] not in STATE_CHANGING_METHODS)


def parse_pytest_totals(output: str) -> Optional[Tuple[int, int, int]]:
    """
    Returns (passed, failed, skipped) from either our executive summary or pytest footer.
    """
    m = re.search(r"^Totals:\s+(\d+)\s+passed\s+\|\s+(\d+)\s+failed\s+\|\s+(\d+)\s+skipped\s*$", output, re.M)
    if m:
        return int(m.group(1)), int(m.group(2)), int(m.group(3))

    m2 = re.search(r"^(\d+)\s+failed,\s+(\d+)\s+passed,\s+(\d+)\s+skipped\s+in\s+", output, re.M)
    if m2:
        return int(m2.group(2)), int(m2.group(1)), int(m2.group(3))

    return None


def compute_verdict(risk: RiskState, *, spec_drift_pct: float) -> str:
    """
    Deployment risk verdict (BLOCKER / SAFE / SAFE WITH WARNINGS).

    Rule requested:
    - If spec drift exceeds 10% of endpoints, downgrade SAFE -> SAFE WITH WARNINGS.
    """
    if risk.prod_risk or risk.auth_bypass:
        verdict = "BLOCKER"
    elif risk.rbac_regression:
        verdict = "SAFE WITH WARNINGS"
    else:
        verdict = "SAFE"

    if verdict == "SAFE" and spec_drift_pct > 10.0:
        verdict = "SAFE WITH WARNINGS"

    return verdict


JWT_RE = re.compile(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def redact(text: str) -> str:
    # Defensive: conftest should already redact, but we scrub anyway.
    return JWT_RE.sub("<REDACTED_JWT>", text)


def post_webhook(webhook_url: str, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    req = Request(webhook_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(req, timeout=10) as resp:
        _ = resp.read()


def ensure_dirs() -> None:
    os.makedirs("logs/artifacts/continuous", exist_ok=True)
    os.makedirs("logs/artifacts/daily", exist_ok=True)
    os.makedirs("logs/artifacts/nightly", exist_ok=True)
    os.makedirs("logs/state", exist_ok=True)


# -----------------------------
# Strict risk state model
# -----------------------------


Endpoint = Tuple[str, str]  # (METHOD, /path)
StatusDrift = Tuple[str, str, int, int]  # (METHOD, /path, expected, actual)


@dataclass
class RiskState:
    prod_risk: Set[Endpoint]
    auth_bypass: Set[Endpoint]
    rbac_regression: Set[Endpoint]
    spec_drift: Set[StatusDrift]

    def to_json(self) -> dict:
        return {
            "prod-risk": sorted(list(self.prod_risk)),
            "auth-bypass": sorted(list(self.auth_bypass)),
            "rbac-regression": sorted(list(self.rbac_regression)),
            "spec-drift": sorted(list(self.spec_drift)),
        }

    @staticmethod
    def from_json(data: Optional[dict]) -> "RiskState":
        if not data:
            return RiskState(set(), set(), set(), set())
        return RiskState(
            prod_risk=set(tuple(x) for x in data.get("prod-risk", [])),
            auth_bypass=set(tuple(x) for x in data.get("auth-bypass", [])),
            rbac_regression=set(tuple(x) for x in data.get("rbac-regression", [])),
            spec_drift=set(tuple(x) for x in data.get("spec-drift", [])),
        )

    def counts(self) -> Dict[str, int]:
        return {
            "prod-risk": len(self.prod_risk),
            "auth-bypass": len(self.auth_bypass),
            "rbac-regression": len(self.rbac_regression),
            "spec-drift": len(self.spec_drift),
        }


def diff_risk(prev: RiskState, cur: RiskState) -> dict:
    def _diff_set(a: Set[Any], b: Set[Any]) -> dict:
        return {
            "new": sorted(list(b - a)),
            "resolved": sorted(list(a - b)),
        }

    prev_counts = prev.counts()
    cur_counts = cur.counts()
    severity_increased = {k: (cur_counts[k] > prev_counts.get(k, 0)) for k in cur_counts.keys()}
    new_any = any(len(v["new"]) > 0 for v in [
        _diff_set(prev.prod_risk, cur.prod_risk),
        _diff_set(prev.auth_bypass, cur.auth_bypass),
        _diff_set(prev.rbac_regression, cur.rbac_regression),
        _diff_set(prev.spec_drift, cur.spec_drift),
    ])

    return {
        "prod-risk": _diff_set(prev.prod_risk, cur.prod_risk),
        "auth-bypass": _diff_set(prev.auth_bypass, cur.auth_bypass),
        "rbac-regression": _diff_set(prev.rbac_regression, cur.rbac_regression),
        "spec-drift": _diff_set(prev.spec_drift, cur.spec_drift),
        "severity_increased": severity_increased,
        "notify": new_any or any(severity_increased.values()),
    }


# -----------------------------
# Continuous probe (lightweight)
# -----------------------------


def fetch_oauth_token(base_url: str, timeout_s: float) -> str:
    """
    Fetch token per run (in-memory only).
    Prefers client_credentials; static token is allowed for local debug.
    """
    static = os.getenv("KEEPNET_TEST_TOKEN", "")
    if static:
        return static

    client_id = os.getenv("KEEPNET_OAUTH_CLIENT_ID", "")
    client_secret = os.getenv("KEEPNET_OAUTH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        raise RuntimeError("Missing OAuth client credentials")

    token_url = os.getenv("KEEPNET_OAUTH_TOKEN_URL") or (base_url.rstrip("/") + "/connect/token")
    scope = os.getenv("KEEPNET_OAUTH_SCOPE", "")

    data = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        data["scope"] = scope

    resp = requests.post(
        token_url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=timeout_s,
    )
    if not resp.ok:
        raise RuntimeError(f"Token request failed: HTTP {resp.status_code}")
    payload = resp.json()
    token = payload.get("access_token")
    if not token or not isinstance(token, str):
        raise RuntimeError("Token response missing access_token")
    return token


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _verify_repeatable_get(
    *,
    base_url: str,
    path: str,
    token: Optional[str],
    attempts: int = 2,
    timeout_s: float = 20.0,
) -> Tuple[List[Tuple[str, Optional[int], str]], List[Tuple[str, Optional[int], str]]]:
    """
    Returns (no_auth_results, with_auth_results).
    Each item: (ts_utc, status|None, kind) where kind is 'status' or 'timeout'/'error'.
    """
    url = base_url.rstrip("/") + path
    sess = requests.Session()

    def _call(headers: Optional[dict]) -> List[Tuple[str, Optional[int], str]]:
        out: List[Tuple[str, Optional[int], str]] = []
        for _ in range(attempts):
            ts = _utc_now()
            try:
                r = sess.get(url, headers=headers, timeout=timeout_s)
                out.append((ts, r.status_code, "status"))
            except requests.exceptions.Timeout:
                out.append((ts, None, "timeout"))
            except Exception:
                out.append((ts, None, "error"))
            time.sleep(0.4)
        return out

    no_auth = _call(headers=None)
    with_auth: List[Tuple[str, Optional[int], str]] = []
    if token:
        with_auth = _call(headers={"Authorization": f"Bearer {token}"})
    return no_auth, with_auth


def _is_auth_required_in_spec(spec: dict, method: str, path: str) -> Optional[bool]:
    for op in iter_operations(spec):
        if op["method"].upper() == method.upper() and op["path"] == path:
            if qa_public(op["operation"]):
                return False
            return requires_auth(op["operation"], spec)
    return None


def _is_lifecycle_independent(spec: dict, method: str, path: str) -> bool:
    """
    Conservative heuristic to avoid false positives:
    - Treat as lifecycle-independent only if no path params and no required query/header params.
    """
    if "{" in path and "}" in path:
        return False

    for op in iter_operations(spec):
        if op["method"].upper() != method.upper() or op["path"] != path:
            continue
        params = collect_parameters(op["path_item"], op["operation"])
        # required params exclude optional
        for p in params:
            if not isinstance(p, dict):
                continue
            if p.get("$ref"):
                # openapi_loader resolves refs in build_params; for classification keep conservative
                return False
            if p.get("required") and p.get("in") in {"query", "header"}:
                return False
        return True
    # unknown => conservative
    return False


def _slack_notify_verified(*, base_url: str, openapi_path: str, risk: RiskState) -> None:
    """
    Slack alerts ONLY for actionable verified signals:
    1) CONFIRMED auth-bypass
    2) repeatable 5xx (CONFIRMED or CONDITIONAL)
    3) repeatable timeouts
    Dedupe: 24h per (issue_type+method+path).
    """
    if SlackNotifier is None or SlackIssue is None:
        return

    webhook = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    if not webhook:
        return

    cache_path = os.path.join("logs", "state", "slack_sent_cache.json")
    notifier = SlackNotifier(webhook, cache_path)

    spec = load_openapi(openapi_path)

    # Fresh token per run, in-memory only. If token fetch fails, we still verify no-auth side,
    # but we will not send auth-bypass alerts without the with-auth 2xx proof.
    token: Optional[str]
    try:
        token = fetch_oauth_token(base_url, timeout_s=15.0)
    except Exception:
        token = None

    # 1) CONFIRMED auth-bypass
    for method, path in sorted(risk.auth_bypass):
        auth_required = _is_auth_required_in_spec(spec, method, path)
        if auth_required is not True:
            continue

        no_auth, with_auth = _verify_repeatable_get(base_url=base_url, path=path, token=token, attempts=2, timeout_s=20.0)
        no_auth_statuses = [s for _, s, k in no_auth if k == "status" and s is not None]
        with_auth_statuses = [s for _, s, k in with_auth if k == "status" and s is not None]

        if (
            len(no_auth_statuses) == 2
            and all(200 <= s < 300 for s in no_auth_statuses)
            and len(with_auth_statuses) == 2
            and all(200 <= s < 300 for s in with_auth_statuses)
        ):
            issue = SlackIssue(
                issue_type="auth-bypass",
                severity="CRITICAL",
                confidence="CONFIRMED",
                environment=base_url,
                method=method,
                path=path,
                observed="No-Authorization ile 2xx döndü (spec auth-required).",
                evidence="repeat=2 (no-auth 2xx x2, with-auth 2xx x2)",
                owner="security + backend + spec owner",
                action="Public değilse auth enforcement düzelt; public ise spec security override ekle.",
                ts_utc=_utc_now(),
            )
            notifier.send_if_allowed(issue)

    # 2) Repeatable 5xx and 3) Repeatable timeouts
    for method, path in sorted(risk.prod_risk):
        if method.upper() != "GET":
            continue

        no_auth, with_auth = _verify_repeatable_get(base_url=base_url, path=path, token=token, attempts=2, timeout_s=20.0)
        all_results = no_auth + with_auth
        timeouts = sum(1 for _, s, k in all_results if k == "timeout")
        if timeouts >= 2:
            issue = SlackIssue(
                issue_type="timeout",
                severity="HIGH",
                confidence="CONFIRMED",
                environment=base_url,
                method=method,
                path=path,
                observed="Repeatable timeout (2 consecutive calls).",
                evidence=f"repeat=2 (timeouts={timeouts})",
                owner="backend + platform",
                action="Latency/availability triage: timeout root cause, metrics/logs.",
                ts_utc=_utc_now(),
            )
            notifier.send_if_allowed(issue)
            continue

        statuses = [s for _, s, k in with_auth if k == "status" and s is not None]
        # If no auth results exist, use no-auth statuses (still useful as availability signal).
        if not statuses:
            statuses = [s for _, s, k in no_auth if k == "status" and s is not None]

        if len(statuses) >= 2 and all(s >= 500 for s in statuses[:2]):
            confidence = "CONFIRMED" if _is_lifecycle_independent(spec, method, path) else "CONDITIONAL"
            issue = SlackIssue(
                issue_type="prod-5xx",
                severity="HIGH",
                confidence=confidence,
                environment=base_url,
                method=method,
                path=path,
                observed="Repeatable 5xx on GET.",
                evidence=f"repeat=2 (statuses={statuses[:2]})",
                owner="backend",
                action="Investigate server error; if CONDITIONAL, confirm prerequisites/seed expectations.",
                ts_utc=_utc_now(),
            )
            notifier.send_if_allowed(issue)


def has_path_params(path: str) -> bool:
    return "{" in path and "}" in path


def select_continuous_ops(spec: dict, max_total: int = 15) -> List[dict]:
    """
    Deterministic, spec-driven sampling for <2 min runtime.
    Avoids false negatives by preferring endpoints without path params.
    """
    selected: List[dict] = []

    # Candidates: read-only only
    ops = [op for op in iter_operations(spec) if op["method"] in {"get", "head"}]

    # 1) Auth-required without path params (auth-bypass probe)
    for op in ops:
        if len(selected) >= max_total:
            break
        if qa_public(op["operation"]) or not requires_auth(op["operation"], spec):
            continue
        if has_path_params(op["path"]):
            continue
        selected.append(op)
        if len([x for x in selected if requires_auth(x["operation"], spec)]) >= 5:
            break

    # 2) General spec-drift / rbac: expected status known, no path params
    for op in ops:
        if len(selected) >= max_total:
            break
        if has_path_params(op["path"]):
            continue
        allowed, allow_any_2xx = expected_statuses(op["operation"])
        if not allowed and not allow_any_2xx:
            continue
        if op in selected:
            continue
        selected.append(op)

    return selected[:max_total]


def run_continuous_probe(base_url: str, openapi_path: str) -> Tuple[RiskState, dict]:
    start = time.time()
    timeout_s = float(os.getenv("QA_CONTINUOUS_TIMEOUT_SECONDS", "8"))
    token = fetch_oauth_token(base_url, timeout_s=min(15.0, timeout_s))
    spec = load_openapi(openapi_path)

    ops = select_continuous_ops(spec, max_total=int(os.getenv("QA_CONTINUOUS_MAX_REQUESTS", "15")))
    sess = requests.Session()

    prod_risk: Set[Endpoint] = set()
    auth_bypass: Set[Endpoint] = set()
    rbac_reg: Set[Endpoint] = set()
    spec_drift: Set[StatusDrift] = set()

    observations: List[dict] = []

    for op in ops:
        method = op["method"]
        path = op["path"]
        operation = op["operation"]
        path_item = op["path_item"]
        allowed, allow_any_2xx = expected_statuses(operation)

        # Build params (required only)
        params = collect_parameters(path_item, operation)
        path_params, query_params, header_params = build_params(spec, params)
        url = format_url(base_url, path, path_params)

        requires = requires_auth(operation, spec)

        # (A) No-token check for auth-bypass probe
        if requires and not qa_public(operation):
            r0 = sess.request(
                method=method,
                url=url,
                params=query_params or None,
                headers=header_params or None,
                timeout=timeout_s,
            )
            if 200 <= r0.status_code < 300:
                auth_bypass.add((method.upper(), path))
            if r0.status_code >= 500:
                prod_risk.add((method.upper(), path))
            # Record minimal observation
            observations.append(
                {"method": method.upper(), "path": path, "auth": "none", "expected": 401, "actual": r0.status_code}
            )

        # (B) Token check (rbac/spec/5xx)
        headers_auth = dict(header_params)
        headers_auth["Authorization"] = "Bearer " + token  # not logged; only in-memory
        r1 = sess.request(
            method=method,
            url=url,
            params=query_params or None,
            headers=headers_auth or None,
            timeout=timeout_s,
        )
        if r1.status_code >= 500:
            prod_risk.add((method.upper(), path))
        if (allowed or allow_any_2xx) and not (
            (allow_any_2xx and 200 <= r1.status_code < 300) or (r1.status_code in allowed)
        ):
            # Pick a representative expected for reporting.
            expected = 200 if allow_any_2xx or any(200 <= x < 300 for x in allowed) else (min(allowed) if allowed else 0)
            spec_drift.add((method.upper(), path, expected, r1.status_code))

        expects_2xx = allow_any_2xx or any(200 <= x < 300 for x in allowed)
        if expects_2xx and r1.status_code == 403:
            rbac_reg.add((method.upper(), path))

        expected_repr: Any
        if allow_any_2xx and not allowed:
            expected_repr = "2XX"
        elif allow_any_2xx and allowed:
            expected_repr = {"2XX": True, "allowed": sorted(list(allowed))}
        else:
            expected_repr = sorted(list(allowed))
        observations.append(
            {"method": method.upper(), "path": path, "auth": "token", "expected": expected_repr, "actual": r1.status_code}
        )

        if (time.time() - start) > 110:  # keep under 2 minutes with buffer
            break

    meta = {
        "observations": observations,
        "runtime_s": round(time.time() - start, 3),
        "sampled_ops": len(ops),
    }
    return RiskState(prod_risk, auth_bypass, rbac_reg, spec_drift), meta


# -----------------------------
# Daily / Nightly via pytest
# -----------------------------


def parse_pytest_risks(output: str) -> RiskState:
    """
    Parse strict risk state from conftest executive summary sections.
    This keeps test code unchanged and avoids token leakage.
    """
    out = output

    def _section_lines(title: str) -> List[str]:
        # Sections are printed as "----- Title -----" by conftest
        m = re.search(rf"^-+\s+{re.escape(title)}\s+-+\s*$", out, re.M)
        if not m:
            return []
        start = m.end()
        # Next section header: a line starting with dashes and a space.
        m2 = re.search(r"^\-+\s+", out[start:], re.M)
        end = start + (m2.start() if m2 else len(out) - start)
        return [ln.strip() for ln in out[start:end].splitlines() if ln.strip()]

    prod_risk: Set[Endpoint] = set()
    auth_bypass: Set[Endpoint] = set()
    rbac_reg: Set[Endpoint] = set()
    spec_drift: Set[StatusDrift] = set()

    for ln in _section_lines("Prod-risk endpoints (5xx observed)"):
        if ln.startswith("None"):
            continue
        mm = re.match(r"^- \[prod-risk\]\s+([A-Z]+)\s+(\S+)$", ln)
        if mm:
            prod_risk.add((mm.group(1), mm.group(2)))

    for ln in _section_lines("Auth bypass endpoints (401 expected, 2xx observed)"):
        if ln.startswith("None"):
            continue
        mm = re.match(r"^- ([A-Z]+)\s+(\S+)$", ln)
        if mm:
            auth_bypass.add((mm.group(1), mm.group(2)))

    for ln in _section_lines("RBAC regressions (expected 2xx, got 403)"):
        if ln.startswith("None"):
            continue
        mm = re.match(r"^- ([A-Z]+)\s+(\S+):\s+expected\s+(\d+),\s+got\s+(\d+)$", ln)
        if mm:
            rbac_reg.add((mm.group(1), mm.group(2)))

    for ln in _section_lines("Spec expected ≠ actual status code deltas (from failures)"):
        if ln.startswith("No status mismatches") or ln.startswith("... and"):
            continue
        mm = re.match(r"^- ([A-Z]+)\s+(\S+):\s+expected\s+(\d+|\?),\s+got\s+(\d+|\?)$", ln)
        if not mm:
            continue
        if mm.group(3) == "?" or mm.group(4) == "?":
            continue
        spec_drift.add((mm.group(1), mm.group(2), int(mm.group(3)), int(mm.group(4))))

    return RiskState(prod_risk, auth_bypass, rbac_reg, spec_drift)


def run_pytest_suite() -> Tuple[int, str, float]:
    started = time.time()
    proc = subprocess.run(
        ["python3", "-m", "pytest", "-q", "-rs"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env={**os.environ, "ALLOW_STATE_CHANGING": "0"},
    )
    dur = time.time() - started
    return proc.returncode, redact(proc.stdout or ""), dur


# -----------------------------
# Artifacts + notifications
# -----------------------------


def load_state(path: str) -> RiskState:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return RiskState.from_json(json.load(f))
    except Exception:
        return RiskState(set(), set(), set(), set())


def save_state(path: str, state: RiskState) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state.to_json(), f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def write_artifacts(mode: str, stamp: str, payload: dict, short_lines: List[str]) -> Tuple[str, str]:
    json_path = os.path.join("logs", "artifacts", mode, f"{stamp}.json")
    txt_path = os.path.join("logs", "artifacts", mode, f"{stamp}.summary.txt")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(short_lines[:5]) + "\n")
    return json_path, txt_path


def short_summary(mode: str, risk: RiskState, diff: dict) -> List[str]:
    c = risk.counts()
    inc = [k for k, v in diff.get("severity_increased", {}).items() if v]
    new_total = sum(len(diff[k]["new"]) for k in ["prod-risk", "auth-bypass", "rbac-regression", "spec-drift"])
    return [
        f"{mode} risk summary",
        f"prod-risk(5xx)={c['prod-risk']} auth-bypass={c['auth-bypass']} rbac-regression={c['rbac-regression']} spec-drift={c['spec-drift']}",
        f"new_risks={new_total} severity_increased={','.join(inc) if inc else 'none'}",
        "notify=yes" if diff.get("notify") else "notify=no",
        "see JSON artifact for details",
    ]


def main(argv: Sequence[str]) -> int:
    ensure_dirs()

    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["continuous", "daily", "nightly"])
    args = ap.parse_args(argv[1:])

    mode = args.mode
    base_url = os.getenv("KEEPNET_BASE_URL", "")
    openapi_path = os.getenv("OPENAPI_PATH", "")
    if not base_url:
        print("ERROR: KEEPNET_BASE_URL is required", file=sys.stderr)
        return 2
    if not openapi_path or not os.path.isfile(openapi_path):
        print("ERROR: OPENAPI_PATH must point to an OpenAPI file", file=sys.stderr)
        return 2

    stamp = utc_stamp()
    state_path = os.path.join("logs", "state", f"last_risks_{mode}.json")
    prev = load_state(state_path)

    meta: Dict[str, Any] = {
        "mode": mode,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url,
        "openapi_path": openapi_path,
        "openapi_sha256": sha256_file(openapi_path),
        "allow_state_changing": os.getenv("ALLOW_STATE_CHANGING", ""),
    }

    if mode == "continuous":
        # Lightweight: probe only, do NOT run full suite.
        risk, probe_meta = run_continuous_probe(base_url, openapi_path)
        meta.update(probe_meta)
        exit_code = 0
        raw_output = None
        runtime_s = probe_meta.get("runtime_s", 0)
        readonly_ops = count_readonly_ops(openapi_path)
        # For continuous, "endpoints tested" = sampled ops (token checks). Use sampled_ops as denominator.
        denom = max(1, int(probe_meta.get("sampled_ops", 0)))
        spec_drift_pct = (len(risk.spec_drift) / denom) * 100.0
        totals = None
    else:
        exit_code, out, runtime_s = run_pytest_suite()
        raw_output = out
        risk = parse_pytest_risks(out)
        meta["runtime_s"] = round(runtime_s, 3)
        totals = parse_pytest_totals(out)
        readonly_ops = count_readonly_ops(openapi_path)
        # Spec drift percentage is measured vs read-only API surface in spec.
        spec_drift_pct = (len(risk.spec_drift) / max(1, readonly_ops)) * 100.0

    verdict = compute_verdict(risk, spec_drift_pct=spec_drift_pct)

    cur = risk
    d = diff_risk(prev, cur)
    save_state(state_path, cur)

    payload = {
        **meta,
        "exit_code": exit_code,
        "verdict": verdict,
        "contract_spec": {
            "readonly_ops_in_spec": readonly_ops,
            "spec_drift_count": len(risk.spec_drift),
            "spec_drift_pct": round(spec_drift_pct, 3),
            "pytest_totals": {"passed": totals[0], "failed": totals[1], "skipped": totals[2]} if totals else None,
        },
        "risks": cur.to_json(),
        "diff": d,
    }
    if raw_output is not None:
        # Store a truncated output snippet for debugging (still redacted).
        payload["pytest_output_tail"] = raw_output[-8000:]

    # Slack alerts (Early Warning System): only after classification + verification.
    _slack_notify_verified(base_url=base_url, openapi_path=openapi_path, risk=risk)

    short_lines = short_summary(mode, cur, d)
    # Prepend verdict line, keeping max 5 lines.
    short_lines = [f"verdict={verdict} spec_drift_pct={round(spec_drift_pct,3)}"] + short_lines
    json_path, txt_path = write_artifacts(mode, stamp, payload, short_lines)

    # Notify only on new risk or severity increase.
    webhook = os.getenv("QA_NOTIFY_WEBHOOK_URL", "").strip()
    if webhook and d.get("notify"):
        try:
            post_webhook(
                webhook,
                {
                    "type": "keepnet_qa_risk_update",
                    "mode": mode,
                    "timestamp": payload["timestamp_utc"],
                    "base_url": base_url,
                    "counts": cur.counts(),
                    "diff": {k: payload["diff"][k] for k in ["prod-risk", "auth-bypass", "rbac-regression", "spec-drift"]},
                    "artifact_json": json_path,
                    "artifact_summary": txt_path,
                },
            )
        except Exception:
            # Do not fail the run on notification errors.
            pass

    # Human-readable (max 5 lines) to stdout
    print("\n".join(short_lines[:5]))

    # For CI: non-zero exit code should still bubble up for daily/nightly.
    return exit_code if mode in {"daily", "nightly"} else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
