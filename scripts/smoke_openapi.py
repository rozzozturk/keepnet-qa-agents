#!/usr/bin/env python3
"""
Full OpenAPI smoke runner (read-only default).

Goals:
- Confidence-building integration smoke across ALL GET/HEAD endpoints.
- OpenAPI is the single source of truth (no domain invention, no payload enrichment).
- Real HTTP calls against test environment.
- OAuth2 client_credentials token fetched fresh per run (in-memory).
- No token/secret printed or written to artifacts.

Read-only mode:
- For each GET/HEAD operation:
  - one authenticated call
  - one unauthenticated call if auth-required in spec
  - validate status contract, auth behavior, JSON parseability when applicable
  - on 5xx: repeat once
  - on timeout: repeat once
  - on auth-bypass: verify repeatable with/without auth

State-changing mode:
- Only if ALLOW_STATE_CHANGING=1 and MANUAL_APPROVAL=YES
- Otherwise: skip, report reason (no POST/PUT/PATCH/DELETE executed)
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests

# Ensure project-root imports work when running from ./scripts
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    iter_operations,
    load_openapi,
    qa_public,
    response_expects_json,
    requires_auth,
)

try:
    from scripts.slack_notifier import SlackIssue, SlackNotifier  # type: ignore
except Exception:  # pragma: no cover
    SlackIssue = None  # type: ignore
    SlackNotifier = None  # type: ignore


JWT_RE = re.compile(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact(text: str) -> str:
    text = JWT_RE.sub("<REDACTED_JWT>", text)
    text = EMAIL_RE.sub("<REDACTED_EMAIL>", text)
    return text


def fetch_token(base_url: str, timeout_s: float) -> str:
    """
    Fresh token per run. In-memory only.

    Priority:
    - KEEPNET_TEST_TOKEN (static bearer)
    - OAuth2 client_credentials: /connect/token (or KEEPNET_OAUTH_TOKEN_URL)
    """
    static = os.getenv("KEEPNET_TEST_TOKEN", "").strip()
    if static:
        return static

    cid = os.getenv("KEEPNET_OAUTH_CLIENT_ID", "").strip()
    sec = os.getenv("KEEPNET_OAUTH_CLIENT_SECRET", "").strip()
    if not cid or not sec:
        raise RuntimeError("Missing OAuth client credentials (KEEPNET_OAUTH_CLIENT_ID/SECRET)")

    token_url = os.getenv("KEEPNET_OAUTH_TOKEN_URL") or (base_url.rstrip("/") + "/connect/token")
    scope = os.getenv("KEEPNET_OAUTH_SCOPE", "").strip()

    data = {"grant_type": "client_credentials", "client_id": cid, "client_secret": sec}
    if scope:
        data["scope"] = scope

    r = requests.post(
        token_url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=timeout_s,
    )
    if not r.ok:
        try:
            j = r.json()
            err = {k: j.get(k) for k in ("error", "error_description") if k in j}
        except Exception:
            err = {"error": "non-json"}
        raise RuntimeError(f"token_fetch_failed http={r.status_code} {err}")
    j = r.json()
    t = j.get("access_token")
    if not isinstance(t, str) or not t:
        raise RuntimeError("token_missing")
    return t


@dataclass
class CallResult:
    ts_utc: str
    auth: str  # "none" | "token"
    status: Optional[int]
    kind: str  # "status" | "timeout" | "error:*"
    content_type: str = ""
    body_len: int = 0
    json_parse_ok: Optional[bool] = None
    body_snippet_redacted: str = ""


@dataclass
class EndpointSmoke:
    method: str
    path: str
    full_url: str
    auth_required: bool
    expected_status: Optional[Any]
    classification: str  # ok|confirmed-auth-bypass|prod-5xx|availability-timeout|spec-drift|data-dependent|ambiguous
    notes: str
    calls: List[CallResult]


def _call(
    *,
    sess: requests.Session,
    method: str,
    url: str,
    auth: str,
    headers: Optional[dict],
    params: Optional[dict],
    timeout_s: float,
    operation: dict,
    expect_json: Optional[bool],
) -> CallResult:
    ts = utc_now()
    try:
        r = sess.request(method=method, url=url, headers=headers, params=params, timeout=timeout_s)
        ct = r.headers.get("Content-Type", "")
        text = r.text or ""
        snippet = redact(text[:350])

        parse_ok = None
        effective_expect = expect_json
        if effective_expect is None:
            effective_expect = response_expects_json(operation, r.status_code)

        if effective_expect:
            try:
                r.json()
                parse_ok = True
            except Exception:
                parse_ok = False

        return CallResult(
            ts_utc=ts,
            auth=auth,
            status=r.status_code,
            kind="status",
            content_type=ct,
            body_len=len(text),
            json_parse_ok=parse_ok,
            body_snippet_redacted=snippet,
        )
    except requests.exceptions.Timeout:
        return CallResult(ts_utc=ts, auth=auth, status=None, kind="timeout")
    except Exception as e:
        return CallResult(ts_utc=ts, auth=auth, status=None, kind=f"error:{e.__class__.__name__}")


def _top3(endpoints: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    out = list(endpoints)
    out.sort(key=lambda x: (x[1], x[0]))
    return out[:3]


def main() -> int:
    base_url = os.getenv("KEEPNET_BASE_URL", "").strip()
    openapi_path = os.getenv("OPENAPI_PATH", "").strip()
    if not base_url:
        print("ERROR: KEEPNET_BASE_URL is required")
        return 2
    if not openapi_path:
        print("ERROR: OPENAPI_PATH is required")
        return 2

    allow_state = os.getenv("ALLOW_STATE_CHANGING", "").lower() in {"1", "true", "yes"}
    manual_approval = os.getenv("MANUAL_APPROVAL", "") == "YES"
    state_changing_enabled = allow_state and manual_approval

    timeout_s = float(os.getenv("KEEPNET_REQUEST_TIMEOUT", "30"))

    # Token fetched fresh per run, in-memory.
    token = fetch_token(base_url, timeout_s=min(15.0, timeout_s))

    spec = load_openapi(openapi_path)
    read_ops = [op for op in iter_operations(spec) if op["method"] in {"get", "head"}]
    state_ops_total = sum(1 for op in iter_operations(spec) if op["method"] in {"post", "put", "patch", "delete"})

    sess = requests.Session()

    # Slack notifier (optional)
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    notifier = None
    if slack_url and SlackNotifier is not None and SlackIssue is not None:
        notifier = SlackNotifier(slack_url, os.path.join("logs", "state", "slack_sent_cache.json"))

    findings: List[EndpointSmoke] = []

    total_read = len(read_ops)
    for idx, op in enumerate(read_ops, start=1):
        method = op["method"].upper()
        path = op["path"]
        operation = op["operation"]
        auth_req = requires_auth(operation, spec) and not qa_public(operation)

        allowed, allow_any_2xx = expected_statuses(operation)
        params = collect_parameters(op["path_item"], operation)
        path_params, query_params, header_params = build_params(spec, params)
        url = format_url(base_url, path, path_params)

        calls: List[CallResult] = []

        if idx == 1 or idx % 25 == 0:
            print(f"[progress] {idx}/{total_read} {method} {path}", flush=True)

        # Unauthenticated call (only if auth-required)
        if auth_req:
            calls.append(
                _call(
                    sess=sess,
                    method=method,
                    url=url,
                    auth="none",
                    headers=header_params or None,
                    params=query_params or None,
                    timeout_s=timeout_s,
                    operation=operation,
                    expect_json=None,
                )
            )

        # Authenticated call (always)
        headers_auth = dict(header_params)
        headers_auth["Authorization"] = f"Bearer {token}"  # never printed
        calls.append(
            _call(
                sess=sess,
                method=method,
                url=url,
                auth="token",
                headers=headers_auth or None,
                params=query_params or None,
                timeout_s=timeout_s,
                operation=operation,
                expect_json=None,
            )
        )

        classification = "ok"
        notes = ""

        # Availability/timeouts: repeat once if any timeout observed
        if any(c.kind == "timeout" for c in calls):
            if auth_req:
                calls.append(
                    _call(
                        sess=sess,
                        method=method,
                        url=url,
                        auth="none",
                        headers=header_params or None,
                        params=query_params or None,
                        timeout_s=timeout_s,
                        operation=operation,
                        expect_json=None,
                    )
                )
            calls.append(
                _call(
                    sess=sess,
                    method=method,
                    url=url,
                    auth="token",
                    headers=headers_auth or None,
                    params=query_params or None,
                    timeout_s=timeout_s,
                    operation=operation,
                    expect_json=None,
                )
            )
            if sum(1 for c in calls if c.kind == "timeout") >= 2:
                classification = "availability-timeout"
                notes = "Repeatable timeout"
                if notifier:
                    notifier.send_if_allowed(
                        SlackIssue(
                            issue_type="timeout",
                            severity="HIGH",
                            confidence="CONFIRMED",
                            environment=base_url,
                            method=method,
                            path=path,
                            observed="Repeatable timeout",
                            evidence="repeat=2 timeouts",
                            owner="backend + platform",
                            action="Investigate availability/latency; check logs/metrics.",
                            ts_utc=utc_now(),
                        )
                    )

        # 5xx: repeat once if 5xx observed on authenticated call
        token_statuses = [c.status for c in calls if c.auth == "token" and c.kind == "status" and c.status is not None]
        if any(s >= 500 for s in token_statuses):
            calls.append(
                _call(
                    sess=sess,
                    method=method,
                    url=url,
                    auth="token",
                    headers=headers_auth or None,
                    params=query_params or None,
                    timeout_s=timeout_s,
                    operation=operation,
                    expect_json=None,
                )
            )
            token_statuses2 = [
                c.status for c in calls if c.auth == "token" and c.kind == "status" and c.status is not None
            ]
            if len(token_statuses2) >= 2 and token_statuses2[-1] >= 500 and token_statuses2[-2] >= 500:
                classification = "prod-5xx"
                notes = "Repeatable 5xx on authenticated call"
                if notifier:
                    notifier.send_if_allowed(
                        SlackIssue(
                            issue_type="prod-5xx",
                            severity="HIGH",
                            confidence="CONFIRMED" if ("{" not in path and "}" not in path) else "CONDITIONAL",
                            environment=base_url,
                            method=method,
                            path=path,
                            observed="Repeatable 5xx on authenticated call",
                            evidence="repeat=2 5xx",
                            owner="backend",
                            action="Investigate server error; confirm prerequisites if conditional.",
                            ts_utc=utc_now(),
                        )
                    )

        # Auth bypass: auth-required + tokenless 2xx (verify repeatable)
        if auth_req:
            no_auth = [c.status for c in calls if c.auth == "none" and c.kind == "status" and c.status is not None]
            with_auth = [c.status for c in calls if c.auth == "token" and c.kind == "status" and c.status is not None]
            if no_auth and with_auth and any(200 <= s < 300 for s in no_auth) and any(200 <= s < 300 for s in with_auth):
                # repeatability verification (explicitly allowed by spec)
                calls.append(
                    _call(
                        sess=sess,
                        method=method,
                        url=url,
                        auth="none",
                        headers=header_params or None,
                        params=query_params or None,
                        timeout_s=timeout_s,
                        operation=operation,
                        expect_json=None,
                    )
                )
                calls.append(
                    _call(
                        sess=sess,
                        method=method,
                        url=url,
                        auth="token",
                        headers=headers_auth or None,
                        params=query_params or None,
                        timeout_s=timeout_s,
                        operation=operation,
                        expect_json=None,
                    )
                )
                no_auth2 = [
                    c.status for c in calls if c.auth == "none" and c.kind == "status" and c.status is not None
                ]
                with_auth2 = [
                    c.status for c in calls if c.auth == "token" and c.kind == "status" and c.status is not None
                ]
                if len(no_auth2) >= 2 and len(with_auth2) >= 2 and all(200 <= s < 300 for s in no_auth2[:2]):
                    classification = "confirmed-auth-bypass"
                    notes = "Spec auth-required, but tokenless 2xx observed (repeatable)"
                    if notifier:
                        notifier.send_if_allowed(
                            SlackIssue(
                                issue_type="auth-bypass",
                                severity="CRITICAL",
                                confidence="CONFIRMED",
                                environment=base_url,
                                method=method,
                                path=path,
                                observed="No-Authorization ile 2xx dönüyor (spec auth-required).",
                                evidence="repeat=2 no-auth 2xx; repeat=2 with-auth 2xx",
                                owner="security + backend + spec owner",
                                action="Confirm public/private intent; enforce auth or update spec security override.",
                                ts_utc=utc_now(),
                            )
                        )

        # Status contract / quality classification for token call (if not already risk)
        if classification == "ok":
            token_status = next((c.status for c in calls if c.auth == "token" and c.kind == "status"), None)
            if (allowed or allow_any_2xx) and token_status is not None:
                allowed_ok = (allow_any_2xx and 200 <= token_status < 300) or (token_status in allowed)
                expects_2xx = allow_any_2xx or any(200 <= x < 300 for x in allowed)
                if allowed_ok:
                    pass
                elif token_status == 404 and expects_2xx and ("{" in path and "}" in path):
                    classification = "data-dependent"
                    notes = "404 on path-param endpoint likely missing seed/lifecycle"
                elif token_status == 404 and expects_2xx:
                    classification = "spec-drift"
                    notes = "404 suggests route drift for non-param path"
                else:
                    classification = "spec-drift"
                    notes = "expected != actual"

        findings.append(
            EndpointSmoke(
                method=method,
                path=path,
                full_url=url,
                auth_required=auth_req,
                expected_status="2XX" if allow_any_2xx else sorted(allowed),
                classification=classification,
                notes=notes,
                calls=calls,
            )
        )

    # Aggregation
    by_class: Dict[str, List[EndpointSmoke]] = {}
    for f in findings:
        by_class.setdefault(f.classification, []).append(f)

    def eps(cls: str) -> List[Tuple[str, str]]:
        return [(f.method, f.path) for f in by_class.get(cls, [])]

    # State-changing skip reason
    state_skip_reason = None
    if not state_changing_enabled:
        missing = []
        if not allow_state:
            missing.append("ALLOW_STATE_CHANGING!=1")
        if not manual_approval:
            missing.append("MANUAL_APPROVAL!=YES")
        state_skip_reason = " & ".join(missing) if missing else "gated"

    total = len(read_ops)
    exercised = len(findings)

    verdict = "SAFE"
    if by_class.get("confirmed-auth-bypass") or by_class.get("prod-5xx"):
        verdict = "BLOCKER"
    elif by_class.get("availability-timeout") or by_class.get("spec-drift") or by_class.get("data-dependent"):
        verdict = "SAFE WITH WARNINGS"

    # Artifact
    report = {
        "timestamp_utc": utc_now(),
        "environment": "test",
        "base_url": base_url,
        "openapi_path": openapi_path,
        "verdict": verdict,
        "read_only": {
            "total_endpoints": total,
            "exercised": exercised,
            "class_counts": {k: len(v) for k, v in by_class.items()},
        },
        "state_changing": {
            "enabled": state_changing_enabled,
            "ops_in_spec": state_ops_total,
            "skipped_reason": state_skip_reason,
        },
        "evidence": [
            {
                "method": f.method,
                "path": f.path,
                "classification": f.classification,
                "expected_status": f.expected_status,
                "auth_required": f.auth_required,
                "notes": f.notes,
                "calls": [c.__dict__ for c in f.calls],
            }
            for f in findings
        ],
    }

    out_dir = Path("logs") / "artifacts" / "smoke"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = out_dir / f"{stamp}.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # Reporting (concise)
    confirmed_bypass = _top3(eps("confirmed-auth-bypass"))
    prod_5xx = _top3(eps("prod-5xx"))
    timeouts = _top3(eps("availability-timeout"))

    print("## Executive Summary")
    print(f"- Deployment Risk Verdict: {verdict}")
    bullets: List[str] = []
    if by_class.get("confirmed-auth-bypass"):
        bullets.append(f"confirmed auth-bypass: {len(by_class['confirmed-auth-bypass'])}")
    if by_class.get("prod-5xx"):
        bullets.append(f"repeatable 5xx: {len(by_class['prod-5xx'])}")
    if by_class.get("availability-timeout"):
        bullets.append(f"repeatable timeouts: {len(by_class['availability-timeout'])}")
    if not bullets:
        bullets.append("no verified deployment risks")
    for b in bullets[:3]:
        print(f"- {b}")

    print("\n## Risk Findings (actionable only)")
    print(f"- confirmed auth-bypass: {len(eps('confirmed-auth-bypass'))} (top3: {confirmed_bypass})")
    print(f"- prod-5xx (repeatable): {len(eps('prod-5xx'))} (top3: {prod_5xx})")
    print(f"- availability/timeouts (repeatable): {len(eps('availability-timeout'))} (top3: {timeouts})")

    print("\n## Quality Findings")
    print(f"- spec-drift: {len(eps('spec-drift'))}")
    print(f"- data-dependent: {len(eps('data-dependent'))}")
    print(f"- lifecycle (state-changing): {'SKIPPED ' + state_skip_reason if state_skip_reason else 'ENABLED'}")

    print("\n## Coverage Summary")
    print(f"- total GET/HEAD endpoints: {total}")
    print(f"- exercised: {exercised} ({(exercised / max(1, total)) * 100:.1f}%)")
    if state_skip_reason:
        print(f"- state-changing skipped: {state_ops_total} ops ({state_skip_reason})")

    print("\n## Evidence Artifacts")
    print(f"- artifact_json: {out_path}")
    print("- evidence includes: timestamps, status codes, redacted response metadata")

    # Final check: confidence for release decision
    if verdict != "SAFE":
        print("\nWould this run increase confidence for a release decision? Not fully.")
        print("- Blocking confidence: verified deployment risk and/or contract/availability warnings present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
