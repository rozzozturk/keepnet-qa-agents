from __future__ import annotations

from typing import List

import requests

from agents.http import auth_headers
from agents.types import AgentResult, Finding
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    is_state_changing,
    iter_operations,
    minimal_request_body,
    qa_public,
    requires_auth,
    response_expects_json,
)


class OpenApiContractAgent:
    name = "openapi-contract"

    def run(self, ctx) -> AgentResult:
        findings: List[Finding] = []
        total = 0
        skipped = 0

        for op in iter_operations(ctx.openapi_spec):
            total += 1
            operation = op["operation"]
            method = op["method"]
            path = op["path"]

            if is_state_changing(method) and not ctx.allow_state_changing:
                skipped += 1
                continue

            if requires_auth(operation, ctx.openapi_spec) and not ctx.has_auth:
                skipped += 1
                continue

            allowed_statuses, allow_any_2xx = expected_statuses(operation)
            if not allowed_statuses and not allow_any_2xx:
                skipped += 1
                continue

            params = collect_parameters(op["path_item"], operation)
            path_params, query_params, header_params = build_params(ctx.openapi_spec, params)
            url = format_url(ctx.base_url, path, path_params)
            payload, content_type = minimal_request_body(ctx.openapi_spec, operation)

            headers = {}
            headers.update(header_params)
            if requires_auth(operation, ctx.openapi_spec) and not qa_public(operation):
                headers.update(auth_headers())
            if content_type:
                headers["Content-Type"] = content_type

            def do_call():
                return ctx.session.request(
                    method=method,
                    url=url,
                    params=query_params or None,
                    json=payload if content_type == "application/json" else None,
                    data=None if content_type == "application/json" else payload,
                    headers=headers or None,
                    timeout=ctx.request_timeout,
                )

            resp = None
            try:
                resp = do_call()
            except requests.exceptions.Timeout:
                # Repeat once for read-only endpoints (availability verification).
                if method.lower() in {"get", "head"}:
                    try:
                        do_call()
                        # If second call succeeds, treat as flaky availability warning.
                        findings.append(
                            Finding(
                                kind="timeout",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected="response",
                                actual="timeout_then_ok",
                                message="Timeout observed but not repeatable (repeat=2).",
                            )
                        )
                    except requests.exceptions.Timeout:
                        findings.append(
                            Finding(
                                kind="timeout",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected="response",
                                actual="timeout",
                                message="Repeatable timeout (repeat=2).",
                            )
                        )
                    except Exception as e:
                        findings.append(
                            Finding(
                                kind="availability",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected="response",
                                actual=None,
                                message=f"Timeout then transport error (repeat=2): {e.__class__.__name__}",
                            )
                        )
                else:
                    findings.append(
                        Finding(
                            kind="timeout",
                            severity="HIGH",
                            method=method.upper(),
                            path=path,
                            expected="response",
                            actual="timeout",
                            message="Timeout observed (non-read-only; no repeat).",
                        )
                    )
                continue
            except Exception as e:
                findings.append(
                    Finding(
                        kind="availability",
                        severity="HIGH",
                        method=method.upper(),
                        path=path,
                        expected="response",
                        actual=None,
                        message=f"Transport error: {e.__class__.__name__}",
                    )
                )
                continue

            status = resp.status_code
            if status >= 500 and method.lower() in {"get", "head"}:
                # Verify repeatability once for prod-risk 5xx.
                # IMPORTANT: Avoid double-counting as "spec-drift" for the same endpoint.
                try:
                    resp2 = do_call()
                    if resp2.status_code >= 500:
                        findings.append(
                            Finding(
                                kind="prod-5xx",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected="!=5xx",
                                actual=[status, resp2.status_code],
                                message="Repeatable 5xx observed (repeat=2).",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                kind="prod-5xx",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected="!=5xx",
                                actual=[status, resp2.status_code],
                                message="5xx observed but not repeatable (repeat=2).",
                            )
                        )
                except requests.exceptions.Timeout:
                    findings.append(
                        Finding(
                            kind="prod-5xx",
                            severity="HIGH",
                            method=method.upper(),
                            path=path,
                            expected="!=5xx",
                            actual=[status, None],
                            message="5xx observed then timeout (repeat=2).",
                        )
                    )
                except Exception as e:
                    findings.append(
                        Finding(
                            kind="prod-5xx",
                            severity="HIGH",
                            method=method.upper(),
                            path=path,
                            expected="!=5xx",
                            actual=[status, None],
                            message=f"5xx observed then transport error (repeat=2): {e.__class__.__name__}",
                        )
                    )

                # We already emitted a prod-risk finding; do not also emit spec-drift for 5xx.
                continue

            allowed = (allow_any_2xx and 200 <= status < 300) or (status in allowed_statuses)
            if not allowed:
                severity = "HIGH" if status >= 500 else "MEDIUM"
                findings.append(
                    Finding(
                        kind="spec-drift",
                        severity=severity,
                        method=method.upper(),
                        path=path,
                        expected="2XX" if allow_any_2xx else sorted(allowed_statuses),
                        actual=status,
                        message="Status code not allowed by spec or x-qa-allowed-statuses.",
                    )
                )

            if response_expects_json(operation, status):
                try:
                    resp.json()
                except Exception:
                    findings.append(
                        Finding(
                            kind="json-parse",
                            severity="MEDIUM",
                            method=method.upper(),
                            path=path,
                            expected="application/json",
                            actual=resp.headers.get("Content-Type", ""),
                            message="Response body not parseable as JSON.",
                        )
                    )

        stats = {"total": total, "skipped": skipped, "findings": len(findings)}
        return AgentResult(agent=self.name, passed=len(findings) == 0, findings=findings, stats=stats)
