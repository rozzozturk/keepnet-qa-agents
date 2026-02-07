from __future__ import annotations

from typing import List

from agents.http import auth_headers
from agents.types import AgentResult, Finding
from openapi_loader import (
    auth_expected_statuses,
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    is_state_changing,
    iter_operations,
    minimal_request_body,
    qa_public,
    requires_auth,
)
from rbac_policy import load_rbac_policy, rbac_expectation


class AuthRegressionAgent:
    name = "auth-regression"

    def run(self, ctx) -> AgentResult:
        findings: List[Finding] = []
        total = 0
        skipped = 0

        policy = load_rbac_policy()

        for op in iter_operations(ctx.openapi_spec):
            operation = op["operation"]
            method = op["method"]
            path = op["path"]

            if not requires_auth(operation, ctx.openapi_spec):
                continue
            if qa_public(operation):
                continue

            total += 1
            if is_state_changing(method) and not ctx.allow_state_changing:
                skipped += 1
                continue
            if not ctx.has_auth:
                skipped += 1
                continue

            params = collect_parameters(op["path_item"], operation)
            path_params, query_params, header_params = build_params(ctx.openapi_spec, params)
            url = format_url(ctx.base_url, path, path_params)
            payload, content_type = minimal_request_body(ctx.openapi_spec, operation)

            base_headers = {}
            base_headers.update(header_params)
            if content_type:
                base_headers["Content-Type"] = content_type

            # No-token probe
            resp_no = ctx.session.request(
                method=method,
                url=url,
                params=query_params or None,
                json=payload if content_type == "application/json" else None,
                data=None if content_type == "application/json" else payload,
                headers=base_headers or None,
                timeout=ctx.request_timeout,
            )
            no_allowed, no_allow_any = auth_expected_statuses(operation)
            no_ok = (no_allow_any and 200 <= resp_no.status_code < 300) or (resp_no.status_code in no_allowed)
            if not no_ok:
                # If we see tokenless 2xx on an auth-required endpoint, verify repeatability once (read-only).
                if 200 <= resp_no.status_code < 300 and method.lower() in {"get", "head"}:
                    resp_no2 = ctx.session.request(
                        method=method,
                        url=url,
                        params=query_params or None,
                        json=payload if content_type == "application/json" else None,
                        data=None if content_type == "application/json" else payload,
                        headers=base_headers or None,
                        timeout=ctx.request_timeout,
                    )
                    if 200 <= resp_no2.status_code < 300:
                        findings.append(
                            Finding(
                                kind="auth-bypass",
                                severity="CRITICAL",
                                method=method.upper(),
                                path=path,
                                expected=sorted(no_allowed) if no_allowed else "2XX" if no_allow_any else None,
                                actual=[resp_no.status_code, resp_no2.status_code],
                                message="Repeatable tokenless 2xx on auth-required endpoint (repeat=2).",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                kind="auth-no-token",
                                severity="HIGH",
                                method=method.upper(),
                                path=path,
                                expected=sorted(no_allowed) if no_allowed else "2XX" if no_allow_any else None,
                                actual=[resp_no.status_code, resp_no2.status_code],
                                message="Tokenless status unexpected; not repeatable as 2xx (repeat=2).",
                            )
                        )
                else:
                    findings.append(
                        Finding(
                            kind="auth-no-token",
                            severity="HIGH" if 200 <= resp_no.status_code < 300 else "MEDIUM",
                            method=method.upper(),
                            path=path,
                            expected=sorted(no_allowed) if no_allowed else "2XX" if no_allow_any else None,
                            actual=resp_no.status_code,
                            message="Unexpected status for no-token call.",
                        )
                    )

            # With-token probe
            headers_auth = dict(base_headers)
            headers_auth.update(auth_headers())
            resp_yes = ctx.session.request(
                method=method,
                url=url,
                params=query_params or None,
                json=payload if content_type == "application/json" else None,
                data=None if content_type == "application/json" else payload,
                headers=headers_auth or None,
                timeout=ctx.request_timeout,
            )

            rbac_mode = rbac_expectation(
                policy=policy,
                role=ctx.assumed_role,
                method=method,
                path=path,
            )
            if rbac_mode == "deny":
                if resp_yes.status_code != 403:
                    findings.append(
                        Finding(
                            kind="rbac-deny-bypass",
                            severity="HIGH",
                            method=method.upper(),
                            path=path,
                            expected=403,
                            actual=resp_yes.status_code,
                            message="RBAC deny expected 403.",
                        )
                    )
                continue

            if rbac_mode == "allow":
                allowed, allow_any_2xx = expected_statuses(operation)
                allowed_ok = (allow_any_2xx and 200 <= resp_yes.status_code < 300) or (
                    resp_yes.status_code in allowed
                )
                if not allowed_ok:
                    findings.append(
                        Finding(
                            kind="rbac-regression",
                            severity="HIGH" if resp_yes.status_code == 403 else "MEDIUM",
                            method=method.upper(),
                            path=path,
                            expected="2XX" if allow_any_2xx else sorted(allowed),
                            actual=resp_yes.status_code,
                            message="RBAC allow expected success.",
                        )
                    )
                continue

            # Unknown role: only enforce no-401 to avoid false positives.
            if resp_yes.status_code == 401:
                findings.append(
                    Finding(
                        kind="auth-token-invalid",
                        severity="HIGH",
                        method=method.upper(),
                        path=path,
                        expected="!=401",
                        actual=resp_yes.status_code,
                        message="Token rejected (401). Check OAuth config.",
                    )
                )

        stats = {"total": total, "skipped": skipped, "findings": len(findings)}
        return AgentResult(agent=self.name, passed=len(findings) == 0, findings=findings, stats=stats)
