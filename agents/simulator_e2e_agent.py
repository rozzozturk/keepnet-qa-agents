from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from agents.http import auth_headers
from agents.simulators_e2e import apply_overrides, extract_resource_id, first_in_list_by_field, unwrap_data
from agents.types import AgentResult, Finding
import requests
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    minimal_request_body,
    requires_auth,
    response_expects_json,
)


class SimulatorE2EAgent:
    """
    State-changing E2E smoke for simulator families.

    This is intentionally conservative:
    - Runs ONLY when ALLOW_STATE_CHANGING=1 and MANUAL_APPROVAL=YES
    - Uses OpenAPI-minimal payloads + form-details (OpenAPI-defined) lookups
    - Aborts on first failure per simulator
    - Best-effort cleanup
    """

    name = "simulator-e2e"

    def run(self, ctx) -> AgentResult:
        if not ctx.has_auth:
            return AgentResult(agent=self.name, passed=True, findings=[], stats={"skipped": 3}, metadata={"reason": "no-auth"})

        manual = os.getenv("MANUAL_APPROVAL", "")
        if not ctx.allow_state_changing or manual != "YES":
            return AgentResult(
                agent=self.name,
                passed=True,
                findings=[],
                stats={"skipped": 3},
                metadata={"reason": "gated", "needs": ["ALLOW_STATE_CHANGING=1", "MANUAL_APPROVAL=YES"]},
            )

        findings: List[Finding] = []
        stats: Dict[str, Any] = {"simulators": 3, "passed": 0, "failed": 0}
        evidence: Dict[str, Any] = {}

        for sim in ("phishing", "quishing", "smishing"):
            ok, meta, sim_findings = self._run_one(ctx, sim)
            evidence[sim] = meta
            findings.extend(sim_findings)
            if ok:
                stats["passed"] += 1
            else:
                stats["failed"] += 1

        return AgentResult(agent=self.name, passed=(stats["failed"] == 0), findings=findings, stats=stats, metadata=evidence)

    def _run_one(self, ctx, sim: str) -> Tuple[bool, Dict[str, Any], List[Finding]]:
        base = f"/api/{sim}-simulator"

        created: Dict[str, Any] = {
            "landing_page_template_id": None,
            "email_template_id": None,
            "text_template_id": None,
            "quishing_template_id": None,
            "scenario_id": None,
            "campaign_id": None,
            "instance_group": None,
        }

        def op(method: str, path: str) -> Optional[Dict[str, Any]]:
            pi = (ctx.openapi_spec.get("paths") or {}).get(path)
            if not isinstance(pi, dict):
                return None
            oper = pi.get(method.lower())
            if not isinstance(oper, dict):
                return None
            return {"path": path, "path_item": pi, "operation": oper}

        def request(method: str, path: str, *, path_params_override: Optional[dict] = None, json_override: Optional[dict] = None):
            meta: Dict[str, Any] = {"method": method, "path": path}
            o = op(method, path)
            if not o:
                return None, None, {"error": "op-not-found", **meta}

            operation = o["operation"]
            params = collect_parameters(o["path_item"], operation)
            path_params, query_params, header_params = build_params(ctx.openapi_spec, params)
            if path_params_override:
                path_params.update(path_params_override)
            url = format_url(ctx.base_url, path, path_params)

            headers = dict(header_params)
            if requires_auth(operation, ctx.openapi_spec):
                headers.update(auth_headers())

            payload, content_type = minimal_request_body(ctx.openapi_spec, operation)
            if json_override is not None:
                payload = apply_overrides(payload or {}, json_override)
            if content_type:
                headers["Content-Type"] = content_type

            allowed, allow_any_2xx = expected_statuses(operation)
            meta.update(
                {
                    "expected": "2XX" if allow_any_2xx else sorted(allowed),
                }
            )
            try:
                resp = ctx.session.request(
                    method=method.lower(),
                    url=url,
                    params=query_params or None,
                    headers=headers or None,
                    json=payload if content_type == "application/json" else None,
                    data=None if content_type == "application/json" else payload,
                    timeout=ctx.request_timeout,
                )
                meta.update({"status": resp.status_code})
            except requests.exceptions.Timeout:
                return None, None, {"error": "timeout", **meta}
            except Exception as e:
                return None, None, {"error": f"error:{e.__class__.__name__}", **meta}

            ok = (allow_any_2xx and 200 <= resp.status_code < 300) or (resp.status_code in allowed)
            if not ok:
                return resp, None, meta

            body = None
            if response_expects_json(operation, resp.status_code):
                try:
                    body = resp.json()
                except Exception:
                    body = None
            return resp, body, meta

        def form_value(path: str, list_key: str, field: str = "value") -> Optional[Any]:
            _, body, _ = request("GET", path)
            return first_in_list_by_field(body or {}, list_key=list_key, field=field)

        def cleanup_best_effort() -> None:
            for method, path, pid in [
                ("DELETE", f"{base}/{sim}-campaign/{{resourceId}}", created["campaign_id"]),
                ("DELETE", f"{base}/{sim}-scenario/{{resourceId}}", created["scenario_id"]),
                ("DELETE", f"{base}/email-templates/{{resourceId}}", created["email_template_id"]),
                ("DELETE", f"{base}/text-templates/{{resourceId}}", created["text_template_id"]),
                ("DELETE", f"{base}/quishing-templates/{{resourceId}}", created["quishing_template_id"]),
                ("DELETE", f"{base}/landing-page-template/{{resourceId}}", created["landing_page_template_id"]),
            ]:
                if not pid:
                    continue
                try:
                    request(method, path, path_params_override={"resourceId": pid})
                except Exception:
                    pass

        sim_findings: List[Finding] = []
        meta_out: Dict[str, Any] = {"created": created, "steps": []}
        ok = False

        def failure_finding(*, phase: str, step_meta: Dict[str, Any]) -> Finding:
            status = step_meta.get("status")
            err = step_meta.get("error")
            expected = step_meta.get("expected")
            method = step_meta.get("method") or "?"
            path = step_meta.get("path") or "?"

            if err == "timeout":
                return Finding(
                    kind="timeout",
                    severity="HIGH",
                    method=method,
                    path=path,
                    expected=expected,
                    actual=None,
                    message=f"{phase}: request timeout",
                )
            if isinstance(err, str) and err.startswith("error:"):
                return Finding(
                    kind="availability",
                    severity="HIGH",
                    method=method,
                    path=path,
                    expected=expected,
                    actual=None,
                    message=f"{phase}: transport error ({err})",
                )
            if isinstance(status, int):
                if status >= 500:
                    return Finding(
                        kind="prod-5xx",
                        severity="HIGH",
                        method=method,
                        path=path,
                        expected=expected,
                        actual=status,
                        message=f"{phase}: server 5xx",
                    )
                if status == 403:
                    return Finding(
                        kind="rbac-regression",
                        severity="HIGH",
                        method=method,
                        path=path,
                        expected=expected,
                        actual=status,
                        message=f"{phase}: forbidden (403) on expected-success call",
                    )
                if status == 401:
                    return Finding(
                        kind="auth-token-invalid",
                        severity="HIGH",
                        method=method,
                        path=path,
                        expected=expected,
                        actual=status,
                        message=f"{phase}: token rejected (401)",
                    )
                if status == 400:
                    return Finding(
                        kind="validation-mismatch",
                        severity="MEDIUM",
                        method=method,
                        path=path,
                        expected=expected,
                        actual=status,
                        message=f"{phase}: bad request (400) - likely required field mismatch",
                    )
                return Finding(
                    kind="spec-drift",
                    severity="MEDIUM",
                    method=method,
                    path=path,
                    expected=expected,
                    actual=status,
                    message=f"{phase}: unexpected status",
                )
            return Finding(
                kind="ambiguous",
                severity="MEDIUM",
                method=method,
                path=path,
                expected=expected,
                actual=None,
                message=f"{phase}: unknown failure",
            )

        try:
            category_id = form_value(f"{base}/{sim}-scenario/form-details", "categories")
            method_type_id = form_value(f"{base}/{sim}-scenario/form-details", "methodTypes")

            domain_record_id = form_value(f"{base}/landing-page-template/form-details", "domainRecords", field="id")
            difficulty_type_id = form_value(f"{base}/landing-page-template/form-details", "difficultyTypes")
            extension_type_id = form_value(f"{base}/landing-page-template/form-details", "extensionTypes")
            parameter_type_id = form_value(f"{base}/landing-page-template/form-details", "parameterTypes")
            path_type_id = form_value(f"{base}/landing-page-template/form-details", "pathTypes")
            url_schema_type_id = form_value(f"{base}/landing-page-template/form-details", "urlSchemaTypes")
            landing_method_type_id = form_value(f"{base}/landing-page-template/form-details", "methodTypes")

            schedule_type_id = form_value(f"{base}/{sim}-campaign/form-details", "scheduleTypes")

            # Create landing-page-template
            resp, landing_body, step = request(
                "POST",
                f"{base}/landing-page-template",
                json_override={
                    "name": f"qa-e2e-{sim}-landing",
                    "subDomain": "qa",
                    "domainRecordId": domain_record_id,
                    "difficultyTypeId": difficulty_type_id,
                    "extensionTypeId": extension_type_id,
                    "parameterTypeId": parameter_type_id,
                    "pathTypeId": path_type_id,
                    "urlSchemaTypeId": url_schema_type_id,
                    "methodTypeId": landing_method_type_id,
                },
            )
            meta_out["steps"].append(step)
            if not resp or step.get("error") or (resp.status_code >= 400):
                sim_findings.append(failure_finding(phase="landing:create", step_meta=step))
                return False, meta_out, sim_findings
            created["landing_page_template_id"] = extract_resource_id(landing_body)

            # Create templates
            if sim in {"phishing", "quishing"}:
                resp, tmpl_body, step = request(
                    "POST",
                    f"{base}/email-templates",
                    json_override={
                        "CategoryResourceId": category_id,
                        "Name": f"qa-e2e-{sim}-email",
                        "Subject": "QA",
                        "FromAddress": "qa@example.com",
                        "FromName": "QA",
                        "Description": "QA smoke",
                        "Template": "x",
                    },
                )
                meta_out["steps"].append(step)
                if not resp or resp.status_code >= 400:
                    sim_findings.append(failure_finding(phase="template:create", step_meta=step))
                    return False, meta_out, sim_findings
                created["email_template_id"] = extract_resource_id(tmpl_body)

            if sim == "smishing":
                resp, txt_body, step = request(
                    "POST",
                    f"{base}/text-templates",
                    json_override={"Name": "qa-e2e-smishing-text", "Description": "QA smoke", "Template": "x"},
                )
                meta_out["steps"].append(step)
                if not resp or resp.status_code >= 400:
                    sim_findings.append(failure_finding(phase="text-template:create", step_meta=step))
                    return False, meta_out, sim_findings
                created["text_template_id"] = extract_resource_id(txt_body)

            if sim == "quishing":
                resp, qtmpl_body, step = request(
                    "POST",
                    f"{base}/quishing-templates",
                    json_override={
                        "CategoryResourceId": category_id,
                        "Name": "qa-e2e-quishing-template",
                        "Description": "QA smoke",
                        "Template": "x",
                    },
                )
                meta_out["steps"].append(step)
                if not resp or resp.status_code >= 400:
                    sim_findings.append(failure_finding(phase="quishing-template:create", step_meta=step))
                    return False, meta_out, sim_findings
                created["quishing_template_id"] = extract_resource_id(qtmpl_body)

            # Create scenario
            scenario_override: Dict[str, Any] = {
                "categoryId": category_id,
                "methodTypeId": method_type_id,
                "name": f"qa-e2e-{sim}-scenario",
                "landingPageTemplateId": created["landing_page_template_id"],
            }
            if sim in {"phishing", "quishing"}:
                scenario_override["emailTemplateId"] = created["email_template_id"]
            if sim == "smishing":
                scenario_override["textTemplateId"] = created["text_template_id"]
            if sim == "quishing":
                scenario_override["templateResourceId"] = created["quishing_template_id"]

            resp, scenario_body, step = request("POST", f"{base}/{sim}-scenario", json_override=scenario_override)
            meta_out["steps"].append(step)
            if not resp or resp.status_code >= 400:
                sim_findings.append(failure_finding(phase="scenario:create", step_meta=step))
                return False, meta_out, sim_findings
            created["scenario_id"] = extract_resource_id(scenario_body)

            # Create campaign
            camp_override: Dict[str, Any] = {"name": f"qa-e2e-{sim}-campaign", "scheduleTypeId": schedule_type_id}
            if sim == "phishing":
                camp_override["phishingScenarioResourceIds"] = [created["scenario_id"]]
            elif sim == "quishing":
                camp_override["quishingScenarioResourceIds"] = [created["scenario_id"]]
            else:
                camp_override["smishingScenarioResourceIds"] = [created["scenario_id"]]

            resp, camp_body, step = request("POST", f"{base}/{sim}-campaign", json_override=camp_override)
            meta_out["steps"].append(step)
            if not resp or resp.status_code >= 400:
                sim_findings.append(failure_finding(phase="campaign:create", step_meta=step))
                return False, meta_out, sim_findings
            created["campaign_id"] = extract_resource_id(camp_body)

            # Start job
            resp, start_body, step = request(
                "POST",
                f"{base}/{sim}-campaign-job/start/{{resourceId}}",
                path_params_override={"resourceId": created["campaign_id"]},
            )
            meta_out["steps"].append(step)
            if not resp or resp.status_code >= 400:
                sim_findings.append(failure_finding(phase="job:start", step_meta=step))
                return False, meta_out, sim_findings

            data = unwrap_data(start_body or {})
            if isinstance(data, dict) and "instanceGroup" in data:
                created["instance_group"] = data.get("instanceGroup")

            # Report summary (best effort)
            if created["instance_group"] is not None:
                resp, _, step = request(
                    "GET",
                    f"{base}/{sim}-campaign-job-report/summary/{{resourceId}}/{{instanceGroup}}",
                    path_params_override={"resourceId": created["campaign_id"], "instanceGroup": created["instance_group"]},
                )
                meta_out["steps"].append(step)
                if not resp or resp.status_code >= 400:
                    sim_findings.append(
                        failure_finding(phase="report:summary", step_meta=step)
                    )

            ok = True
            return ok, meta_out, sim_findings
        finally:
            cleanup_best_effort()

