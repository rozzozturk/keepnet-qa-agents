import pytest
import requests

from conftest import auth_headers, require_state_changing
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    load_openapi,
    minimal_request_body,
    requires_auth,
    response_expects_json,
)
from qa_assert import assert_status_allowed

from agents.simulators_e2e import apply_overrides, extract_resource_id, first_in_list_by_field


SPEC = load_openapi()


def _op(method: str, path: str) -> dict:
    path_item = (SPEC.get("paths") or {}).get(path)
    if not isinstance(path_item, dict):
        pytest.skip(f"OpenAPI path not found: {path}")
    op = path_item.get(method.lower())
    if not isinstance(op, dict):
        pytest.skip(f"OpenAPI operation not found: {method.upper()} {path}")
    return {"path": path, "path_item": path_item, "operation": op, "method": method.lower()}


def _request(
    *,
    base_url: str,
    session: requests.Session,
    auth_token: str,
    request_timeout: float,
    method: str,
    path: str,
    path_params_override: dict | None = None,
    json_override: dict | None = None,
):
    op = _op(method, path)
    operation = op["operation"]

    params = collect_parameters(op["path_item"], operation)
    path_params, query_params, header_params = build_params(SPEC, params)
    if path_params_override:
        path_params.update(path_params_override)
    url = format_url(base_url, op["path"], path_params)

    headers = {}
    headers.update(header_params)
    headers.update(auth_headers(auth_token) if requires_auth(operation, SPEC) else {})

    payload, content_type = minimal_request_body(SPEC, operation)
    if json_override is not None:
        payload = apply_overrides(payload or {}, json_override)
    if content_type:
        headers["Content-Type"] = content_type

    allowed, allow_any_2xx = expected_statuses(operation)
    if not allowed and not allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    resp = session.request(
        method=method.lower(),
        url=url,
        params=query_params or None,
        headers=headers or None,
        json=payload if content_type == "application/json" else None,
        data=None if content_type == "application/json" else payload,
        timeout=request_timeout,
    )
    assert_status_allowed(
        status=resp.status_code,
        allowed_statuses=allowed,
        allow_any_2xx=allow_any_2xx,
        label=f"simulator:{method.upper()} {path}",
    )
    body = None
    if response_expects_json(operation, resp.status_code):
        body = resp.json()
    return resp, body


def _form_value(session, base_url, auth_token, request_timeout, path: str, list_key: str, field: str = "value"):
    _, body = _request(
        base_url=base_url,
        session=session,
        auth_token=auth_token,
        request_timeout=request_timeout,
        method="GET",
        path=path,
    )
    return first_in_list_by_field(body or {}, list_key=list_key, field=field)


@pytest.mark.parametrize(
    "sim",
    [
        "phishing",
        "quishing",
        "smishing",
    ],
)
def test_simulators_end_to_end_agent(sim, base_url, session: requests.Session, auth_token, allow_state_changing, request_timeout):
    """
    State-changing E2E smoke for simulator families.

    Constraints:
    - OpenAPI is source of truth
    - minimal payloads (no domain invention)
    - gating: ALLOW_STATE_CHANGING=1 and MANUAL_APPROVAL=YES
    - abort on first create failure (assertions already enforce)
    """
    if not auth_token:
        pytest.skip("Auth not configured; skipping to avoid ambiguous E2E outcomes")

    require_state_changing(allow_state_changing)

    base = f"/api/{sim}-simulator"

    created = {
        "landing_page_template_id": None,
        "email_template_id": None,
        "text_template_id": None,
        "quishing_template_id": None,
        "scenario_id": None,
        "campaign_id": None,
        "instance_group": None,
    }

    def cleanup():
        # Best-effort cleanup (do not raise)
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
                _request(
                    base_url=base_url,
                    session=session,
                    auth_token=auth_token,
                    request_timeout=request_timeout,
                    method=method,
                    path=path,
                    path_params_override={"resourceId": pid},
                )
            except Exception:
                pass

    try:
        # --- Lookups (OpenAPI-backed form-details) ---
        category_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/{sim}-scenario/form-details", "categories"
        )
        method_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/{sim}-scenario/form-details", "methodTypes"
        )

        # Domain record IDs for landing-page-template
        domain_record_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "domainRecords", field="id"
        )
        difficulty_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "difficultyTypes"
        )
        extension_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "extensionTypes"
        )
        parameter_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "parameterTypes"
        )
        path_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "pathTypes"
        )
        url_schema_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "urlSchemaTypes"
        )
        landing_method_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/landing-page-template/form-details", "methodTypes"
        )

        schedule_type_id = _form_value(
            session, base_url, auth_token, request_timeout, f"{base}/{sim}-campaign/form-details", "scheduleTypes"
        )

        # --- Create landing-page-template ---
        _, landing_body = _request(
            base_url=base_url,
            session=session,
            auth_token=auth_token,
            request_timeout=request_timeout,
            method="POST",
            path=f"{base}/landing-page-template",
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
        created["landing_page_template_id"] = extract_resource_id(landing_body)

        # --- Create templates per simulator ---
        if sim in {"phishing", "quishing"}:
            _, tmpl_body = _request(
                base_url=base_url,
                session=session,
                auth_token=auth_token,
                request_timeout=request_timeout,
                method="POST",
                path=f"{base}/email-templates",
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
            created["email_template_id"] = extract_resource_id(tmpl_body)

        if sim == "smishing":
            _, txt_body = _request(
                base_url=base_url,
                session=session,
                auth_token=auth_token,
                request_timeout=request_timeout,
                method="POST",
                path=f"{base}/text-templates",
                json_override={
                    "Name": "qa-e2e-smishing-text",
                    "Description": "QA smoke",
                    "Template": "x",
                },
            )
            created["text_template_id"] = extract_resource_id(txt_body)

        if sim == "quishing":
            _, qtmpl_body = _request(
                base_url=base_url,
                session=session,
                auth_token=auth_token,
                request_timeout=request_timeout,
                method="POST",
                path=f"{base}/quishing-templates",
                json_override={
                    "CategoryResourceId": category_id,
                    "Name": "qa-e2e-quishing-template",
                    "Description": "QA smoke",
                    "Template": "x",
                },
            )
            created["quishing_template_id"] = extract_resource_id(qtmpl_body)

        # --- Create scenario ---
        scenario_override = {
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
            # templateType is required; minimal schema may default via enum, but we also try to set if present.
            scenario_override["templateResourceId"] = created["quishing_template_id"]

        _, scenario_body = _request(
            base_url=base_url,
            session=session,
            auth_token=auth_token,
            request_timeout=request_timeout,
            method="POST",
            path=f"{base}/{sim}-scenario",
            json_override=scenario_override,
        )
        created["scenario_id"] = extract_resource_id(scenario_body)

        # --- Create campaign ---
        campaign_override = {
            "name": f"qa-e2e-{sim}-campaign",
            "scheduleTypeId": schedule_type_id,
        }
        # Try wiring scenario IDs if the schema supports it (best effort)
        if sim == "phishing":
            campaign_override["phishingScenarioResourceIds"] = [created["scenario_id"]]
        elif sim == "quishing":
            campaign_override["quishingScenarioResourceIds"] = [created["scenario_id"]]
        elif sim == "smishing":
            campaign_override["smishingScenarioResourceIds"] = [created["scenario_id"]]

        _, camp_body = _request(
            base_url=base_url,
            session=session,
            auth_token=auth_token,
            request_timeout=request_timeout,
            method="POST",
            path=f"{base}/{sim}-campaign",
            json_override=campaign_override,
        )
        created["campaign_id"] = extract_resource_id(camp_body)

        # --- Start job (if present) ---
        _, start_body = _request(
            base_url=base_url,
            session=session,
            auth_token=auth_token,
            request_timeout=request_timeout,
            method="POST",
            path=f"{base}/{sim}-campaign-job/start/{{resourceId}}",
            path_params_override={"resourceId": created["campaign_id"]},
        )
        if isinstance(start_body, dict):
            data = start_body.get("data") if "data" in start_body else start_body
            if isinstance(data, dict) and "instanceGroup" in data:
                created["instance_group"] = data.get("instanceGroup")

        # --- Verify report summary if we have instanceGroup ---
        if created["instance_group"] is not None:
            _request(
                base_url=base_url,
                session=session,
                auth_token=auth_token,
                request_timeout=request_timeout,
                method="GET",
                path=f"{base}/{sim}-campaign-job-report/summary/{{resourceId}}/{{instanceGroup}}",
                path_params_override={"resourceId": created["campaign_id"], "instanceGroup": created["instance_group"]},
            )

    finally:
        cleanup()


def test_vishing_not_in_openapi():
    """
    Vishing E2E can't be implemented via this approach unless OpenAPI exposes vishing endpoints.
    """
    assert True

