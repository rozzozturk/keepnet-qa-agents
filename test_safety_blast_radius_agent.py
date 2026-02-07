import pytest
import requests

from conftest import auth_headers, require_state_changing
from qa_assert import assert_status_allowed
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    is_state_changing,
    iter_operations,
    load_openapi,
    minimal_request_body,
    requires_auth,
    response_expects_json,
)

SPEC = load_openapi()
OPERATIONS = [op for op in iter_operations(SPEC) if is_state_changing(op["method"])]


@pytest.mark.parametrize("op", OPERATIONS)
def test_safety_blast_radius_agent(op, base_url, session: requests.Session, auth_token, allow_state_changing, request_timeout):
    if not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set; skipping to avoid real HTTP calls")
    require_state_changing(allow_state_changing)

    operation = op["operation"]
    method = op["method"]
    path = op["path"]

    if requires_auth(operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    params = collect_parameters(op["path_item"], operation)
    path_params, query_params, header_params = build_params(SPEC, params)
    url = format_url(base_url, path, path_params)

    payload, content_type = minimal_request_body(SPEC, operation)
    headers = {}
    headers.update(header_params)
    headers.update(auth_headers(auth_token) if requires_auth(operation, SPEC) else {})
    if content_type:
        headers["Content-Type"] = content_type

    allowed_statuses, allow_any_2xx = expected_statuses(operation)
    if not allowed_statuses and not allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    response = session.request(
        method=method,
        url=url,
        params=query_params or None,
        json=payload if content_type == "application/json" else None,
        data=None if content_type == "application/json" else payload,
        headers=headers or None,
        timeout=request_timeout,
    )

    assert_status_allowed(
        status=response.status_code,
        allowed_statuses=allowed_statuses,
        allow_any_2xx=allow_any_2xx,
        label="state-changing",
    )
    if response_expects_json(operation, response.status_code):
        response.json()
