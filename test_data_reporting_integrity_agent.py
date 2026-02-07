import pytest
import requests

from conftest import auth_headers
from qa_assert import assert_status_allowed
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    iter_operations,
    load_openapi,
    response_expects_json,
    requires_auth,
)

SPEC = load_openapi()
TAG_SET = {
    "Report",
    "ExecutiveReport",
    "PBIReport",
    "Dashboard",
}


def is_in_scope(tags):
    for t in tags:
        if t in TAG_SET:
            return True
        if t.endswith("CampaignJobReport"):
            return True
    return False


OPERATIONS = [
    op for op in iter_operations(SPEC)
    if op["method"] == "get" and is_in_scope(op["tags"])
]


@pytest.mark.parametrize("op", OPERATIONS)
def test_data_reporting_integrity_agent(op, base_url, session: requests.Session, auth_token, request_timeout):
    if not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set; skipping to avoid real HTTP calls")
    operation = op["operation"]
    path = op["path"]

    if requires_auth(operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    params = collect_parameters(op["path_item"], operation)
    path_params, query_params, header_params = build_params(SPEC, params)
    url = format_url(base_url, path, path_params)

    headers = {}
    headers.update(header_params)
    headers.update(auth_headers(auth_token) if requires_auth(operation, SPEC) else {})

    allowed_statuses, allow_any_2xx = expected_statuses(operation)
    if not allowed_statuses and not allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    response = session.get(
        url,
        params=query_params or None,
        headers=headers or None,
        timeout=request_timeout,
    )

    assert_status_allowed(
        status=response.status_code,
        allowed_statuses=allowed_statuses,
        allow_any_2xx=allow_any_2xx,
        label="reporting",
    )
    if response_expects_json(operation, response.status_code):
        response.json()
