import re

import pytest
import requests

from conftest import auth_headers, require_state_changing
from qa_assert import assert_status_allowed
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    iter_operations,
    load_openapi,
    minimal_request_body,
    requires_auth,
    response_expects_json,
)

SPEC = load_openapi()
TAGS = [
    "PhishingCampaign",
    "SmishingCampaign",
    "QuishingCampaign",
    "CallbackCampaign",
]


def path_param_names(path: str):
    return re.findall(r"\{([^}]+)\}", path)


def find_op(ops, method, path_param_count):
    for op in ops:
        if op["method"] != method:
            continue
        if len(path_param_names(op["path"])) == path_param_count:
            return op
    return None


def extract_param_value(data, param_name: str):
    if isinstance(data, dict) and param_name in data:
        return data[param_name]
    return None


@pytest.mark.parametrize("tag", TAGS)
def test_simulation_lifecycle_agent(tag, base_url, session: requests.Session, auth_token, allow_state_changing, request_timeout):
    if not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set; skipping to avoid real HTTP calls")
    ops = [op for op in iter_operations(SPEC) if tag in op["tags"]]
    if not ops:
        pytest.skip("No operations for tag")

    create_op = find_op(ops, "post", 0)
    list_op = find_op(ops, "get", 0)
    get_op = find_op(ops, "get", 1)
    delete_op = find_op(ops, "delete", 1)

    if not create_op or not list_op:
        pytest.skip("No shared lifecycle endpoints found")

    require_state_changing(allow_state_changing)

    # Create
    operation = create_op["operation"]
    if requires_auth(operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    params = collect_parameters(create_op["path_item"], operation)
    path_params, query_params, header_params = build_params(SPEC, params)
    url = format_url(base_url, create_op["path"], path_params)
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
        method="post",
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
        label="simulation:create",
    )

    created_data = None
    if response_expects_json(operation, response.status_code):
        created_data = response.json()

    # List
    list_operation = list_op["operation"]
    if requires_auth(list_operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    list_params = collect_parameters(list_op["path_item"], list_operation)
    list_path_params, list_query_params, list_header_params = build_params(SPEC, list_params)
    list_url = format_url(base_url, list_op["path"], list_path_params)
    list_headers = {}
    list_headers.update(list_header_params)
    list_headers.update(auth_headers(auth_token) if requires_auth(list_operation, SPEC) else {})

    list_allowed, list_allow_any_2xx = expected_statuses(list_operation)
    if not list_allowed and not list_allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    list_response = session.get(
        list_url,
        params=list_query_params or None,
        headers=list_headers or None,
        timeout=request_timeout,
    )
    assert_status_allowed(
        status=list_response.status_code,
        allowed_statuses=list_allowed,
        allow_any_2xx=list_allow_any_2xx,
        label="simulation:list",
    )
    if response_expects_json(list_operation, list_response.status_code):
        list_response.json()

    # Get/Delete by id if possible
    if created_data is None or not get_op or not delete_op:
        return

    id_param_name = path_param_names(get_op["path"])[0]
    id_value = extract_param_value(created_data, id_param_name)
    if id_value is None:
        return

    # Get by id
    get_operation = get_op["operation"]
    if requires_auth(get_operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    get_params = collect_parameters(get_op["path_item"], get_operation)
    get_path_params, get_query_params, get_header_params = build_params(SPEC, get_params)
    get_path_params[id_param_name] = id_value
    get_url = format_url(base_url, get_op["path"], get_path_params)
    get_headers = {}
    get_headers.update(get_header_params)
    get_headers.update(auth_headers(auth_token) if requires_auth(get_operation, SPEC) else {})

    get_allowed, get_allow_any_2xx = expected_statuses(get_operation)
    if not get_allowed and not get_allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    get_response = session.get(
        get_url,
        params=get_query_params or None,
        headers=get_headers or None,
        timeout=request_timeout,
    )
    assert_status_allowed(
        status=get_response.status_code,
        allowed_statuses=get_allowed,
        allow_any_2xx=get_allow_any_2xx,
        label="simulation:get",
    )
    if response_expects_json(get_operation, get_response.status_code):
        get_response.json()

    # Delete
    delete_operation = delete_op["operation"]
    if requires_auth(delete_operation, SPEC) and not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set")

    delete_params = collect_parameters(delete_op["path_item"], delete_operation)
    delete_path_params, delete_query_params, delete_header_params = build_params(SPEC, delete_params)
    delete_path_params[id_param_name] = id_value
    delete_url = format_url(base_url, delete_op["path"], delete_path_params)
    delete_headers = {}
    delete_headers.update(delete_header_params)
    delete_headers.update(auth_headers(auth_token) if requires_auth(delete_operation, SPEC) else {})

    delete_allowed, delete_allow_any_2xx = expected_statuses(delete_operation)
    if not delete_allowed and not delete_allow_any_2xx:
        pytest.skip("No explicit response status in spec")

    delete_response = session.request(
        method="delete",
        url=delete_url,
        params=delete_query_params or None,
        headers=delete_headers or None,
        timeout=request_timeout,
    )
    assert_status_allowed(
        status=delete_response.status_code,
        allowed_statuses=delete_allowed,
        allow_any_2xx=delete_allow_any_2xx,
        label="simulation:delete",
    )
