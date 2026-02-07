import os

import pytest
import requests

from conftest import auth_headers, require_state_changing
from qa_assert import assert_status_allowed
from rbac_policy import load_rbac_policy, rbac_expectation
from openapi_loader import (
    build_params,
    collect_parameters,
    expected_statuses,
    format_url,
    auth_expected_statuses,
    is_state_changing,
    iter_operations,
    load_openapi,
    minimal_request_body,
    qa_public,
    requires_auth,
)

SPEC = load_openapi()
OPERATIONS = [
    op for op in iter_operations(SPEC)
    if requires_auth(op["operation"], SPEC) and not qa_public(op["operation"])
]

_RBAC_POLICY = load_rbac_policy()
_ASSUMED_ROLE = os.getenv("KEEPNET_ASSUMED_ROLE", "").strip()
_RBAC_STRICT = os.getenv("QA_RBAC_STRICT", "0").lower() in {"1", "true", "yes"}


@pytest.mark.parametrize("op", OPERATIONS)
def test_auth_permission_regression_agent(op, base_url, session: requests.Session, auth_token, allow_state_changing, request_timeout):
    if not auth_token:
        pytest.skip("KEEPNET_TEST_TOKEN not set; skipping to avoid real HTTP calls")
    operation = op["operation"]
    method = op["method"]
    path = op["path"]

    if is_state_changing(method):
        require_state_changing(allow_state_changing)

    params = collect_parameters(op["path_item"], operation)
    path_params, query_params, header_params = build_params(SPEC, params)
    url = format_url(base_url, path, path_params)

    payload, content_type = minimal_request_body(SPEC, operation)
    headers = {}
    headers.update(header_params)
    if content_type:
        headers["Content-Type"] = content_type

    # no token -> 401/403 (or x-qa-auth-expected override)
    response_no_token = session.request(
        method=method,
        url=url,
        params=query_params or None,
        json=payload if content_type == "application/json" else None,
        data=None if content_type == "application/json" else payload,
        headers=headers or None,
        timeout=request_timeout,
    )
    no_token_allowed, no_token_allow_any = auth_expected_statuses(operation)
    assert_status_allowed(
        status=response_no_token.status_code,
        allowed_statuses=no_token_allowed,
        allow_any_2xx=no_token_allow_any,
        label="auth:no-token",
    )

    headers_with_auth = dict(headers)
    headers_with_auth.update(auth_headers(auth_token))
    response_with_token = session.request(
        method=method,
        url=url,
        params=query_params or None,
        json=payload if content_type == "application/json" else None,
        data=None if content_type == "application/json" else payload,
        headers=headers_with_auth or None,
        timeout=request_timeout,
    )

    rbac_mode = rbac_expectation(
        policy=_RBAC_POLICY,
        role=_ASSUMED_ROLE,
        method=method,
        path=path,
    )

    if rbac_mode == "deny":
        assert_status_allowed(
            status=response_with_token.status_code,
            allowed_statuses={403},
            allow_any_2xx=False,
            label="auth:rbac-deny",
        )
        return

    if rbac_mode == "allow":
        allowed, allow_any_2xx = expected_statuses(operation)
        if not allowed and not allow_any_2xx:
            pytest.skip("No explicit response status in spec")
        assert_status_allowed(
            status=response_with_token.status_code,
            allowed_statuses=allowed,
            allow_any_2xx=allow_any_2xx,
            label="auth:rbac-allow",
        )
        return

    # Fallback (no RBAC policy or no match):
    # - default tolerant (avoid false positives): only fail on 401
    # - QA_RBAC_STRICT=1 enforces spec status expectations
    if _RBAC_STRICT:
        allowed, allow_any_2xx = expected_statuses(operation)
        if not allowed and not allow_any_2xx:
            pytest.skip("No explicit response status in spec")
        assert_status_allowed(
            status=response_with_token.status_code,
            allowed_statuses=allowed,
            allow_any_2xx=allow_any_2xx,
            label="auth:rbac-strict",
        )
    else:
        assert response_with_token.status_code != 401
