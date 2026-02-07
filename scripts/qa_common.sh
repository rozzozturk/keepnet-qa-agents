#!/usr/bin/env bash
set -euo pipefail

# Common runtime config for scheduled QA runs.
# - Does NOT print secrets.
# - Fails fast on missing required inputs.

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="${PROJECT_ROOT}/logs"

mkdir -p "${LOG_DIR}"

# Optional: source local env file (do NOT commit secrets).
# You can set QA_ENV_FILE to an absolute path for launchd/CI.
QA_ENV_FILE="${QA_ENV_FILE:-${PROJECT_ROOT}/qa.env}"
if [[ -f "${QA_ENV_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${QA_ENV_FILE}"
fi

# Required
: "${KEEPNET_BASE_URL:?KEEPNET_BASE_URL is required}"

# OpenAPI source of truth
if [[ -z "${OPENAPI_PATH:-}" ]]; then
  if [[ -f "${PROJECT_ROOT}/swagger.json" ]]; then
    export OPENAPI_PATH="${PROJECT_ROOT}/swagger.json"
  elif [[ -f "${HOME}/Downloads/swagger.json" ]]; then
    export OPENAPI_PATH="${HOME}/Downloads/swagger.json"
  fi
fi

if [[ -z "${OPENAPI_PATH:-}" || ! -f "${OPENAPI_PATH}" ]]; then
  echo "ERROR: OpenAPI file not found. Set OPENAPI_PATH or place swagger.json in project root." >&2
  exit 2
fi

# Ensure OPENAPI_PATH is available to python runner.
export OPENAPI_PATH

# Auth configuration:
# - Preferred: OAuth2 client_credentials (KEEPNET_OAUTH_CLIENT_ID + KEEPNET_OAUTH_CLIENT_SECRET)
# - Fallback: static token (KEEPNET_TEST_TOKEN) for local debugging
has_static_token=0
has_client_creds=0
if [[ -n "${KEEPNET_TEST_TOKEN:-}" ]]; then
  has_static_token=1
fi
if [[ -n "${KEEPNET_OAUTH_CLIENT_ID:-}" && -n "${KEEPNET_OAUTH_CLIENT_SECRET:-}" ]]; then
  has_client_creds=1
fi

if [[ "${has_static_token}" -eq 0 && "${has_client_creds}" -eq 0 ]]; then
  echo "ERROR: Missing auth config. Set KEEPNET_OAUTH_CLIENT_ID + KEEPNET_OAUTH_CLIENT_SECRET (preferred) or KEEPNET_TEST_TOKEN." >&2
  exit 2
fi

# Default timeout
export KEEPNET_REQUEST_TIMEOUT="${KEEPNET_REQUEST_TIMEOUT:-30}"

export PYTHONUNBUFFERED=1
