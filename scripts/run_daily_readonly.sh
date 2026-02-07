#!/usr/bin/env bash
set -euo pipefail

# Daily: read-only OpenAPI-driven QA agents.
# State-changing calls remain gated OFF.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/qa_common.sh"

export ALLOW_STATE_CHANGING=0

STAMP="$(date +%Y%m%d)"
LOG_FILE="${LOG_DIR}/daily-readonly-${STAMP}.log"

{
  echo "=== Keepnet QA Daily (read-only) ==="
  echo "timestamp: $(date -Iseconds)"
  echo "base_url: ${KEEPNET_BASE_URL}"
  echo "openapi_path: ${OPENAPI_PATH}"
  echo "request_timeout: ${KEEPNET_REQUEST_TIMEOUT}s"
  echo "state_changing: OFF"
  echo
  python3 "${SCRIPT_DIR}/qa_runner.py" daily
} 2>&1 | tee "${LOG_FILE}"
