#!/usr/bin/env bash
set -euo pipefail

# Manual-only: allows state-changing OpenAPI operations.
#
# Safety gates:
# - Requires ALLOW_STATE_CHANGING=1
# - Requires MANUAL_APPROVAL=YES
#
# This prevents accidental execution from daily/nightly schedulers.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/qa_common.sh"

if [[ "${ALLOW_STATE_CHANGING:-0}" != "1" ]]; then
  echo "ERROR: Refusing to run. Set ALLOW_STATE_CHANGING=1 for state-changing tests." >&2
  exit 2
fi

if [[ "${MANUAL_APPROVAL:-}" != "YES" ]]; then
  echo "ERROR: Refusing to run. Set MANUAL_APPROVAL=YES to confirm manual execution." >&2
  exit 2
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
LOG_FILE="${LOG_DIR}/manual-state-changing-${STAMP}.log"

{
  echo "=== Keepnet QA Manual (state-changing ENABLED) ==="
  echo "timestamp: $(date -Iseconds)"
  echo "base_url: ${KEEPNET_BASE_URL}"
  echo "openapi_path: ${OPENAPI_PATH}"
  echo "request_timeout: ${KEEPNET_REQUEST_TIMEOUT}s"
  echo "state_changing: ON"
  echo
  python3 -m pytest -q -rs
} 2>&1 | tee "${LOG_FILE}"

