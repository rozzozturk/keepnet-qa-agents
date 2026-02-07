#!/usr/bin/env bash
set -euo pipefail

# Manual-only: seed + validate (E2E mini scenarios).
#
# - Seeds data behind explicit gates
# - Exports KEEPNET_SEED_PARAM_OVERRIDES for tests to consume via openapi_loader.build_params
# - Runs read-only suite afterwards

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# shellcheck disable=SC1090
source "${PROJECT_ROOT}/qa.env"

if [[ "${ALLOW_STATE_CHANGING:-0}" != "1" ]]; then
  echo "ERROR: Set ALLOW_STATE_CHANGING=1 to run seeding." >&2
  exit 2
fi
if [[ "${MANUAL_APPROVAL:-}" != "YES" ]]; then
  echo "ERROR: Set MANUAL_APPROVAL=YES to confirm seeding." >&2
  exit 2
fi

python3 "${PROJECT_ROOT}/seed/run_seed.py"

# If seed produced overrides, load and export as JSON for build_params override support.
SEED_FILE="${PROJECT_ROOT}/logs/state/seed_overrides.json"
if [[ -f "${SEED_FILE}" ]]; then
  export KEEPNET_SEED_PARAM_OVERRIDES="$(python3 -c \"import json;print(json.load(open('${SEED_FILE}','r'))['overrides'])\" 2>/dev/null || echo '')"
fi

# Validate (read-only) after seed. State-changing operations remain gated by tests themselves.
export ALLOW_STATE_CHANGING=0
python3 "${PROJECT_ROOT}/scripts/qa_runner.py" nightly

