#!/usr/bin/env bash
set -euo pipefail

# Continuous mode: lightweight risk probe every 15 minutes.
# Must stay < 2 minutes and MUST NOT run full pytest suite.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/qa_common.sh"

export ALLOW_STATE_CHANGING=0

# Optional tuning
export QA_CONTINUOUS_MAX_REQUESTS="${QA_CONTINUOUS_MAX_REQUESTS:-15}"
export QA_CONTINUOUS_TIMEOUT_SECONDS="${QA_CONTINUOUS_TIMEOUT_SECONDS:-8}"

python3 "${SCRIPT_DIR}/qa_runner.py" continuous

