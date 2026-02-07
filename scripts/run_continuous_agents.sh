#!/usr/bin/env bash
set -euo pipefail

# Continuous runner: API + Auth + Spec + Risk (derived from pytest summary).
# Read-only only: state-changing stays OFF.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/qa_common.sh"

export ALLOW_STATE_CHANGING=0

# Defaults:
# - QA_POLL_INTERVAL_SECONDS=900 (15 min)
# - QA_AGENTS=api,auth,reporting
# - QA_NOTIFY_WEBHOOK_URL (optional)
# - QA_NOTIFY_MODE=fail|change|always (optional)

python3 "${SCRIPT_DIR}/qa_continuous.py"

