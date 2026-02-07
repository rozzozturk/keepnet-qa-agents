#!/usr/bin/env bash
set -euo pipefail

# Critical endpoint repro harness (no token leaks).
#
# - Fetches a fresh OAuth2 client_credentials token from /connect/token
# - Stores token in-memory only
# - NEVER prints token
# - Avoids token in process list by passing Authorization header via stdin:
#   curl -K -   (curl config from stdin)
#
# Prereq: qa.env with OAuth client credentials.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# shellcheck disable=SC1090
source "${PROJECT_ROOT}/qa.env"

BASE="${KEEPNET_BASE_URL%/}"
TOKEN_URL="${KEEPNET_OAUTH_TOKEN_URL:-$BASE/connect/token}"
SCOPE="${KEEPNET_OAUTH_SCOPE:-}"

require_var() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "ERROR: missing env var: ${name}" >&2
    exit 2
  fi
}

require_var KEEPNET_BASE_URL
require_var KEEPNET_OAUTH_CLIENT_ID
require_var KEEPNET_OAUTH_CLIENT_SECRET

fetch_token() {
  curl -fsS "$TOKEN_URL" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "client_id=$KEEPNET_OAUTH_CLIENT_ID" \
    --data-urlencode "client_secret=$KEEPNET_OAUTH_CLIENT_SECRET" \
    ${SCOPE:+--data-urlencode "scope=$SCOPE"} \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])"
}

redact() {
  python3 - <<'PY'
import re,sys
s=sys.stdin.read()
s=re.sub(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+","<REDACTED_JWT>",s)
s=re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}","<REDACTED_EMAIL>",s)
print(s[:400])
PY
}

curl_noauth() {
  local url="$1"
  curl -sS -i -m 20 "$url" || true
}

curl_auth() {
  local url="$1"
  local token="$2"
  # curl config via stdin; token never appears in argv
  curl -sS -i -m 20 -K - "$url" <<EOF || true
header = "Authorization: Bearer ${token}"
EOF
}

call_twice() {
  local label="$1"
  local url="$2"
  local mode="$3"   # noauth|auth
  local token="${4:-}"

  echo "=== ${label} ==="
  for i in 1 2; do
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    local resp
    if [[ "$mode" == "auth" ]]; then
      resp="$(curl_auth "$url" "$token")"
    else
      resp="$(curl_noauth "$url")"
    fi

    local code ct body
    code="$(printf '%s' "$resp" | awk 'NR==1{print $2}')"
    ct="$(printf '%s' "$resp" | awk -F': ' 'BEGIN{IGNORECASE=1} /^Content-Type:/{print $2; exit}' | tr -d '\r')"
    body="$(printf '%s' "$resp" | awk 'BEGIN{p=0} /^\r?$/{p=1; next} {if(p) print}' | redact | tr '\n' ' ')"

    echo "[${ts}] try=${i} status=${code:-NA} content-type=${ct:-NA} body_snippet=${body}"
    sleep 0.4
  done
  echo
}

echo "env: base_url=${BASE} token_url=${TOKEN_URL} environment=test"

ACCESS_TOKEN="$(fetch_token)"

# 1) auth-bypass candidate (SAML metadata)
URL1="${BASE}/api/companies/saml-settings/download-metadata"
call_twice "NO_AUTH /download-metadata" "$URL1" "noauth"
call_twice "WITH_AUTH /download-metadata" "$URL1" "auth" "$ACCESS_TOKEN"

# 2) auth-bypass candidate (country timezones)
URL2="${BASE}/api/lookups/country-timezones"
call_twice "NO_AUTH /country-timezones" "$URL2" "noauth"
call_twice "WITH_AUTH /country-timezones" "$URL2" "auth" "$ACCESS_TOKEN"

# 3) 5xx candidate (MFA setup)
URL3="${BASE}/api/system-users/mfa/setup"
call_twice "NO_AUTH /mfa/setup" "$URL3" "noauth"
call_twice "WITH_AUTH /mfa/setup" "$URL3" "auth" "$ACCESS_TOKEN"

# 4) 5xx candidate (training download-content)
URL4="${BASE}/api/trainings/download-content"
call_twice "NO_AUTH /trainings/download-content" "$URL4" "noauth"
call_twice "WITH_AUTH /trainings/download-content" "$URL4" "auth" "$ACCESS_TOKEN"

