## Keepnet QA - Agent Architecture (New)

This repo now contains an **agent-native** QA path in addition to pytest suites.
Agents are classes that return structured findings and metadata.

### Where to look
- Agents: `/Users/rozerinozturk/Desktop/keepnet QA/agents/`
- Runner: `/Users/rozerinozturk/Desktop/keepnet QA/scripts/agent_runner.py`

### How to run
```bash
export KEEPNET_BASE_URL="https://your-env"
export OPENAPI_PATH="$PWD/swagger.json"
export KEEPNET_OAUTH_CLIENT_ID="..."
export KEEPNET_OAUTH_CLIENT_SECRET="..."

python3 /Users/rozerinozturk/Desktop/keepnet QA/scripts/agent_runner.py --agents openapi-contract,auth-regression,openapi-scenario
```

### Current agents
- `openapi-contract`: Full OpenAPI contract sweep (read-only by default).
- `auth-regression`: No-token vs token checks + RBAC expectations.
- `openapi-scenario`: Generates scenario definitions from `x-qa-scenario` extensions.

### RBAC tuning (reduces false positives)
- `KEEPNET_ASSUMED_ROLE`: the role for the current token.
- `KEEPNET_RBAC_POLICY_PATH`: path to RBAC policy YAML (default: `config/rbac_policy.yaml`).
- `QA_RBAC_STRICT=1`: enforce spec status expectations when no RBAC policy matches.
