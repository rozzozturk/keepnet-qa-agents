## OpenAPI QA Extensions (x-qa-*)

These extensions make automated QA more accurate and reduce false positives.

### Supported extensions

1) `x-qa-public` (operation)
- Type: boolean
- Meaning: treat operation as public even if `security` is present.
- Effect: auth-regression skips no-token failures for this op.

2) `x-qa-allowed-statuses` (operation)
- Type: list of ints or strings (`200`, `"204"`, `"2XX"`)
- Meaning: additional status codes considered valid for this operation.
- Effect: contract checks accept these codes.

3) `x-qa-auth-expected` (operation)
- Type: list of ints or strings (`401`, `"403"`, `"2XX"`)
- Meaning: acceptable statuses for **no-token** calls when auth is required.
- Default (if not set): `401` or `403`.

4) `x-qa-scenario` (operation)
- Type: object or list of objects
- Used by: `openapi-scenario` agent
- Example fields:
  - `name` (string): scenario name
  - `step` (string): step label (e.g., `create`, `list`, `get`)
  - `order` (int): step order (lower runs earlier)
  - `role` (string, optional): required role
  - `extract` (object): variables to extract from JSON (JSONPath-like notation)
  - `use` (object): variables to inject into request params/body
  - `assert` (object): lightweight response assertions

### Example snippet
```yaml
paths:
  /api/campaigns:
    post:
      security:
        - bearerAuth: []
      x-qa-scenario:
        name: campaign_lifecycle
        step: create
        order: 10
        extract:
          campaignId: "$.id"
      responses:
        "201":
          description: Created
  /api/campaigns/{campaignId}:
    get:
      security:
        - bearerAuth: []
      x-qa-scenario:
        name: campaign_lifecycle
        step: get
        order: 20
        use:
          campaignId: "$.campaignId"
      responses:
        "200":
          description: OK
```

### Notes
- `x-qa-scenario` does **not** execute requests by itself; it generates scenario definitions
  for agents or seed DSLs.
- Prefer updating the OpenAPI spec to reflect public endpoints; use `x-qa-public`
  only when you cannot change `security` quickly.
