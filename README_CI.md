## Keepnet QA — CI (GitHub Actions) Kurulumu

Bu repo, OpenAPI-driven QA ajanlarını **scheduled** (daily/nightly) ve **manuel onaylı state-changing** olarak çalıştıracak GitHub Actions workflow’ları içerir.

### Workflow’lar
- `keepnet-qa-daily-readonly`: her gün, **read-only**, `ALLOW_STATE_CHANGING=0`
- `keepnet-qa-nightly-readonly`: her gece, **read-only**, `ALLOW_STATE_CHANGING=0`
- `keepnet-qa-continuous-pulse`: **15 dakikada bir** read-only pulse (GitHub cron ile “yakın-sürekli”)
- `keepnet-qa-manual-state-changing`: sadece **workflow_dispatch** ve input `YES` ile, `ALLOW_STATE_CHANGING=1`

Her koşu sonunda pytest çıktısında **tek sayfalık executive summary** otomatik basılır:
- 5xx / **prod-risk**
- **auth bypass** (401 beklenirken 2xx)
- **RBAC mismatch** (expected 2xx, got 403)
- **spec drift candidates** (expected ≠ actual)

### GitHub Secrets
Repo Settings → Secrets and variables → Actions → Secrets:

- `KEEPNET_BASE_URL` (**zorunlu**)
- `KEEPNET_OAUTH_CLIENT_ID` (**zorunlu**)
- `KEEPNET_OAUTH_CLIENT_SECRET` (**zorunlu**)
- `KEEPNET_OAUTH_SCOPE` (opsiyonel)
- `KEEPNET_OAUTH_TOKEN_URL` (opsiyonel; default: `${KEEPNET_BASE_URL}/connect/token`)
- `QA_NOTIFY_WEBHOOK_URL` (opsiyonel; sadece **yeni risk** veya **severity artışı** olursa tetiklenir)
- `SLACK_WEBHOOK_URL` (opsiyonel; sadece **doğrulanmış** auth-bypass / repeatable 5xx / repeatable timeout için)
- OpenAPI sağlama:
  - Tercih 1: `swagger.json`’ı repo köküne commit edin
  - Tercih 2: `OPENAPI_URL` secret’ı verin (CI run’ında indirilecek)

### Manuel state-changing koşu
Actions → `keepnet-qa-manual-state-changing` → Run workflow
- input olarak **`YES`** girilmezse job **çalışmaz**.

### Güvenlik
- Token’lar **in-memory** tutulur ve pytest çıktısında **asla** yazdırılmaz.
- Workflow adımlarında secret’lar echo edilmez.

