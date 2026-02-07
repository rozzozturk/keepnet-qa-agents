## Keepnet OpenAPI-driven QA — Daily / Nightly Scheduling

### Amaç
- **Daily**: sadece read-only (güvenli) QA ajanları
- **Nightly**: sadece read-only (güvenli) QA ajanları (daha uzun log/izleme için)
- **State-changing**: *sadece manuel onayla* (`ALLOW_STATE_CHANGING=1` + `MANUAL_APPROVAL=YES`)

Her koşu sonunda pytest çıktısının en altında otomatik olarak:
- **Auth bypass** endpoint listesi
- **5xx / prod-risk** endpoint listesi
- **Spec expected ≠ actual** status fark listesi
ve kısa bir **risk summary** basılır.

### Gerekli environment değişkenleri
- `KEEPNET_BASE_URL` (**zorunlu**)
- OAuth2 client_credentials (önerilen):
  - `KEEPNET_OAUTH_CLIENT_ID` (**zorunlu**)
  - `KEEPNET_OAUTH_CLIENT_SECRET` (**zorunlu**)
  - `KEEPNET_OAUTH_SCOPE` (opsiyonel)
  - `KEEPNET_OAUTH_TOKEN_URL` (opsiyonel; default: `${KEEPNET_BASE_URL}/connect/token`)
- (Fallback / debug) `KEEPNET_TEST_TOKEN` (opsiyonel; secrets/loglarda basılmaz)
- `OPENAPI_PATH` (opsiyonel; yoksa `./swagger.json` veya `~/Downloads/swagger.json` aranır)
- `KEEPNET_REQUEST_TIMEOUT` (opsiyonel; default 30)
- `KEEPNET_ASSUMED_ROLE` (opsiyonel; RBAC beklentileri için)
- `KEEPNET_RBAC_POLICY_PATH` (opsiyonel; default: `config/rbac_policy.yaml`)
- `QA_RBAC_STRICT` (opsiyonel; `1` ise RBAC için spec beklentilerini zorlar)

OpenAPI QA extension seti için: `OPENAPI_QA_EXTENSIONS.md`.

### Önerilen local env dosyası (secrets içerir)
Projeye **commit etmeyin**. Örnek:

`qa.env`:
```bash
export KEEPNET_BASE_URL="https://test-api.devkeepnet.com"
export KEEPNET_OAUTH_CLIENT_ID="***REDACTED***"
export KEEPNET_OAUTH_CLIENT_SECRET="***REDACTED***"
export KEEPNET_OAUTH_SCOPE="api1" # örnek
export OPENAPI_PATH="$HOME/Downloads/swagger.json"
export KEEPNET_REQUEST_TIMEOUT="30"
```

### Script’ler
- Daily read-only: `scripts/run_daily_readonly.sh`
- Nightly read-only: `scripts/run_nightly_readonly.sh`
- Continuous (read-only): `scripts/run_continuous_agents.sh`
- Manual state-changing: `scripts/run_state_changing_manual.sh`
- Manual seed + validate: `scripts/run_seed_and_validate.sh`

İlk kez:
```bash
chmod +x scripts/*.sh
```

### launchd (macOS) ile scheduling
> launchd shell profile yüklemez. Bu yüzden `qa.env` gibi bir dosya ile export etmek en pratik yol.

1) Plist’leri yükle:
```bash
cp launchd/com.keepnet.qa.daily.plist ~/Library/LaunchAgents/
cp launchd/com.keepnet.qa.nightly.plist ~/Library/LaunchAgents/
cp launchd/com.keepnet.qa.continuous.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.keepnet.qa.daily.plist
launchctl load ~/Library/LaunchAgents/com.keepnet.qa.nightly.plist
launchctl load ~/Library/LaunchAgents/com.keepnet.qa.continuous.plist
```

2) Loglar:
- `logs/launchd-daily.*.log`
- `logs/launchd-nightly.*.log`
- `logs/launchd-continuous.*.log`
- ayrıca script’ler her gün için `logs/daily-readonly-YYYYMMDD.log` vb. üretir.

### Continuous runner ayarları
Environment ile:
- `QA_POLL_INTERVAL_SECONDS` (default: 900)
- `QA_AGENTS` (default: `api,auth,reporting`)
- `QA_NOTIFY_WEBHOOK_URL` (opsiyonel)
- `QA_NOTIFY_MODE` (`fail` | `change` | `always`)
- `SLACK_WEBHOOK_URL` (opsiyonel; low-noise verified alerts)

> Güncel model: Continuous artık “lightweight risk probe” çalıştırır (tam suite değil).
> Bu probe her koşuda JSON artefact ve max 5 satırlık özet üretir:
> `logs/artifacts/continuous/*.json` ve `logs/artifacts/continuous/*.summary.txt`

### Manuel state-changing koşu
```bash
export ALLOW_STATE_CHANGING=1
export MANUAL_APPROVAL=YES
./scripts/run_state_changing_manual.sh
```

### Seed + Domain DSL (manual)
`seed/` klasörü, kontrollü mini senaryolar için DSL iskeleti içerir.
Bu akış **default** olarak boş gelir ve endpoint icat etmez; OpenAPI’den doğruladığınız adımları ekledikçe değer kazanır.

- DSL: `seed/scenarios.yaml`
- Runner: `seed/run_seed.py`
- Seed sonrası doğrulama: `scripts/run_seed_and_validate.sh`

Seed runner, `logs/state/seed_overrides.json` üretir. `openapi_loader.build_params` bunu
`KEEPNET_SEED_PARAM_OVERRIDES` üzerinden okuyabildiği için, `{resourceId}` gibi parametreler
seed’lenmiş gerçek değerlerle doldurulabilir.
