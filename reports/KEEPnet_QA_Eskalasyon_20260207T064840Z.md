# Keepnet QA — Teknik Eskalasyon (Tek Sayfa)

- **Environment**: `https://test-api.devkeepnet.com`
- **Run ts (UTC)**: `2026-02-07T06:48:40.684855+00:00`
- **Source artifact**: `logs/artifacts/agents/20260207T064840Z.json`

## 1) Deployment Risk Verdict
- **Verdict**: **BLOCKER**
- **Actionable risk counts**: prod-5xx=6 | auth-bypass=0 | timeout=0

## 2) Kritk Riskler (yalnız CONFIRMED)

### 2.1) Confirmed AUTH BYPASS (0)

### 2.2) Confirmed PROD-RISK 5XX (6)
- GET `/api/companies/get-current-time/{timeZoneId}` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- GET `/api/enrollments/{resourceId}/content` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- GET `/api/reports/ticket` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- GET `/api/system-users/mfa/setup` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- GET `/api/trainings/download-content` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- GET `/api/trainings/{resourceId}` exp=!=5xx act=[500, 500] — **evidence**: Repeatable 5xx observed (repeat=2).
- **Owner**: backend (+ platform/dependency)
- **Beklenen**: prereq eksikse 4xx/404; 5xx prod-risk

### 2.3) Confirmed TIMEOUT (0)

## 3) Kalite Bulguları (triage)
- **Spec-drift total**: 150
  - route drift candidates (404, non-param): 8
  - data-dependent candidates (404, path-param): 102
  - RBAC/spec mismatch (403): 29
  - validation mismatch (400): 10
  - other: 1

### 3.1) Route drift candidates (404 non-param) — örnekler
- GET `/api/companies/translated-email-templates` exp=[200] act=404
- GET `/api/dashboard/widgets` exp=[200] act=404
- GET `/api/google-user-provisioning` exp=[200] act=404
- GET `/api/google-user-provisioning/group` exp=[200] act=404
- GET `/api/google-user-provisioning/orgunit` exp=[200] act=404
- GET `/api/phishing-simulator/email-templates` exp=[200] act=404
- GET `/api/phishing-simulator/landing-page-template` exp=[200] act=404
- GET `/api/phishing-simulator/translated-email-templates` exp=[200] act=404
- **Owner**: backend routing + spec owner

### 3.2) Data-dependent candidates (404 path-param) — örnekler
- GET `/api/analysis-engines/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/campaign-job-report/search-email-activity/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/campaign-job-report/summary/target-groups/{resourceId}/{instanceGroup}` exp=[200] act=404
- GET `/api/callback-simulator/campaign-job-report/summary/{resourceId}/{instanceGroup}` exp=[200] act=404
- GET `/api/callback-simulator/campaign/preview/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/campaign/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/email-template/download-attachment/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/email-template/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/scenario/preview/{resourceId}` exp=[200] act=404
- GET `/api/callback-simulator/scenario/{resourceId}` exp=[200] act=404
- **Owner**: QA seed + backend (404/400 contract netliği)

### 3.3) RBAC/spec mismatch (403) — örnekler
- GET `/api/certificates/{resourceId}` exp=[200] act=403
- GET `/api/languages` exp=[200] act=403
- GET `/api/mail-configurations/{providerName}/{resourceId}` exp=[200] act=403
- GET `/api/pbi/reports/{companyResourceId}` exp=[200] act=403
- GET `/api/pbi/reports/{companyResourceId}/{resourceId}` exp=[200] act=403
- GET `/api/phishing-simulator/phishing-campaign-job-report/summary/{resourceId}/{instanceGroup}/email-templates/{templateResourceId}` exp=[200] act=403
- GET `/api/phishing-simulator/phishing-campaign-job-report/summary/{resourceId}/{instanceGroup}/landing-page-template/{templateResourceId}` exp=[200] act=403
- GET `/api/phishing-simulator/phishing-campaign/preview/{smtpSettingResourceId}/{phishingScenarioResourceId}` exp=[200] act=403
- GET `/api/phishing-simulator/phishing-scenario/preview/{emailTemplateResourceId}/{landingPageTemplateResourceId}` exp=[200] act=403
- GET `/api/quishing-simulator/quishing-campaign-job-report/summary/{resourceId}/{instanceGroup}/email-templates/{templateResourceId}` exp=[200] act=403
- **Owner**: backend authz + spec (security overrides)

### 3.4) Validation mismatch (400) — örnekler
- GET `/api/callback-simulator/campaign-job-report/export/{resourceId}/{instanceGroup}` exp=[200] act=400
- GET `/api/companies/getcompany/{companyId}` exp=[200] act=400
- GET `/api/companies/teams-app/callback` exp=[200] act=400
- GET `/api/companies/teams-obo/callback` exp=[200] act=400
- GET `/api/companies/{companyId}/email-templates/{emailTemplateCategoryResourceId}/default` exp=[200] act=400
- GET `/api/googleoauth/callback` exp=[200] act=400
- GET `/api/lookups/{typeId}` exp=[200] act=400
- GET `/api/phishing-reporter/summary` exp=[200] act=400
- GET `/api/target-groups/upload/{transactionId}/search` exp=[200] act=400
- GET `/api/trainings/scorm` exp=[200] act=400
- **Owner**: backend validation + spec (required/param kaynakları)

## 4) Repro (token/secret loglamadan)
Aşağıdaki komutlar gerçek HTTP çağrıları yapar ama token’ı yazdırmaz.

### 4.1) Tek endpoint için kritik repro (2x auth + 2x no-auth)
```bash
source ./qa.env
# örnek: confirmed 5xx
bash scripts/repro_critical.sh "/api/reports/ticket"
```

### 4.2) Tüm GET/HEAD smoke (artefact üretir)
```bash
source ./qa.env
export ALLOW_STATE_CHANGING=0
python3 -u scripts/smoke_openapi.py
```

## 5) Net directive
- **Release confidence bloklu**: confirmed prod-5xx mevcut (BLOCKER).
- Öncelik: 5xx endpoint’lerinin root-cause + auth-bypass varsa enforce/spec-fix + ardından seed ile data-dependent azaltma.

