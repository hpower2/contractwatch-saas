# ContractWatch — Production API & JSON Schema Contract Monitor

**ContractWatch** is a self-hostable B2B SaaS ($29–$99/mo) that continuously monitors production JSON APIs, automatically infers and pins strict JSON Schema Contracts on the first green check, detects breaking schema regressions in real time, and dispatches exact JSONPath diff alerts (`$.data.price: number -> string`) to Slack, Discord, Telegram, or HMAC-signed JSON webhooks.

Zero external Python runtime dependencies — built cleanly on Python 3 stdlib + SQLite WAL for sub-50MB Docker deployments and zero-maintenance reliability.

---

## Core Capabilities

1. **Continuous API & JSON Schema Contract Monitoring (SQLite WAL)**
   - Register `GET` / `POST` / `PUT` / `PATCH` endpoints with custom headers (sensitive headers auto-redacted in API/UI), request body, expected HTTP status, latency SLA (ms), and check interval.
   - **SSRF-Safe URL Validator** (`contractwatch/security.py`): blocks private, loopback, link-local, cloud metadata (`169.254.169.254`, `metadata.google.internal`), `.local`/`.internal`, non-HTTP(S) schemes, and embedded credentials, with DNS resolution verification.
   - **Automatic Contract Pinning**: On the first green check, infers a strict JSON Schema Contract (nested objects, merged array item schemas, numeric widening, nullability, required keys) and pins it as `v1`.

2. **Breaking-Change Diff & Regression Detector (`contractwatch/schema_engine.py`)**
   - **CRITICAL:** Required field removed (`FIELD_REMOVED`), field type flip (`TYPE_CHANGED`, e.g. `number -> string` or `boolean -> integer`), non-null became `null` (`NULL_REGRESSION`), HTTP 5xx / status mismatch, JSON parse failure.
   - **WARNING:** New unexpected field added (`UNEXPECTED_FIELD`), latency SLA breach (`> sla_ms`), TLS/SSL certificate expiring in `< 14 days`.
   - Computes rolling uptime %, `p50` / `p95` latency, 30-check sparklines, and full incident history per endpoint.

3. **1-Click Request Replay, Accept New Contract & Multi-Channel Alerts**
   - **1-Click Replay:** `POST /api/monitors/{id}/check`
   - **Accept New Contract:** `POST /api/monitors/{id}/accept-baseline` (pins the latest observed payload as `v(N+1)` and resolves open schema incidents)
   - **Webhook Dispatcher:** Slack Block Kit, Discord Embeds, Telegram Markdown, and HMAC-SHA256 Generic JSON payloads with exact JSONPath diffs and remediation hints.

4. **Dark-Mode SaaS Console (`/`) + Public Status Page (`/status-page`) + Polar.sh Licensing**
   - Built-in dark-mode dashboard for monitor management, schema tree inspection, breaking-change diff cards, latency sparklines, webhook settings, and Polar.sh license key activation.
   - Public Status Page at `/status-page` backed by `/api/public/status`.
   - Plan Tiers: **Free** ($0 — 3 monitors, 300s interval), **Pro** ($29/mo — 25 monitors, 60s interval), **Team** ($99/mo — 250 monitors, 15s interval).

---

## Quick Start

### Local (Zero Dependencies)
```bash
python3 -u run.py
# SaaS Console:       http://localhost:8080/
# Public Status Page: http://localhost:8080/status-page
# Health Check:       http://localhost:8080/healthz
```

### Docker Compose (Production / VPS)
```bash
git clone https://github.com/hpower2/contractwatch-saas.git
cd contractwatch-saas
docker compose up -d --build
```

### Run Test Suite
```bash
python3 -u -m unittest discover -s tests -v
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Dark-Mode SaaS Console |
| `GET` | `/status-page` | Public API Status Page |
| `GET` | `/healthz` | Container health check |
| `GET` | `/api/overview` | Global KPIs & plan quota |
| `GET` / `POST` | `/api/monitors` | List or create SSRF-validated monitor |
| `GET` / `PUT` / `DELETE` | `/api/monitors/{id}` | Inspect, update, or delete monitor |
| `POST` | `/api/monitors/{id}/check` | 1-click live request replay |
| `POST` | `/api/monitors/{id}/accept-baseline` | Pin latest payload as new contract baseline |
| `GET` | `/api/incidents` | List open & resolved contract incidents |
| `GET` / `POST` / `DELETE` | `/api/webhooks` | Manage Slack/Discord/Telegram/JSON webhooks |
| `POST` | `/api/webhooks/{id}/test` | Send test breaking-change alert |
| `GET` / `POST` | `/api/license`, `/api/license/activate` | Polar.sh license status & activation |
| `GET` | `/api/public/status` | Unauthenticated public status feed |
