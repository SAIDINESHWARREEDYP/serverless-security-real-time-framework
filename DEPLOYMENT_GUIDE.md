# Production & Cloudflare Edge Deployment Guide

## 1. Prerequisites
- **Node.js**: v20.0.0 or later
- **Package Manager**: `npm`
- **Cloudflare CLI** (for Workers + D1 deployment): `wrangler` (`npx wrangler --version`)

> **Verification Scope Note**: Offline sandbox environments validate the Worker TypeScript bundle (`esbuild`) and local SQLite-backed D1 emulation (`D1Database.prepare/bind/batch`), not live remote Cloudflare infrastructure. Execute Sections 4–6 against your Cloudflare account to verify remote Worker + D1 persistence and concurrency.

---

## 2. Environment & Anchor Key Configuration

Copy `.env.example` to `.env` for Node/Express deployments:

```bash
PORT=3000
NODE_ENV=production
JWT_SECRET=<at_least_32_char_random_hex_secret>
AUDIT_ANCHOR_KEY=<at_least_32_char_dedicated_anchor_hmac_secret>
AUDIT_ANCHOR_KEY_ID=anchor-v1
AUDIT_ANCHOR_PREVIOUS_KEYS=""
GMAIL_CLIENT_ID=<google_web_oauth_client_id.apps.googleusercontent.com>
GMAIL_CLIENT_SECRET=<google_web_oauth_client_secret>
GMAIL_TOKEN_ENCRYPTION_KEY=<exact_64_hex_or_32_byte_base64_key>
GMAIL_TOKEN_ENCRYPTION_KEY_ID=k1
GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS=""
EMAIL_FROM=saidineshreddyp255@gmail.com
GOOGLE_OAUTH_REDIRECT_URI=https://<your-deployed-host>/api/oauth/gmail/callback
```

For Cloudflare Workers (`wrangler secret put` — applies identically in **Bash** and **Windows PowerShell**; never store real secrets in `wrangler.jsonc` or `wrangler.admin.jsonc`):

```bash
# Public Worker (wrangler.jsonc) — required secrets & runtime config:
npx wrangler secret put JWT_SECRET --config wrangler.jsonc
npx wrangler secret put AUDIT_ANCHOR_KEY --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_ID --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_SECRET --config wrangler.jsonc
npx wrangler secret put GMAIL_TOKEN_ENCRYPTION_KEY --config wrangler.jsonc
npx wrangler secret put EMAIL_FROM --config wrangler.jsonc
npx wrangler secret put GOOGLE_OAUTH_REDIRECT_URI --config wrangler.jsonc

# Optional Public Worker secrets (only enable features you use):
# npx wrangler secret put GEMINI_API_KEY --config wrangler.jsonc
# npx wrangler secret put INITIAL_ADMIN_PASSWORD --config wrangler.jsonc
# npx wrangler secret put ADMIN_LOGIN_SECRET --config wrangler.jsonc

# Admin Worker (wrangler.admin.jsonc) — least-privilege isolation:
# Uses DB + ADMIN_SESSION_DO bindings only; requires ZERO JWT/HMAC/Gmail secrets.
# Only set CF_ACCESS_TEST_SECRET / CF_ACCESS_JWKS_JSON if Access perimeter verification is enabled:
# npx wrangler secret put CF_ACCESS_TEST_SECRET --config wrangler.admin.jsonc
```

*(Note: Non-secret config values `GMAIL_CLIENT_ID`, `EMAIL_FROM`, and `GOOGLE_OAUTH_REDIRECT_URI` may alternatively be placed in Worker runtime config, while `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_CLIENT_SECRET`, and `GMAIL_TOKEN_ENCRYPTION_KEY` must always be stored via `wrangler secret put`.)*

Never commit plaintext secrets or expose `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_CLIENT_SECRET`, or `GMAIL_TOKEN_ENCRYPTION_KEY` to client bundles or logs. In production (`NODE_ENV=production` / `ENVIRONMENT=production`), destructive endpoints (`/api/system/reset`, `/api/system/clearLogs`, `/api/v1/audit/clear`) are locked fail-closed with HTTP `403`.

---

## 3. Local & Containerized Build & Run

```bash
npm install
npm run build
npm start
```

---

## 4. Cloudflare Workers & Remote D1 Deployment Verification

Apply **all** D1 migrations (`0001` through `0011`) in strict numerical order before serving traffic:

**Bash (Linux/macOS/Git Bash):**
```bash
# 1. Authenticate & inspect or create remote D1 database (serverless-security-d1)
npx wrangler login
npx wrangler d1 info serverless-security-d1
# First-time setup only:
# npx wrangler d1 create serverless-security-d1

# 2. Replace placeholder database_id (703e0f39-d179-43c1-9c95-2ba30aef99c4) in BOTH
#    wrangler.jsonc and wrangler.admin.jsonc with your real D1 UUID, then verify readiness:
bash scripts/deployment/cloudflare-check.sh

# 3. Export timestamped remote D1 SQL backup + SHA-256 verification (stops before applying migrations):
bash scripts/deployment/backup.sh

# 4. Controlled 15-step deploy (bound approvals + Admin Worker first + Public Worker second):
#    Requires typing exact phrase: I APPROVE PRODUCTION DEPLOYMENT
npm run deploy:final
```

**Windows PowerShell:**
```powershell
npx wrangler login
npx wrangler d1 info serverless-security-d1
pwsh -File scripts/deployment/cloudflare-check.ps1
pwsh -File scripts/deployment/backup.ps1
npm run deploy:final
```

Or step-by-step manual D1 inspection & Admin-first deployment (Bash or PowerShell):
```bash
npx wrangler d1 migrations apply serverless-security-d1 --remote
npx wrangler d1 execute serverless-security-d1 --remote --command="SELECT version, applied_at FROM schema_migrations ORDER BY version ASC;"
npx wrangler deploy --config wrangler.admin.jsonc
npx wrangler deploy --config wrangler.jsonc
```

---

## 5. Legacy Audit Baseline & Key Rotation Procedures

### A. Inspect & Seal Archived Legacy History (Never Alters Historical Rows)
If an upgraded database contains historical rows created prior to full-ledger SHA-256 hash chaining:

```bash
# Dry-run inspection (reports suggested cutoff & broken rows without mutating DB)
npm run audit:baseline -- --inspect

# Seal archived legacy rows up to suggested cutoff & establish a verified modern epoch
npm run audit:baseline -- --apply --admin=secops_admin
```

Or via authenticated Administrator API:
- `POST /api/v1/audit/baseline-legacy` (body: `{ cutoffMaxId?, epochLabel?, reason? }`)

### B. Audit Chain Anchor Key Rotation
To rotate the HMAC signing key protecting `audit_chain_anchor`:
1. Configure `AUDIT_ANCHOR_PREVIOUS_KEYS="anchor-v1:<old_secret>"` if supplying an external secret so historical `audit_ledger_epochs` records continue verifying.
2. Call `POST /api/v1/audit/rotate-anchor-key` as an Administrator (`newKeyId`, optional `newSecret`).

---

## 6. Remote Post-Deployment Verification Checklist

Run against your deployed `https://<worker-subdomain>.workers.dev` URL:

1. **Health & D1 Connectivity**: `GET /api/system/health` -> HTTP `200`, `isConnected: true`.
2. **Remote Persistence & Audit Chain Integrity**:
   - Authenticate via `POST /api/login` + `POST /api/auth/mfa/verify`.
   - Trigger traffic via `POST /api/getDashboardMetrics`, then query `GET /api/v1/audit/verify-chain`.
   - Confirm `chainIntact: true` (or `VERIFIED_EPOCH_WITH_ARCHIVED_LEGACY` if legacy epochs are sealed) and `anchorVerified: true`.
3. **Recovery-Code Concurrency on Remote D1**:
   - Trigger parallel `POST /api/auth/mfa/enroll-challenge` calls during enrollment and confirm identical recovery code set / single-use CAS consumption under parallel verify retries.
