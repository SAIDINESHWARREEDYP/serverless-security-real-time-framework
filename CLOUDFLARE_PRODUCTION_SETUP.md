# Cloudflare Workers, D1 & Service Binding Production Setup

This application uses a **two-Worker defense-in-depth topology** sharing a single Cloudflare D1 database (`serverless-security-d1`) and cross-Worker Durable Object (`AdminSessionDO`):

| Component | Wrangler Config | Worker / Resource Name | Role |
|---|---|---|---|
| **Admin Worker** | `wrangler.admin.jsonc` | `serverless-securityverification-admin` | Privileged admin governance, session security diagnostics, mTLS/Access perimeter enforcement (`src/adminWorkerEntry.ts`) |
| **Public Edge Worker** | `wrangler.jsonc` | `serverless-securityverification` | Public API gateway, 15-step verification pipeline, OAuth callbacks, Service Binding `ADMIN_WORKER`, hosts `AdminSessionDO` (`src/worker.ts`) |
| **D1 Database** | Both configs | `serverless-security-d1` | Distributed SQLite storage across migrations `0001`–`0011` (`migrations/`) |

---

## 1. Authenticate Wrangler

**Bash & PowerShell:**
```bash
npx wrangler login
npx wrangler whoami
```
*(In CI/non-interactive shells, export `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` securely.)*

---

## 2. Provision / Inspect D1 & Replace Placeholder Database ID

Both `wrangler.jsonc` and `wrangler.admin.jsonc` currently contain the placeholder Applet ID:
`703e0f39-d179-43c1-9c95-2ba30aef99c4`

`npm run deploy:final`, `npm run final:backup`, and `npm run final:cloudflare-check` **intentionally fail closed** until that placeholder is replaced with a real Cloudflare D1 UUID.

1. Look up existing D1 database (or create on first setup):
   ```bash
   npx wrangler d1 info serverless-security-d1
   # Only if serverless-security-d1 does not yet exist on your Cloudflare account:
   npx wrangler d1 create serverless-security-d1
   ```
2. Copy the real 36-character `database_id` UUID printed by Wrangler and set `"database_id": "<real-uuid>"` inside **both** `wrangler.jsonc` and `wrangler.admin.jsonc` (keeping `"database_name": "serverless-security-d1"` and `"migrations_dir": "migrations"` unchanged).

---

## 3. Configure Worker Bindings & Secret Names

Verify bindings remain aligned across both configs:
- In `wrangler.jsonc`:
  - `services`: `[{ "binding": "ADMIN_WORKER", "service": "serverless-securityverification-admin" }]`
  - `durable_objects.bindings`: `[{ "name": "ADMIN_SESSION_DO", "class_name": "AdminSessionDO" }]`
  - `migrations`: `[{ "tag": "v1", "new_sqlite_classes": ["AdminSessionDO"] }]`
- In `wrangler.admin.jsonc`:
  - `durable_objects.bindings`: `[{ "name": "ADMIN_SESSION_DO", "class_name": "AdminSessionDO", "script_name": "serverless-securityverification" }]`

Set required secrets interactively via `wrangler secret put` (**never** store real secret values in `wrangler.jsonc` or `wrangler.admin.jsonc`; works identically in **Bash** and **Windows PowerShell**):

```bash
# Public Worker (wrangler.jsonc) — required secrets & runtime config:
npx wrangler secret put JWT_SECRET --config wrangler.jsonc
npx wrangler secret put AUDIT_ANCHOR_KEY --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_ID --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_SECRET --config wrangler.jsonc
npx wrangler secret put GMAIL_TOKEN_ENCRYPTION_KEY --config wrangler.jsonc
npx wrangler secret put EMAIL_FROM --config wrangler.jsonc
npx wrangler secret put GOOGLE_OAUTH_REDIRECT_URI --config wrangler.jsonc

# Optional Public Worker secrets:
# npx wrangler secret put GEMINI_API_KEY --config wrangler.jsonc
# npx wrangler secret put INITIAL_ADMIN_PASSWORD --config wrangler.jsonc
# npx wrangler secret put ADMIN_LOGIN_SECRET --config wrangler.jsonc

# Admin Worker (wrangler.admin.jsonc) — least-privilege secret isolation:
# Admin Worker ONLY accesses D1 (DB), AdminSessionDO, and optional Cloudflare Access perimeter
# verification. It NEVER needs JWT_SECRET, AUDIT_ANCHOR_KEY, GMAIL_*, or EMAIL_FROM.
# Optional (only if Cloudflare Access verification is enabled):
# npx wrangler secret put CF_ACCESS_TEST_SECRET --config wrangler.admin.jsonc
# npx wrangler secret put CF_ACCESS_JWKS_JSON --config wrangler.admin.jsonc
```

Confirm readiness before backup or deployment:
- **Bash:** `bash scripts/deployment/cloudflare-check.sh` (or `npm run final:cloudflare-check`)
- **PowerShell:** `pwsh -File scripts/deployment/cloudflare-check.ps1`

---

## 4. Safe D1 Backup & Migration Order

1. Export a non-overwriting timestamped SQL snapshot first (tool verifies SQL structure + SHA-256 and stops before applying migrations):
   - **Bash:** `bash scripts/deployment/backup.sh` (or `npm run final:backup`)
   - **PowerShell:** `pwsh -File scripts/deployment/backup.ps1`
2. Verify the generated file under `backups/d1_serverless-security-d1_<UTC>.sql` is non-empty and record its SHA-256 digest.
3. Inspect pending migrations printed by `final:backup` (`0001` through `0011`), then apply deliberately (or authorize `APPLY_PRODUCTION_MIGRATIONS` inside `npm run deploy:final`):
   ```bash
   npx wrangler d1 migrations apply serverless-security-d1 --remote
   ```
4. Confirm applied migrations:
   ```bash
   npx wrangler d1 execute serverless-security-d1 --remote --command="SELECT version, applied_at FROM schema_migrations ORDER BY version ASC;"
   ```

---

## 5. Admin-First Deployment Order

Because `serverless-securityverification` declares the `ADMIN_WORKER` Service Binding pointing to `serverless-securityverification-admin`, **always deploy `wrangler.admin.jsonc` first** (`deploy:final` enforces immediate pre-deploy `wrangler d1 info` UUID revalidation and exact confirmation phrase `I APPROVE PRODUCTION DEPLOYMENT`):

```bash
# Option A (Recommended controlled 15-step orchestrator — Bash & PowerShell):
npm run deploy:final

# Option B (Explicit manual commands):
npx wrangler deploy --config wrangler.admin.jsonc
npx wrangler deploy --config wrangler.jsonc
```

After deployment, run non-destructive smoke tests:
- **Bash:** `bash scripts/deployment/verify.sh --url=https://serverless-securityverification.<subdomain>.workers.dev`
- **PowerShell:** `pwsh -File scripts/deployment/verify.ps1 -Url https://serverless-securityverification.<subdomain>.workers.dev`
