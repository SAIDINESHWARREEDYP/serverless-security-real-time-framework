# Final Production Deployment Checklist

Follow steps in exact sequential order. Do **not** skip D1 backups or deploy Public Worker before Admin Worker.

---

## Phase 1 — Local Closure & Preflight (Offline Safe)

- [ ] **1.1** Confirm clean local codebase verification:
  ```bash
  npm run lint
  npm test
  npm run build
  ```
- [ ] **1.2** Verify no secrets exist in repository or built client bundles:
  ```bash
  npm run test:secrets
  ```
- [ ] **1.3** Inspect local legacy audit state read-only (optional diagnostic; do **not** run `--apply` on live data without explicit operator approval):
  ```bash
  npm run audit:baseline -- --inspect
  ```
- [ ] **1.4** Run unified local preflight & guided offline assessment:
  ```bash
  npm run production:preflight -- --offline
  npm run production:setup -- --offline --skip-tests --skip-build
  ```

---

## Phase 2 — Google Cloud & Gmail OAuth Preparation (`GMAIL_OAUTH_SETUP.md`)

- [ ] **2.1** In Google Cloud Console -> **Credentials**, create/select a **Web application** OAuth 2.0 Client.
- [ ] **2.2** Under **Authorized redirect URIs**, register exact callback URL(s) (never append `"Copy"` or trailing slash):
  - Dev Preview: `https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
  - Pre-Prod Preview: `https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
  - Production Workers (if applicable): `https://<your-worker-host>/api/oauth/gmail/callback`
- [ ] **2.3** Enable **Gmail API** on the project (`gmail.googleapis.com`).
- [ ] **2.4** On **OAuth consent screen** (Testing mode), add designated Admin Gmail sender `saidineshreddyp255@gmail.com` under **Test users** (plus `saidineshwar97@gmail.com` if testing user-facing flows) and include scope `https://www.googleapis.com/auth/gmail.send`.
- [ ] **2.5** Generate strict 32-byte AES-256-GCM encryption key:
  ```bash
  npm run final:gmail-check -- --generate-key
  ```
- [ ] **2.6** Verify local `.env` / server Gmail configuration passes `npm run final:gmail-check` with zero `FAIL` items.

---

## Phase 3 — Cloudflare Workers, D1 UUID & Secrets (`CLOUDFLARE_PRODUCTION_SETUP.md`)

- [ ] **3.1** Authenticate Wrangler on your deployment machine:
  ```bash
  npx wrangler login
  npx wrangler whoami
  ```
- [ ] **3.2** Create or inspect Cloudflare D1 database `serverless-security-d1`:
  ```bash
  npx wrangler d1 info serverless-security-d1
  ```
- [ ] **3.3** Replace the placeholder `database_id` (`703e0f39-d179-43c1-9c95-2ba30aef99c4`) in **both** `wrangler.jsonc` and `wrangler.admin.jsonc` with the real Cloudflare D1 UUID.
- [ ] **3.4** Upload secrets via Wrangler `secret put` (**never** embed secrets in `wrangler.jsonc` / `wrangler.admin.jsonc`):
  - Public Worker (`--config wrangler.jsonc`): `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_TOKEN_ENCRYPTION_KEY`, `EMAIL_FROM`, `GOOGLE_OAUTH_REDIRECT_URI` (plus optional `GEMINI_API_KEY`, `INITIAL_ADMIN_PASSWORD`, `ADMIN_LOGIN_SECRET`).
  - Admin Worker (`--config wrangler.admin.jsonc`): **0 required secrets** (least privilege — uses `DB` & `ADMIN_SESSION_DO` bindings; optional `CF_ACCESS_TEST_SECRET` / `CF_ACCESS_JWKS_JSON` only if Access perimeter verification is enabled).
- [ ] **3.5** Confirm Cloudflare readiness:
  - **Bash:** `bash scripts/deployment/cloudflare-check.sh` (or `npm run final:cloudflare-check`)
  - **PowerShell:** `pwsh -File scripts/deployment/cloudflare-check.ps1`

---

## Phase 4 — Remote D1 Backup, Disposable Recovery Test & Controlled Schema Migrations

- [ ] **4.1** Export a timestamped remote D1 SQL backup before any schema changes (verifies SQL structure + SHA-256 and automatically stops cleanly before applying migrations):
  ```bash
  npm run production:backup
  # Or shell wrapper: bash scripts/deployment/backup.sh / pwsh -File scripts/deployment/backup.ps1
  ```
- [ ] **4.2** Confirm `backups/d1_serverless-security-d1_<UTC>.sql` exists, verify its SHA-256 digest, and test snapshot restoration strictly inside a disposable temporary SQLite database:
  ```bash
  npx tsx scripts/automation/backupAndMigrations.ts --test-restore=backups/<snapshot>.sql
  ```
- [ ] **4.3** Review pending migrations printed by `production:backup` (`0001` through `0011`), then apply deliberately (or via `production:deploy` bound approval `APPROVE PRODUCTION MIGRATIONS`):
  ```bash
  npx wrangler d1 migrations apply serverless-security-d1 --remote
  ```

---

## Phase 5 — Admin-First Worker Deployment & Live Activation

- [ ] **5.1** Dry-run the 15-step deployment script:
  ```bash
  npm run production:deploy -- --dry-run --skip-tests
  ```
- [ ] **5.2** Execute controlled deployment (or unified `npm run final:activate`), enter exact interactive bound approval phrases **`APPROVE TARGET DATABASE`**, **`APPROVE PRODUCTION MIGRATIONS`**, and **`I APPROVE PRODUCTION DEPLOYMENT`**, and confirm immediate pre-deploy D1 UUID revalidation passes:
  ```bash
  npm run production:deploy
  ```
  (Deploys `wrangler.admin.jsonc` -> `serverless-securityverification-admin` **first**, then `wrangler.jsonc` -> `serverless-securityverification`.)
- [ ] **5.3** Sign in as `secops_admin` in the Admin Command Center on the deployed app URL, click **Connect Gmail Server Sender**, and complete Google consent for `saidineshreddyp255@gmail.com`.
- [ ] **5.4** Verify live Gmail connection and send an authorized probe email (requires explicit `APPROVE TEST EMAIL SEND`, plus separate `APPROVE INBOX READONLY CHECK` only if using `--verify-inbox`):
  ```bash
  npm run final:gmail-check -- --verify-connection --url=https://<deployed-host> --token=<admin_jwt>
  npm run final:gmail-check -- --send-test --url=https://<deployed-host> --token=<admin_jwt>
  ```
- [ ] **5.5** Run non-destructive remote smoke suite:
  ```bash
  npm run production:verify -- --url=https://<deployed-host> --token=<admin_jwt>
  ```

---

## Phase 6 — Emergency Rollback Instructions

If any post-deploy regression occurs:
1. **Worker Rollback:** Inspect prior versions with `npx wrangler deployments list --config wrangler.jsonc` (and `wrangler.admin.jsonc`) and roll back using `npx wrangler rollback --config wrangler.jsonc` / `wrangler.admin.jsonc`.
2. **D1 Restore (Only After Verifying Backup Integrity):** Re-import your pre-deploy snapshot from `backups/d1_serverless-security-d1_<UTC>.sql` via `npx wrangler d1 execute serverless-security-d1 --remote --file=backups/<snapshot>.sql`.
3. **Emergency Session Revocation:** Trigger the Admin Session DO panic revocation endpoint (`/api/admin-proxy/sessions/panic-revoke`) from an authenticated `secops_admin` session to immediately invalidate active sessions.
