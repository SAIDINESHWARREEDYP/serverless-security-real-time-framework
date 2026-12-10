# Pre-Production Readiness Checklist — Serverless Security Verification Framework

**Current Release Decision:** **BLOCKED / NO-GO FOR PRODUCTION DEPLOYMENT**  
**Workspace Root:** `/app/applet` (Remote Sandbox) / Operator Local Windows Workstation  
**Baseline Integrity Reference:** `server/data/security_framework.sqlite` (`size=4763648`, `sha256=026d0e45d530486b0440a6c6276a07e474ac57f3eea960219eb2a882cb290d03`)

> **Governance Rule:** Keep every milestone below as a **separate explicit approval**. Local/mocked/simulated `PASS` results (`19/19` suites) do **not** certify production readiness, live Cloudflare infrastructure, or external services.

---

## Current Verification Snapshot

| Area | Current Status | Scope | Notes |
|---|---|---|---|
| Local Code, Typecheck, Builds & 19 Test Suites | **PASS** *(Local/Mock/Sim)* | `npm run lint`, `npm run build`, `npm test` | Verified locally; Worker/DO/Gmail/Gemini/Firebase integrations are mocked or simulated. |
| Historical Audit Ledger Row Diagnosis (`1,861` rows) | **PASS** *(Explained)* | `id 1..5303` | `52` failing rows explained (`1..28` NULL prefix, `29..50` timestamp format shift, `446`/`589` pruning breaks); `589..5303` (`1,347` rows) chain intact. |
| Audit Chain Anchor HMAC (`audit_chain_anchor`) | **UNRESOLVED** | `id=1`, `key_id="AUDIT_ANCHOR_KEY"` | Original archived `AUDIT_ANCHOR_KEY` not yet supplied to read-only verification. |
| Local Wrangler CLI Package | **PASS** *(Sandbox)* | `wrangler@4.171.1` (`package.json:73`, `bun.lock`) | Installed in `/app/applet`; Windows workstation requires `bun install` + browser login. |
| Cloudflare Account Auth & Existing Worker States | **BLOCKED** | Workstation OAuth | Headless remote container cannot complete `http://localhost:8976` browser OAuth callback. |
| Real Cloudflare D1 Database UUID | **BLOCKED** | `wrangler.jsonc:11`, `wrangler.admin.jsonc:11` | Still holds AI Studio placeholder `703e0f39-d179-43c1-9c95-2ba30aef99c4`. |
| Remote D1 Backup & Migration History (`0001..0012`) | **BLOCKED** | Remote Cloudflare D1 | Dependent on authenticated D1 UUID confirmation + explicit backup approval. |
| Live External Integrations (CF, D1, DO, Gmail, Gemini, Firebase) | **NOT VERIFIED** | Production | Requires post-deploy live verification after all prior gates pass. |

---

## Prioritized Pre-Production Milestone Tasks

### P1 — Read-Only Audit Anchor Verification *(Critical — Cryptographic Ledger Trust)*
**Goal:** Determine whether `audit_chain_anchor` (`id=1`, `head_id=5303`, `record_count=1861`, `key_id="AUDIT_ANCHOR_KEY"`, `previous_key_id="anchor-v1"`, `rotated_at="2026-12-02T11:57:55.696Z"`) verifies against the original archived `AUDIT_ANCHOR_KEY` without modifying any record or forging keys.

- [ ] **Check DB SHA-256 before inspection:** Confirm `server/data/security_framework.sqlite` matches `026d0e45d530486b0440a6c6276a07e474ac57f3eea960219eb2a882cb290d03`.
- [ ] **Execute strictly read-only (`{ readOnly: true }` / `SQLITE_OPEN_READONLY`) verification only** after operator approval (note: no checked-in script exists in `scripts/` yet; **do NOT** use `npm run audit:baseline -- --inspect` because importing `server/db.ts:258` opens SQLite read-write), using a standalone Node >=22 `node:sqlite` `DatabaseSync` script matching **exact source rules**:
  - Key derivation: `HMAC-SHA256(rawSecret, "serverless-security:audit-chain-anchor:v1")` (`server/config/env.ts:48–53`), with **no** `JWT_SECRET` fallback and **no** speculative derivations.
  - Anchor HMAC message: `${genesis_hash}|${head_id}|${head_hash}|${record_count}|${key_id}` (`server/repositories/audit.repository.ts:297–309`).
  - Row hash check: `${ts}|${username}|${requested_function}|${calculated_risk}|${status}|${reason}|${prev_hash}` where `ts = timestamp || created_at || ''` (`server/repositories/audit.repository.ts:161–163`).
  - Secure PowerShell cleanup: `SecureStringToBSTR` -> `PtrToStringBSTR` -> `ZeroFreeBSTR` + `$sec.Dispose()` + `Remove-Item Env:AUDIT_ANCHOR_KEY*` inside `try/finally`.
- [ ] **Do NOT run `npm run audit:baseline -- --apply`**, reset, reseal, or truncate audit history. If the archived key is unavailable or mismatches, preserve `UNRESOLVED` status explicitly.
- [ ] **Check DB SHA-256 after inspection:** Confirm database file bytes and zero WAL/SHM sidecars remain unchanged.

---

### P2 — Authenticated Workstation Cloudflare Preflight *(Critical — Account, Worker & D1 Identity)*
**Goal:** Establish authenticated Cloudflare visibility from the operator's personal Windows workstation (where a local browser is available) using read-only Wrangler commands only.

- [ ] **Verify local workstation setup (PowerShell in local project root):**
  ```powershell
  bun --version
  bun install
  bunx wrangler --version
  ```
- [ ] **Authenticate personally in local browser (never paste tokens into chat):**
  ```powershell
  bunx wrangler login
  bunx wrangler whoami
  ```
- [ ] **Inspect both Worker deployment states (classify Brand-New vs Existing Deployment):**
  ```powershell
  bunx wrangler deployments list --config wrangler.jsonc
  bunx wrangler deployments list --config wrangler.admin.jsonc
  ```
- [ ] **Inspect remote D1 inventory & target database info (DO NOT replace placeholder or create D1 yet):**
  ```powershell
  bunx wrangler d1 list
  bunx wrangler d1 info serverless-security-d1 --json
  ```
  *(Note: On a brand-new account where `serverless-security-d1` does not appear in `wrangler d1 list`, `d1 info` exits non-zero; obtain P3 `SELECT_CLOUDFLARE_ACCOUNT_OR_D1` approval before running `bunx wrangler d1 create serverless-security-d1`.)*
- [ ] **Verify read-only compliance:** Confirm zero Workers deployed/deleted, zero D1 created, and placeholder `703e0f39-d179-43c1-9c95-2ba30aef99c4` still untouched in `wrangler.jsonc:11` & `wrangler.admin.jsonc:11`.

---

### P3 — Target Account & Real D1 UUID Binding *(Critical — Approval Gate 1)*
**Required Explicit Approval:** `SELECT_CLOUDFLARE_ACCOUNT_OR_D1` (`"APPROVE TARGET DATABASE"`).

- [ ] Compare confirmed remote `uuid` from `bunx wrangler d1 info serverless-security-d1 --json` against the intended Cloudflare account from `bunx wrangler whoami`.
- [ ] Obtain explicit approval to update `database_id` in **both** `wrangler.jsonc:11` and `wrangler.admin.jsonc:11` with the verified real UUID.
- [ ] Verify configuration parity & placeholder elimination without mutating remote state:
  ```powershell
  npm run final:cloudflare-check -- --json
  ```
  - Pass criteria: `d1IdIsPlaceholder: false`, identical non-placeholder UUID across both files, `cf_d1_binding: PASS`.

---

### P4 — Verified Remote D1 Backup & Migration Inspection *(Critical — Approval Gate 2)*
**Required Explicit Operator Sign-Off:** Remote export / local backup creation (`npm run final:backup`, prerequisite: real non-placeholder D1 UUID already bound in P3 so `backupAndMigrations.ts:124–131` does not block).

- [ ] **Generate non-overwriting timestamped D1 backup & inspect remote migrations** (read-only against remote D1; writes only a new local file under `backups/`):
  ```powershell
  npm run final:backup
  ```
  *(Under the hood: `wrangler d1 info serverless-security-d1 --json`, `wrangler d1 export serverless-security-d1 --remote --output=backups/d1_serverless-security-d1_<UTC>.sql`, SQL validity & SHA-256 check, `wrangler d1 migrations list serverless-security-d1 --remote`, then stops cleanly before apply. Remote restore requires separate `ROLLBACK_OR_RESTORE_D1` / `"APPROVE PRODUCTION ROLLBACK"` approval.)*
- [ ] **Verify backup recoverability in an isolated disposable SQLite file** (creates temp SQLite in `os.tmpdir()` and deletes it afterward):
  ```powershell
  npx tsx scripts/automation/backupAndMigrations.ts --test-restore=backups/<snapshot-file>.sql
  ```
- [ ] **Review remote migration state (`d1_migrations`) against local `migrations/0001..0012`:** Record exact applied vs pending SQL migration files.

---

### P5 — Secret Isolation & Worker Configuration Verification *(High — Approval Gates 3 & Optional Security Settings Gate)*
**Required Explicit Approvals:**
- `CREATE_OR_REPLACE_SECRETS` (`"APPROVE SECRETS UPDATE"`).
- `MODIFY_PRODUCTION_SECURITY_SETTINGS` (`"APPROVE SECURITY SETTINGS"`) if changing Worker `[vars]` or production security policy settings (`deployFinal.ts:387–424`).

**Source-Verified Secret & Env Boundaries** (`src/worker.ts:66–97`, `src/adminWorkerEntry.ts:13–22`, `src/security/adminAccessWorker.ts:9–16`, `scripts/automation/cloudflareCheck.ts:32–54`, `wrangler.jsonc:35–38`, `wrangler.admin.jsonc:24–26`, `.env.example`):

- [ ] **Public Worker (`serverless-securityverification` via `wrangler secret put <NAME> --config wrangler.jsonc`):**
  - **7 Required Secrets** (`cloudflareCheck.ts:32–40`): `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_TOKEN_ENCRYPTION_KEY`, `EMAIL_FROM`, `GOOGLE_OAUTH_REDIRECT_URI`.
  - **Optional/Conditional Secrets & Runtime Vars** (`cloudflareCheck.ts:42–48`, `src/worker.ts:66–97`): `GEMINI_API_KEY`, `RESEND_API_KEY`, `INITIAL_ADMIN_PASSWORD`, `ADMIN_LOGIN_SECRET`, `CF_ACCESS_TEST_SECRET`, `AUDIT_ANCHOR_KEY_ID`, `AUDIT_ANCHOR_PREVIOUS_KEYS`, `GMAIL_TOKEN_ENCRYPTION_KEY_ID`, `GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS`, `GMAIL_SENDER_EMAIL`, `GMAIL_REDIRECT_URI`, `GMAIL_REFRESH_TOKEN` *(legacy fallback)*, `APP_URL`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `CF_ACCESS_JWKS_JSON`, `ADMIN_HOSTNAME`.
  - **Non-Secret `[vars]` in `wrangler.jsonc:35–38`:** `ENVIRONMENT`, `ZERO_TRUST_ORIGIN`.
  - **Bootstrap Caveat:** On a brand-new account where `serverless-securityverification` has not been deployed yet, `wrangler secret put` cannot target an uncreated Worker and `cloudflareCheck.ts:290–297` reports `cf_public_secrets: PENDING` without flagging missing names (`remoteMissingPublicSecrets: []`); provision secrets immediately upon initial Worker creation and re-verify via `npm run final:cloudflare-check -- --json` (`cf_public_secrets: PASS`).
- [ ] **Admin Worker (`serverless-securityverification-admin` — strictly scoped per `src/adminWorkerEntry.ts:13–22` & `src/security/adminAccessWorker.ts:9–16`):**
  - Required Bindings/Vars: `DB`, `ADMIN_SESSION_DO`, `vars.ENVIRONMENT`.
  - Optional Perimeter Vars/Secrets (`cloudflareCheck.ts:53`, `adminAccessWorker.ts:9–16`): `CF_ACCESS_TEST_SECRET`, `CF_ACCESS_JWKS_JSON`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `ADMIN_HOSTNAME`.
  - Must **NOT** receive `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_*`, `RESEND_API_KEY`, or `GEMINI_API_KEY`.
- [ ] **Frontend Bundle (Vite):** Only public client configuration (`VITE_FIREBASE_*`, `VITE_GOOGLE_OAUTH_CLIENT_ID`) — zero private secrets in Vite variables or committed JSONC/env files.

---

### P6 — Remote Schema Migration & Controlled Worker Deployment *(High — Separate Gates 4 & 5)*
**Required Explicit Approvals:**
1. `APPLY_PRODUCTION_MIGRATIONS` (`"APPROVE PRODUCTION MIGRATIONS"`) — bound to real D1 UUID, backup SHA-256, and `migrations/` SHA-256 tree.
2. `DEPLOY_PRODUCTION_WORKERS` (`"I APPROVE PRODUCTION DEPLOYMENT"`) — bound to verified Wrangler config hashes and backup SHA-256.
*(Any post-deploy Worker rollback or D1 snapshot restore requires separate `ROLLBACK_OR_RESTORE_D1` / `"APPROVE PRODUCTION ROLLBACK"` approval.)*

- [ ] **Apply verified remote migrations (`0001..0012`):** Apply via `bunx wrangler d1 migrations apply serverless-security-d1 --remote` (orchestrated inside `npm run deploy:final` on Path A, or executed explicitly under `APPLY_PRODUCTION_MIGRATIONS` before cold-start deploy on Path B), never via runtime `ALTER TABLE`.
  - **Migration `0012` Rollback Caution:** If a Worker code rollback to a pre-0012 release ever occurs while D1 retains `0012_markov_rule_active.sql`, older `SELECT * FROM function_rules` queries ignore `active = 0` (`Pending Verification`) and enforce those rules as active; full rollback requires `0012`-compatible code (`runControlledWorkerRollback`) or gated `ROLLBACK_OR_RESTORE_D1` (`"APPROVE PRODUCTION ROLLBACK"`) D1 snapshot restore.
- [ ] **Select deployment path strictly from P2 Worker inspection:**
  - **Path A — Both Workers Already Exist on Account:** Run `npm run deploy:final` (deploys `wrangler.admin.jsonc` then `wrangler.jsonc` after immediate pre-deploy D1 UUID revalidation and verifying all 7 Public secrets exist). **Do NOT deploy any stub over live Workers.**
  - **Path B — Brand-New Account (Neither Worker Exists):** **Do NOT run `npm run deploy:final` for cold-start deployment** because `deployFinal.ts:545` deploys `wrangler.admin.jsonc` first, hitting a mutual bootstrap dependency (`wrangler.admin.jsonc:20` binds `ADMIN_SESSION_DO` owned by `serverless-securityverification`, while `wrangler.jsonc:31–32` binds `ADMIN_WORKER` targeting `serverless-securityverification-admin`). Instead: validate stub & production bundles with `--dry-run` -> deploy temporary `503` stub (`serverless-securityverification-admin`, zero D1/DO/Service Binding/secrets, returning HTTP `503` JSON) -> deploy `wrangler.jsonc` (`serverless-securityverification`, creating `AdminSessionDO` `v1`) -> immediately provision the 7 Public secrets (`wrangler secret put ... --config wrangler.jsonc`) -> immediately replace stub by deploying `wrangler.admin.jsonc` (`serverless-securityverification-admin`) -> delete temporary stub files -> confirm `npm run final:cloudflare-check -- --json` passes.

---

### P7 — Live Production & External Integration Verification *(Release Sign-Off — Separate Approvals for Gmail Connect / Email Send / Inbox Read)*
- [ ] **Non-destructive live smoke check (run both public and authenticated checks):**
  ```powershell
  npm run final:verify -- --url="https://<your-worker-subdomain>.workers.dev" --token="<admin_jwt>"
  ```
  *(Note: Omitting `--token` or `VERIFY_USERNAME`/`VERIFY_PASSWORD`(+`VERIFY_TOTP_SECRET` or `VERIFY_RECOVERY_CODE`) leaves `verify_authenticated_suite` as `PENDING` and skips Service Binding, D1 invoke persistence, and audit-chain checks; pass `--non-admin-token="<user_jwt>"` for RBAC 403 verification or run `npx tsx scripts/verify-worker-remote.ts --url "https://..."` for MFA + recovery replay checks.)*
- [ ] **Verify live cross-Worker infrastructure:** Shared `AdminSessionDO` session create/verify/revoke/panic-epoch across Public & Admin Workers and live remote D1 Markov rule persistence (`active` toggle PATCH, 409 CAS conflict, enforcement).
- [ ] **Verify external services live (separate gated approvals required):**
  - Real Google/Firebase Web Auth login and live Gemini API connectivity (`/api/v1/ai/status` + live inspection test).
  - Live Gmail OAuth connection (`CONNECT_GMAIL_SENDER` / `"APPROVE GMAIL OAUTH CONNECT"`), real email delivery probe (`SEND_REAL_TEST_EMAIL` / `"APPROVE TEST EMAIL SEND"` -> confirms `PROVIDER_ACCEPTED`), and optional mailbox receipt check (`REQUEST_GMAIL_INBOX_READ_PERMISSION` / `"APPROVE INBOX READONLY CHECK"` via `--verify-inbox` -> upgrades to `DELIVERY_CONFIRMED`).
