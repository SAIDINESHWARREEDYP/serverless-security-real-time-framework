# Final Automation & One-Command Activation Guide

This guide covers the cross-platform Node/TypeScript CLI toolkit under `scripts/automation/` plus native shell wrappers under `scripts/deployment/` (`.sh` for Linux/macOS Bash and `.ps1` for Windows PowerShell) for pre-deployment verification, Gmail OAuth readiness, Cloudflare Workers & D1 validation, non-destructive D1 backups, controlled production rollout, remote smoke verification, and resumable end-to-end activation.

All commands fail closed, never print or persist secret values, never commit credentials, and never invent or overwrite D1 database IDs.

---

## 1. Quick Reference — Automation & Wrapper Entry Points

| npm Script | Shell Wrappers (`scripts/deployment/`) | Underlying TypeScript Module | Purpose |
|---|---|---|---|
| `npm run production:setup` | — | `scripts/automation/productionSetup.ts` | Unified guided Phases 1–7 setup orchestrator (`--offline`, `--skip-tests`, `--skip-build`, `--apply-d1-uuid --d1-uuid=...`, `--provision-secrets`, `--json`) |
| `npm run production:preflight` / `npm run final:preflight` | `preflight.sh` / `preflight.ps1` | `scripts/automation/preflight.ts` | Typecheck, Vite + Express build, Worker ESM bundles, 18/18 tests, bundle secret scan, least-privilege secret check, Bash/PS1 script validation, Gmail + Cloudflare + Gemini summary |
| `npm run final:gmail-check` | `gmail-check.sh` / `gmail-check.ps1` | `scripts/automation/gmailCheck.ts` | Validate Gmail Client ID, secret presence, exact 32-byte key, `EMAIL_FROM`, exact redirect URI, key gen, live status & approval-gated send/inbox probes |
| `npm run final:cloudflare-check` | `cloudflare-check.sh` / `cloudflare-check.ps1` | `scripts/automation/cloudflareCheck.ts` | Inspect `wrangler.jsonc` & `wrangler.admin.jsonc`, Worker names, `ADMIN_WORKER` binding, `ADMIN_SESSION_DO`, real D1 UUID check, secret names, backups |
| `npm run production:backup` / `npm run final:backup` | `backup.sh` / `backup.ps1` | `scripts/automation/backupAndMigrations.ts` | Verify remote `serverless-security-d1` UUID identity, export non-overwriting timestamped SQL snapshot, verify SQL + SHA-256, test disposable temp SQLite restore (`--test-restore=<path>`), list pending migrations, and **stop before applying** |
| `npm run production:deploy` / `npm run deploy:final` | — *(or invoked after `backup`)* | `scripts/automation/deployFinal.ts` | 15-step controlled deployment requiring `APPROVE TARGET DATABASE`, `APPROVE PRODUCTION MIGRATIONS`, and `I APPROVE PRODUCTION DEPLOYMENT`, pre-deploy D1 UUID revalidation, Admin-first deploy, and remote smoke tests |
| `npm run production:verify` / `npm run final:verify` | `verify.sh` / `verify.ps1` | `scripts/automation/verifyRemote.ts` | Non-destructive smoke tests against deployed URL: health, unauth `401` JSON, unknown `/api/*` `404` JSON, email provider status, optional authenticated checks |
| `npm run final:activate` | — | `scripts/automation/activateFinal.ts` | Resumable orchestrator linking all stages with `.deployment-state.local.json` non-secret checkpoints, fail-closed `--from` stage check, irreversible-op guard, and strict approval revalidation |

---

## 2. Scoped, Resource-Bound Approval Gates (`scripts/automation/approvalGate.ts`)

Every privileged operation binds a cryptographic SHA-256 context hash (`{ action, environment, resource }`). Silence, empty input, whitespace, timeouts, EOF, defaults, stale checkpoints, or material changes to the target resource reject execution fail closed:

| Gate Action | Expected Exact Phrase | Bound Resource Fingerprint |
|---|---|---|
| `CREATE_OR_REPLACE_SECRETS` | `APPROVE SECRETS UPDATE` | Account, worker names, sorted target secret names |
| `SELECT_CLOUDFLARE_ACCOUNT_OR_D1` | `APPROVE TARGET DATABASE` | Account identity, D1 name, D1 UUID, worker names |
| `APPLY_PRODUCTION_MIGRATIONS` | `APPROVE PRODUCTION MIGRATIONS` | D1 name, D1 UUID, backup SHA-256, pending migration files & SHA-256 tree |
| `MODIFY_PRODUCTION_SECURITY_SETTINGS` | `APPROVE SECURITY SETTINGS` | Worker names, `vars` security policy values |
| `DEPLOY_PRODUCTION_WORKERS` | **`I APPROVE PRODUCTION DEPLOYMENT`** | Admin + Public Worker names, D1 UUID, Wrangler config SHA-256 digests, verified backup path + SHA-256 |
| `CONNECT_GMAIL_SENDER` | `APPROVE GMAIL OAUTH CONNECT` | Target URL, designated sender (`saidineshreddyp255@gmail.com`), `gmail.send` scope |
| `SEND_REAL_TEST_EMAIL` | `APPROVE TEST EMAIL SEND` | Target URL, sender email, recipient email, `gmail.send` scope |
| `REQUEST_GMAIL_INBOX_READ_PERMISSION` | `APPROVE INBOX READONLY CHECK` | Separate opt-in gate before `--verify-inbox` uses `gmail.readonly` |
| `ROLLBACK_OR_RESTORE_D1` | `APPROVE PRODUCTION ROLLBACK` | Target Worker(s) / snapshot relative path + SHA-256 + D1 UUID |

---

## 3. Check Status Classification Rules

- **`PASS`**: Verified cleanly with real checks.
- **`FAIL`**: Hard configuration mismatch, test failure, bundle/type error, malformed URI/key, pre-deploy D1 UUID drift, or unexpected HTTP/HTML response (exits non-zero).
- **`BLOCKED`**: Missing external prerequisite or declined/timed-out approval gate (`703e0f39-d179-43c1-9c95-2ba30aef99c4` placeholder D1 UUID, unauthenticated `wrangler`, missing required secret, or aborted confirmation).
- **`PENDING`**: Step intentionally deferred (`--dry-run` / `--skip-remote`) or awaiting external browser OAuth consent.

---

## 4. Common Cross-Platform Workflows

### 4.1 Native Wrapper Invocation
**Linux/macOS Bash:**
```bash
bash scripts/deployment/preflight.sh --offline
bash scripts/deployment/gmail-check.sh
bash scripts/deployment/cloudflare-check.sh
bash scripts/deployment/backup.sh
bash scripts/deployment/verify.sh --url=https://serverless-securityverification.<subdomain>.workers.dev
```

**Windows PowerShell:**
```powershell
pwsh -File scripts/deployment/preflight.ps1 --offline
pwsh -File scripts/deployment/gmail-check.ps1
pwsh -File scripts/deployment/cloudflare-check.ps1
pwsh -File scripts/deployment/backup.ps1
pwsh -File scripts/deployment/verify.ps1 --url=https://serverless-securityverification.<subdomain>.workers.dev
```

*(Container compatibility note: `preflight.sh`, `cloudflare-check.sh`, and `verify.sh` fail-closed behavior were executed natively under GNU Bash `5.2.15`; `.ps1` wrappers follow Windows PowerShell `$ErrorActionPreference = 'Stop'` + `$LASTEXITCODE` conventions and were verified statically because `pwsh` is not installed in the Linux CI container.)*

### 4.2 Resumable Activation & Irreversible-Op Guard
`npm run final:activate` stores non-secret progress in `.deployment-state.local.json`:
- Completed irreversible deployment fingerprints (`completedIrreversibleOps`) prevent accidental duplicate execution if re-run without explicit `--force-repeat-irreversible`.
- Prior approvals are **never** auto-trusted across `--resume`; operator approvals are always revalidated freshly before any privileged operation runs.
