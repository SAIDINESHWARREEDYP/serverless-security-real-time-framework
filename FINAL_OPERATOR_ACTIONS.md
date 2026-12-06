# Final Operator Actions Guide

Execute these exact manual steps on your authenticated workstation when ready to move from offline-verified readiness to live Cloudflare Workers + Google OAuth operation. **Never commit secrets, tokens, encryption keys, or `.env` files.**

---

## Step 1 — Google Cloud Console Setup (OAuth 2.0 + Gmail API)

1. Open Google Cloud Console -> **APIs & Services** -> **Enabled APIs & services** and enable **Gmail API** (`gmail.googleapis.com`).
2. Configure **OAuth consent screen** (Testing mode) and add:
   - Designated Admin Gmail Sender: `saidineshreddyp255@gmail.com` under **Test users**
   - Optional user verification test account: `saidineshwar97@gmail.com` under **Test users**
   - Required scope: `https://www.googleapis.com/auth/gmail.send`
3. Create a **Web application** OAuth Client under **Credentials** and add **Authorized redirect URIs** (exact match, no trailing whitespace or `"Copy"` suffix):
   - Dev Preview: `https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
   - Shared Preview: `https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
   - Production Cloudflare Worker: `https://<your-worker-subdomain>.workers.dev/api/oauth/gmail/callback`

---

## Step 2 — Generate Strict 32-Byte AES-256-GCM Key & Inspect D1 UUID

### Linux / macOS (Bash)
```bash
npm run final:gmail-check -- --generate-key
npx wrangler login
npx wrangler whoami
npx wrangler d1 info serverless-security-d1
# Run ONLY if serverless-security-d1 does not yet exist on your account:
# npx wrangler d1 create serverless-security-d1
```

### Windows (PowerShell)
```powershell
npm run final:gmail-check -- --generate-key
npx wrangler login
npx wrangler whoami
npx wrangler d1 info serverless-security-d1
# Run ONLY if serverless-security-d1 does not yet exist on your account:
# npx wrangler d1 create serverless-security-d1
```

Replace the placeholder `database_id` (`703e0f39-d179-43c1-9c95-2ba30aef99c4`) in **both** `wrangler.jsonc` and `wrangler.admin.jsonc` with your real Cloudflare D1 UUID. *(Or bind interactively with `npm run production:setup -- --apply-d1-uuid --d1-uuid=<REAL_UUID>`.)*

---

## Step 3 — Provision Least-Privilege Secrets (Public Worker Only)

Run interactively for **`wrangler.jsonc` ONLY** (`wrangler.admin.jsonc` requires `0` application secrets):

```bash
npx wrangler secret put JWT_SECRET --config wrangler.jsonc
npx wrangler secret put AUDIT_ANCHOR_KEY --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_ID --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_SECRET --config wrangler.jsonc
npx wrangler secret put GMAIL_TOKEN_ENCRYPTION_KEY --config wrangler.jsonc
npx wrangler secret put EMAIL_FROM --config wrangler.jsonc          # value: saidineshreddyp255@gmail.com
npx wrangler secret put GOOGLE_OAUTH_REDIRECT_URI --config wrangler.jsonc

# Optional:
npx wrangler secret put GEMINI_API_KEY --config wrangler.jsonc
```
*(Identical commands work in Windows PowerShell.)*

---

## Step 4 — Verify Configs, Backup Remote D1, & Test Disposable Restore

### Linux / macOS (Bash)
```bash
bash scripts/deployment/cloudflare-check.sh
npm run production:backup
npx tsx scripts/automation/backupAndMigrations.ts --test-restore=backups/<snapshot>.sql
```

### Windows (PowerShell)
```powershell
pwsh -File scripts/deployment/cloudflare-check.ps1
npm run production:backup
npx tsx scripts/automation/backupAndMigrations.ts --test-restore=backups/<snapshot>.sql
```

---

## Step 5 — Execute Controlled Production Deployment & Verify Live App

1. Run `npm run production:deploy` and type exact interactive confirmation phrases when prompted:
   - `APPROVE TARGET DATABASE`
   - `APPROVE PRODUCTION MIGRATIONS`
   - `I APPROVE PRODUCTION DEPLOYMENT`
2. Sign in to the deployed UI as `secops_admin`, open **Admin Command Center**, and connect Gmail server sender (`saidineshreddyp255@gmail.com`).
3. Run live smoke verification:
   - Bash: `bash scripts/deployment/verify.sh --url=https://<worker-host> --token=<admin_jwt>`
   - PowerShell: `pwsh -File scripts/deployment/verify.ps1 -Url https://<worker-host> -Token <admin_jwt>`
