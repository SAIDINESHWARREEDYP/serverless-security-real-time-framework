# Gmail OAuth 2.0 Server Sender Setup Guide

The framework uses **server-side Gmail OAuth 2.0** (`https://www.googleapis.com/auth/gmail.send`) bound exclusively to Administrator **`secops_admin`** (`usr_secops_admin`) and designated sender **`saidineshreddyp255@gmail.com`**. Refresh tokens are encrypted at rest with **AES-256-GCM** using strict 32-byte keys (`v2:<keyId>:<iv>:<ciphertext+tag>`).

---

## 1. Exact Authorized Redirect URIs

Copy the exact callback URL matching your host without spaces, trailing slashes, or `"Copy"` button text:

- **Dev Preview:**
  `https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
- **Pre-Production Preview:**
  `https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`
- **Cloudflare Workers Production:**
  `https://<your-worker-name>.<your-subdomain>.workers.dev/api/oauth/gmail/callback`

> Note: The frontend `AdminCommandCenter` Copy button copies the pure `${origin}/api/oauth/gmail/callback` string, and backend callback handlers normalize accidental `/callbackCopy` suffixes and whitespace-padded authorization `code` values. Configured `GOOGLE_OAUTH_REDIRECT_URI` / `GMAIL_REDIRECT_URI` environment variables still strictly require exact `/api/oauth/gmail/callback` syntax and fail closed (`HTTP 503` / `400 GMAIL_REDIRECT_URI_INVALID`) if malformed.

---

## 2. Google Cloud Console Configuration

1. Open [Google Cloud Console](https://console.cloud.google.com/) and select your project.
2. Go to **APIs & Services -> Library**, search for **Gmail API**, and click **Enable**.
3. Go to **APIs & Services -> OAuth consent screen**:
   - Choose **External** (for personal `@gmail.com`) or **Internal** (Google Workspace).
   - App name: `Serverless Security Verification`
   - User support email & Developer contact: `saidineshreddyp255@gmail.com`
   - Scopes -> Add **only**: `https://www.googleapis.com/auth/gmail.send`
   - If Publishing status is **Testing**, add `saidineshreddyp255@gmail.com` under **Test users** (plus any admin operator testing inbox if different).
4. Go to **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID**:
   - Application type: **Web application** (never Desktop/Installed App).
   - Add your exact Redirect URI(s) from Section 1 under **Authorized redirect URIs**.
   - Record your **Client ID** (`*.apps.googleusercontent.com`) and **Client Secret**.

---

## 3. Generate the 32-Byte AES-256-GCM Encryption Key

Generate a cryptographically random 256-bit key locally without committing or logging it:

**Bash / PowerShell:**
```bash
npm run final:gmail-check -- --generate-key
```

---

## 4. Upload Secrets to Local `.env` and Cloudflare Workers

Never store real secrets in Git, `wrangler.jsonc`, or client `VITE_*` variables.

### Local Node/Express (`.env` — git-ignored)
```env
GMAIL_CLIENT_ID=<client_id>.apps.googleusercontent.com
GMAIL_CLIENT_SECRET=<client_secret>
GMAIL_TOKEN_ENCRYPTION_KEY=<exact_32_byte_base64_or_64_hex_key>
GMAIL_TOKEN_ENCRYPTION_KEY_ID=k1
EMAIL_FROM=saidineshreddyp255@gmail.com
GOOGLE_OAUTH_REDIRECT_URI=https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback
```

### Cloudflare Workers (Bash & Windows PowerShell)

Use identical interactive `wrangler secret put` prompts on both Bash and PowerShell (paste secret value cleanly when prompted; never embed secrets inline in shell history):

```bash
# Public Worker (wrangler.jsonc) only — Admin Worker never handles Gmail OAuth or encryption keys:
npx wrangler secret put GMAIL_CLIENT_ID --config wrangler.jsonc
npx wrangler secret put GMAIL_CLIENT_SECRET --config wrangler.jsonc
npx wrangler secret put GMAIL_TOKEN_ENCRYPTION_KEY --config wrangler.jsonc
npx wrangler secret put EMAIL_FROM --config wrangler.jsonc
npx wrangler secret put GOOGLE_OAUTH_REDIRECT_URI --config wrangler.jsonc
```

---

## 5. Validate Configuration, Connect & Verify Email Delivery

1. Validate local environment variables & key lengths:
   ```bash
   npm run final:gmail-check
   ```
2. Sign in to the live application as **`secops_admin`**, open **Admin Command Center -> Email Authentication Governance**, and click **Connect Gmail Server Sender**.
3. Sign in with `saidineshreddyp255@gmail.com` in the Google popup and approve `gmail.send`.
   - The backend enforces `secops_admin`-only RBAC, `HttpOnly` browser cookie binding (`gmail_oauth_binding`), single-use CSPRNG `state`, exact sender email match (`saidineshreddyp255@gmail.com`), and `gmail.send` scope before storing encrypted tokens.
4. Confirm live connected status and trigger an authorized email probe (`--send-test` requires explicit `APPROVE TEST EMAIL SEND`; adding `--verify-inbox` prompts separately for `APPROVE INBOX READONLY CHECK`):
   ```bash
   npm run final:gmail-check -- --verify-connection --url=https://<app-host> --token=<admin_jwt>
   npm run final:gmail-check -- --send-test --url=https://<app-host> --token=<admin_jwt>
   ```

---

## 6. Interpreting `PROVIDER_ACCEPTED` vs `DELIVERY_CONFIRMED`

- **`PROVIDER_ACCEPTED`**: Google's `users/me/messages/send` API accepted the RFC 5322 payload and returned HTTP `200` + a message ID (`apiAccepted: true`). Temporary recipient delivery filtering or spam placement can still occur downstream, so confirm arrival in the recipient inbox manually or supply `--verify-inbox --gmail-read-token=<readonly_token>` with separate `REQUEST_GMAIL_INBOX_READ_PERMISSION` operator approval.
- **`DELIVERY_CONFIRMED`**: Confirmed present in Gmail mailbox metadata lookup following separate explicit operator permission.
- **`ACCESS_REVOKED` / `TOKEN_EXPIRED`**: Check if Google OAuth consent app is in Testing mode (refresh tokens expire after 7 days unless the app is published) or whether access was revoked in Google Account permissions. Re-connect via **Admin Command Center**.
