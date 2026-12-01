# Security Summary

**Reviewed Files**: 50+ source, server, Cloudflare Worker, migration, configuration, and test files
**Issues Resolved**: 8 (plus 1 manual follow-up in Google Cloud Console & GitHub history cleanup)

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Tracked Firebase Web API Key | `firebase-applet-config.json` | 4 | A Firebase Web API key and project configuration file were committed directly in tracked source control and imported statically into the client bundle. | Medium (triggered GitHub Secret Scanning; manual key rotation & git history cleanup needed) | Fixed (Code) / Needs Follow-Up (GCP Rotation & Git History) | Removed `firebase-applet-config.json` from tracked source, added `firebase-applet-config.json`, `.dev.vars*`, and private key files to `.gitignore`, created `firebase-applet-config.example.json` with placeholder-only fields, and refactored `src/utils/gmailMfaDelivery.ts` + `server/services/emailDelivery.service.ts` to read optional client OAuth/Firebase config via environment variables (`VITE_FIREBASE_*`, `VITE_GOOGLE_OAUTH_CLIENT_ID`). |
| Hardcoded OAuth Project Identifier in UI | `src/utils/gmailMfaDelivery.ts`, `src/components/GmailMfaDispatchCard.tsx` | 47, 208 | A specific Google Cloud project identifier was embedded as static copy in error guidance messages. | Low | Fixed | Replaced static project ID copy with dynamic `getGoogleOAuthProjectLabel()` reading `VITE_FIREBASE_PROJECT_ID` from environment configuration. |
| Non-Strict AES-256-GCM Key Derivation & Missing Rotation | `src/utils/gmailOAuthCrypto.ts`, `server/services/gmailOAuth.service.ts`, `src/worker.ts` | 95–301 | Arbitrary-length strings or fallback `JWT_SECRET` were hashed via SHA-256 to derive AES-GCM keys, without fail-closed validation of `GMAIL_TOKEN_ENCRYPTION_KEY` before OAuth start or multi-key rotation envelopes. | High | Fixed | Added `decodeStrictAes256KeyBytes` requiring exact 32-byte keys (64 hex chars, base64, or 32-byte UTF-8) with zero fallback secrets (`503` fail-closed), plus non-destructive `v2:<keyId>:<iv>:<cipher>` key-ring rotation via `GMAIL_TOKEN_ENCRYPTION_KEY_ID` and `GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS`. |
| Wildcard `postMessage` Target Origin Risk | `src/utils/gmailOAuthCrypto.ts`, `server/routes/index.ts`, `src/components/AdminCommandCenter.tsx`, `src/worker.ts` | 316–456, 199 | OAuth callback HTML could fall back to `postMessage(..., '*')` when opener origin was absent, and listener did not assert `event.origin === window.location.origin`. | Medium | Fixed | Added `sanitizeTrustedAppOrigin` against explicit allowlisted deployment/loopback origins, removed wildcard `'*'` from `renderGmailOAuthPopupHtml`, and enforced exact same-origin check in `AdminCommandCenter`. |
| Missing `gmail.send` Scope, `google_sub`, and `secops_admin` Constraints | `server/services/gmailOAuth.service.ts`, `src/worker.ts` | 208, 495–640 | Non-`secops_admin` admin accounts could initiate Gmail sender OAuth; callbacks did not reject missing `gmail.send` scope or unexpected `google_sub` changes, and `OAUTH_PENDING` could mask `TOKEN_EXPIRED`. | High | Fixed | Restricted connect/disconnect strictly to `secops_admin` (`403 ADMIN_DESIGNATED_PRINCIPAL_ONLY`), rejected & revoked tokens missing `gmail.send` or with changed `google_sub` (`403`), validated `GOOGLE_OAUTH_REDIRECT_URI` / `GMAIL_REDIRECT_URI`, and prevented `OAUTH_PENDING` from masking `TOKEN_EXPIRED`/`ACCESS_REVOKED`. |
| Email OTP Attempt Cap Enforcement & Worker Audit PII Masking | `server/services/emailAuth.service.ts`, `src/worker.ts` | 1938–1965, 1064–1095, 2480 | Wrong Email OTP increments did not lock/consume challenges upon reaching `max_attempts` (5), and Worker `gmail-dispatch-audit` logged unmasked recipient emails. | Medium | Fixed | Enforced `attempts >= max_attempts` lockout + atomic auto-consumption on Express and Worker, and masked recipient addresses in `gmail-dispatch-audit` logs using `maskEmailStrictWeb`. |
| Worker Email Delivery Log Constraint & SSE Stream Parity | `src/worker.ts`, `server/routes/v1/realtime.routes.ts`, `server/routes/index.ts` | 8347, 405, 42–90 | Worker `EMAIL_REQUEST_APPROVED` / `EMAIL_REQUEST_REJECTED` review emails hit SQLite `CHECK constraint failed` on `email_delivery_records.purpose`, Express SSE lacked sensitive-key stripping, and Worker lacked `/api/v1/realtime/stream`. | Medium | Fixed | Mapped approval/rejection log purposes to `OWNERSHIP_VERIFICATION`, added `sanitizeRealtimeEventPayload` + monotonic SSE `id:` frames on Express, and added Worker `/api/v1/realtime/stream` and `/api/realtime/stream` SSE endpoints. |
| Flat SSE Reconnect Delay Under Edge Instability | `src/hooks/useRealtimeMonitor.ts` | 18–395 | SSE error recovery retried on a static delay without exponential backoff, active jitter, network `online`/`offline` listeners, or `sinceId` cursor continuity. | Low | Fixed | Added `computeExponentialBackoffDelay` (`2.5s -> 5s -> 10s -> 20s -> 30s` with active default `±20%` jitter), constructor error recovery, `online`/`offline` tracking, `sinceId` cursor resumption, and `reconnectNow()`. |
| Premature OAuth Connected State & Placeholder Client ID | `src/utils/gmailOAuthCrypto.ts`, `server/services/gmailOAuth.service.ts`, `server/services/emailDelivery.service.ts`, `src/worker.ts`, `src/components/AdminCommandCenter.tsx` | 309–335, 59–279, 7583–7695 | Unverified `GMAIL_REFRESH_TOKEN`, placeholder `GMAIL_CLIENT_ID` values, or malformed redirect URI env strings could surface false `CONNECTED` status or invalid `oauthClientId`/`callbackUrl` metadata. | Medium | Fixed | Added `isValidGoogleOAuthClientId` (`.apps.googleusercontent.com`), HTTP(S) URL validation in `getConfiguredGmailRedirectUri`, removed false `CONNECTED` fallback prior to DB OAuth callback storage, and exposed non-secret `missingOrInvalidConfig` diagnostics. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| AES-256-GCM Credential Storage & Rotation | `src/utils/gmailOAuthCrypto.ts`, `server/services/gmailOAuth.service.ts`, `src/worker.ts` | Strict 32-byte keys validated fail-closed (`503`), CSPRNG 12-byte nonces per encryption, GCM tag authentication rejecting tampered ciphertext (`GMAIL_CIPHER_TAMPERED`), zero plaintext refresh/access tokens in D1 or API responses, and non-destructive `k1` -> `k2` rotation. |
| OAuth CSRF State & Identity Pinning | `server/services/gmailOAuth.service.ts`, `src/worker.ts`, `migrations/0010_gmail_oauth_sender.sql` | 32-byte CSPRNG URL-safe state bound to `admin_user_id`, 10-minute expiration, atomic CAS single-use consumption (`409` on replay, `410` on expiry), exact redirect URI match, `email_verified=true` check, `saidineshreddyp255@gmail.com` pinning, `google_sub` consistency, and remote token revocation on rejection. |
| API Keys & Server Secrets | `server/config/env.ts`, `src/worker.ts`, `.env.example` | Server secrets (`RESEND_API_KEY`, `EMAIL_FROM`, `ADMIN_LOGIN_SECRET`, `JWT_SECRET`, `AUDIT_ANCHOR_KEY`, `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_TOKEN_ENCRYPTION_KEY`) reside strictly server-side and never leak in `dist/assets/*.js`, API responses, SSE, or logs. |
| Admin-Only Secret Code Auth & RBAC | `server/services/auth.service.ts`, `src/worker.ts` | Restricted strictly to `secops_admin` (`403` for all other accounts), verified with SHA-256 constant-time comparison, fail-closed (`503`) if unconfigured or `< 12` chars, rate-limited with `429` lockout after 5 failures, and never stored in DB or browser storage. |
| Persistent Revocation Epoch & DO Controls | `src/durableObjects/AdminSessionDO.ts`, `server/middleware/authenticate.ts`, `src/worker.ts` | Persistent `global_revocation_epoch` hydrated via `blockConcurrencyWhile`, alarm-driven pruning, instant `4001` WebSocket closure on panic revocation, and fail-closed `401` rejection before and prior to protected pipeline execution. |
| Service Binding Isolation | `src/services/adminWorkerClient.ts`, `src/adminWorkerEntry.ts`, `wrangler.jsonc` | Strict method/path allowlisting, traversal/smuggling blocking, spoofable header stripping, 256 KB body ceiling, 8 s timeout, and fail-closed `503` when `ADMIN_WORKER` binding is absent. |
| Database Queries & Audit Ledger | `server/db.ts`, `migrations/0001`–`0010`, `server/repositories/*` | Parameterized SQLite/D1 queries across all routes and append-only SHA-256 hash-chained audit records with HMAC anchor verification. |

## PoC Verification

### Committed Credential Removal & Production Bundle Hygiene

#### Summary
| Field | Value |
|---|---|
| Issue Type | Exposed Firebase Web API Key in Tracked Config & Static Frontend Bundle Import |
| Impact | Medium (GitHub Secret Scanning alert on commit `32a63701`) |
| Affected File | `firebase-applet-config.json` (removed), `src/utils/gmailMfaDelivery.ts`, `.gitignore`, `.env.example` |
| Test Scenario | Run `test/secret-scanning-and-bundle.test.ts` scanning all tracked source/config files and compiled `dist/assets/*.js` bundles for API key patterns, private keys, or the removed Firebase app config identifier. |

#### How It Was Fixed
Deleted the tracked `firebase-applet-config.json` file containing the flagged Web API key, updated `.gitignore` and `.env.example` to keep future local configs untracked, and refactored `src/utils/gmailMfaDelivery.ts` and `server/services/emailDelivery.service.ts` to resolve optional public Firebase/OAuth settings solely from environment variables.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `src/utils/gmailMfaDelivery.ts` initializes client OAuth/Firebase helpers via `getFirebaseClientConfigFromEnv()` instead of importing `firebase-applet-config.json`. | Static credential bundling eliminated |
| 2 | `vite build` bundles React UI assets into `dist/assets/*.js` without reading any secret JSON files. | Clean frontend JS bundles |
| 3 | `test/secret-scanning-and-bundle.test.ts` checks disk workspace, `.gitignore`, source files, `.env.example`, `wrangler.jsonc`, and `dist/assets/*.js` against credential regexes. | **Handled Safely (Zero credentials detected)** |

#### Conclusion
**Fix Verified** - Neither tracked source files nor compiled frontend production bundles contain the flagged key or any server-side secret.

---

### Server-Side Gmail OAuth Hardening, AES-256-GCM Rotation & Worker Parity

#### Summary
| Field | Value |
|---|---|
| Issue Type | Weak Key Derivation, OAuth Scope/Sub Bypass, Wildcard `postMessage`, & RBAC Over-Permission |
| Impact | High (Unauthorized sender re-binding or credential decryption degradation) |
| Affected Files | `src/utils/gmailOAuthCrypto.ts`, `server/services/gmailOAuth.service.ts`, `server/routes/index.ts`, `src/components/AdminCommandCenter.tsx`, `src/worker.ts` |
| Test Scenario | Run `test/gmail-server-oauth-and-ui.test.ts` exercising missing/non-32-byte keys, tampered ciphertext, `k1` -> `k2` rotation, missing `gmail.send` scope, changed `google_sub`, secondary Admin RBAC rejection, zero `postMessage('*')`, Worker parity, and SSE exponential backoff. |

#### How It Was Fixed
Enforced exact 32-byte AES-256-GCM keys with no fallbacks, added `v2:<keyId>` rotation support, validated `gmail.send` scope and `google_sub` consistency in OAuth callbacks (revoking rejected tokens), restricted connect/disconnect strictly to `secops_admin`, removed wildcard `postMessage` origins, and synchronized Express + Cloudflare Worker SSE and delivery-log handling.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `POST /api/system/email-config/gmail/connect` runs with missing or 36-byte `GMAIL_TOKEN_ENCRYPTION_KEY`. | **Blocked (`503 GMAIL_ENCRYPTION_KEY_MISSING` / `INVALID_LENGTH`)** |
| 2 | Secondary `'Admin'` user invokes `/api/system/email-config/gmail/connect`. | **Blocked (`403 ADMIN_DESIGNATED_PRINCIPAL_ONLY`)** |
| 3 | OAuth callback receives token missing `gmail.send` or mismatched `google_sub`. | **Rejected (`403`) & Google token remotely revoked** |
| 4 | Stored `v2:k1` ciphertext is tampered in tag/payload, or rotated to `v2:k2` via `GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS`. | **Tamper throws `GMAIL_CIPHER_TAMPERED`; rotation preserves secret non-destructively** |
| 5 | `GET /api/v1/realtime/stream` invoked on Express & Cloudflare Worker; `computeExponentialBackoffDelay(1..5)` evaluated. | **SSE emits sanitized `CONNECTED` frames; backoff scales `2.5s -> 5s -> 10s -> 20s -> 30s` with active `±20%` jitter** |

#### Conclusion
**Fix Verified** - AES-256-GCM encryption, OAuth CSRF/scope/identity binding, `secops_admin`-only RBAC, origin-restricted popup messaging, and Express/Worker SSE parity all pass automated verification.

