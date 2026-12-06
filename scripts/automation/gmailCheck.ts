/**
 * Gmail OAuth Readiness, Key Generation, Live Connection & Email Delivery Verification CLI.
 *
 * Safeguards:
 * - Validates Client ID (.apps.googleusercontent.com), secret presence, exact 32-byte key,
 *   designated sender ownership (saidineshreddyp255@gmail.com), and exact callback URI.
 * - Never logs/prints client secret or encryption key values (only masked presence).
 * - Requires explicit SEND_REAL_TEST_EMAIL approval before sending a real email.
 * - Requires SEPARATE explicit REQUEST_GMAIL_INBOX_READ_PERMISSION approval before
 *   reading inbox metadata (--verify-inbox); never silently requests gmail.readonly.
 * - Explicitly distinguishes PROVIDER_ACCEPTED (Gmail API HTTP 200) vs DELIVERY_CONFIRMED.
 */

import 'dotenv/config';
import { pathToFileURL } from 'node:url';
import {
  ADMIN_DESIGNATED_GMAIL_SENDER,
  GMAIL_CALLBACK_PATH,
  RECOMMENDED_GMAIL_REDIRECT_URIS,
  decodeStrictAes256KeyBytes,
  isValidGoogleOAuthClientId,
  validateConfiguredGmailRedirectUri
} from '../../src/utils/gmailOAuthCrypto.ts';
import {
  type BoundApprovalGrant,
  obtainVerifiedApproval,
  verifyBoundApproval
} from './approvalGate.ts';
import {
  type CheckItem,
  generateAes256GcmKeyPair,
  getEnvValue,
  hasNonPlaceholderSecret,
  parseCliArgs,
  printCheckMatrix,
  summarizeChecks
} from './common.ts';

export interface GmailCheckOptions {
  env?: NodeJS.ProcessEnv;
  generateKey?: boolean;
  verifyConnection?: boolean;
  sendTest?: boolean;
  verifyInbox?: boolean;
  appUrl?: string;
  adminToken?: string;
  toEmail?: string;
  gmailReadToken?: string;
  fetchImpl?: typeof fetch;
  promptFn?: (q: string) => Promise<string>;
  sendApproval?: BoundApprovalGrant;
  inboxReadApproval?: BoundApprovalGrant;
  environment?: string;
  json?: boolean;
}

export interface GmailCheckResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  checks: CheckItem[];
  liveStatus?: any;
  testEmailDelivery?: {
    lifecycleState: 'PROVIDER_ACCEPTED' | 'DELIVERY_CONFIRMED' | 'FAILED' | 'NOT_SENT';
    provider?: string;
    messageId?: string;
    inboxReceiptVerified: boolean;
    inboxReadApproved: boolean;
    detail: string;
  };
}

export async function runGmailCheck(opts: GmailCheckOptions = {}): Promise<GmailCheckResult> {
  const env = opts.env || process.env;
  const fetchFn = opts.fetchImpl || globalThis.fetch;
  const targetEnv = opts.environment || 'production';
  const checks: CheckItem[] = [];

  // 1. GMAIL_CLIENT_ID
  const clientId = getEnvValue('GMAIL_CLIENT_ID', env);
  if (!clientId) {
    checks.push({
      id: 'gmail_client_id',
      label: 'GMAIL_CLIENT_ID',
      status: 'BLOCKED',
      summary: 'GMAIL_CLIENT_ID is not set in local environment.',
      remediation: 'Create a Web Application OAuth Client in Google Cloud Console and set GMAIL_CLIENT_ID in secrets/Wrangler.'
    });
  } else if (!hasNonPlaceholderSecret(clientId) || !isValidGoogleOAuthClientId(clientId)) {
    checks.push({
      id: 'gmail_client_id',
      label: 'GMAIL_CLIENT_ID',
      status: 'FAIL',
      summary: 'GMAIL_CLIENT_ID does not match valid *.apps.googleusercontent.com format.',
      remediation: 'Copy exact Web Application Client ID from Google Cloud Console -> Credentials.'
    });
  } else {
    checks.push({
      id: 'gmail_client_id',
      label: 'GMAIL_CLIENT_ID',
      status: 'PASS',
      summary: 'Valid Google Web Application Client ID suffix (.apps.googleusercontent.com).'
    });
  }

  // 2. GMAIL_CLIENT_SECRET (presence only; never output value)
  const clientSecret = getEnvValue('GMAIL_CLIENT_SECRET', env);
  if (!clientSecret) {
    checks.push({
      id: 'gmail_client_secret',
      label: 'GMAIL_CLIENT_SECRET',
      status: 'BLOCKED',
      summary: 'GMAIL_CLIENT_SECRET is not set in local environment.',
      remediation: 'Set GMAIL_CLIENT_SECRET server-side via environment / Wrangler secret put (never print or expose).'
    });
  } else if (!hasNonPlaceholderSecret(clientSecret) || clientSecret.length < 12) {
    checks.push({
      id: 'gmail_client_secret',
      label: 'GMAIL_CLIENT_SECRET',
      status: 'FAIL',
      summary: 'GMAIL_CLIENT_SECRET appears to be a placeholder or too short.'
    });
  } else {
    checks.push({
      id: 'gmail_client_secret',
      label: 'GMAIL_CLIENT_SECRET',
      status: 'PASS',
      summary: 'Configured (value redacted).'
    });
  }

  // 3. GMAIL_TOKEN_ENCRYPTION_KEY (strict 32-byte AES-256-GCM validation; value NEVER printed)
  const rawEncKey = getEnvValue('GMAIL_TOKEN_ENCRYPTION_KEY', env);
  if (!rawEncKey) {
    checks.push({
      id: 'gmail_encryption_key',
      label: 'GMAIL_TOKEN_ENCRYPTION_KEY',
      status: 'BLOCKED',
      summary: 'GMAIL_TOKEN_ENCRYPTION_KEY is missing.',
      remediation: 'Generate a 32-byte AES-256-GCM key via: npm run final:gmail-check -- --generate-key'
    });
  } else {
    try {
      const decoded = decodeStrictAes256KeyBytes(rawEncKey);
      checks.push({
        id: 'gmail_encryption_key',
        label: 'GMAIL_TOKEN_ENCRYPTION_KEY',
        status: 'PASS',
        summary: `Valid exact ${decoded.length}-byte (256-bit) AES-256-GCM key (keyId=${getEnvValue('GMAIL_TOKEN_ENCRYPTION_KEY_ID', env) || 'k1'}).`
      });
    } catch (err: any) {
      checks.push({
        id: 'gmail_encryption_key',
        label: 'GMAIL_TOKEN_ENCRYPTION_KEY',
        status: 'FAIL',
        summary: err?.message || 'GMAIL_TOKEN_ENCRYPTION_KEY failed exact 32-byte validation.',
        remediation: 'Generate a valid 32-byte key via: npm run final:gmail-check -- --generate-key'
      });
    }
  }

  // 4. EMAIL_FROM
  const emailFrom = getEnvValue('EMAIL_FROM', env);
  const normalizedFrom = (emailFrom.match(/<([^<>]+)>/)?.[1] || emailFrom).trim().toLowerCase();
  if (!normalizedFrom) {
    checks.push({
      id: 'email_from',
      label: 'EMAIL_FROM',
      status: 'BLOCKED',
      summary: `EMAIL_FROM is unset (expected ${ADMIN_DESIGNATED_GMAIL_SENDER}).`,
      remediation: `Set EMAIL_FROM=${ADMIN_DESIGNATED_GMAIL_SENDER}`
    });
  } else if (normalizedFrom !== ADMIN_DESIGNATED_GMAIL_SENDER) {
    checks.push({
      id: 'email_from',
      label: 'EMAIL_FROM',
      status: 'FAIL',
      summary: `EMAIL_FROM '${normalizedFrom}' does not match designated Admin sender '${ADMIN_DESIGNATED_GMAIL_SENDER}'.`,
      remediation: `Set EMAIL_FROM=${ADMIN_DESIGNATED_GMAIL_SENDER}`
    });
  } else {
    checks.push({
      id: 'email_from',
      label: 'EMAIL_FROM',
      status: 'PASS',
      summary: `Matches designated Admin sender (${ADMIN_DESIGNATED_GMAIL_SENDER}).`
    });
  }

  // 5. GOOGLE_OAUTH_REDIRECT_URI
  const redirectValidation = validateConfiguredGmailRedirectUri(env);
  if (!redirectValidation.provided) {
    checks.push({
      id: 'gmail_redirect_uri',
      label: 'GOOGLE_OAUTH_REDIRECT_URI',
      status: 'BLOCKED',
      summary: `GOOGLE_OAUTH_REDIRECT_URI is not set (expected exact URL ending with ${GMAIL_CALLBACK_PATH}).`,
      detail: `Recommended preview callback URIs: ${RECOMMENDED_GMAIL_REDIRECT_URIS.join(' | ')}`
    });
  } else if (!redirectValidation.valid) {
    checks.push({
      id: 'gmail_redirect_uri',
      label: 'GOOGLE_OAUTH_REDIRECT_URI',
      status: 'FAIL',
      summary: redirectValidation.reason || 'Redirect URI failed strict exact-callback validation.',
      remediation: `Remove any trailing slash, query params, or accidental "Copy" suffix; use exact .../api/oauth/gmail/callback`
    });
  } else {
    checks.push({
      id: 'gmail_redirect_uri',
      label: 'GOOGLE_OAUTH_REDIRECT_URI',
      status: 'PASS',
      summary: `Valid exact callback URI (${redirectValidation.uri}).`
    });
  }

  let liveStatus: any = undefined;
  let testEmailDelivery: GmailCheckResult['testEmailDelivery'] = undefined;

  // 6. Optional Live Server OAuth Status & Ownership Verification
  const targetUrl = (opts.appUrl || getEnvValue('APP_URL', env) || getEnvValue('WORKER_URL', env)).replace(/\/+$/, '');
  if (targetUrl && redirectValidation.valid && /^https:\/\//i.test(targetUrl) && /^http:\/\/localhost\b/i.test(redirectValidation.uri)) {
    checks.push({
      id: 'gmail_redirect_host_alignment',
      label: 'Redirect URI Host Alignment',
      status: 'FAIL',
      summary: `Production/HTTPS target (${targetUrl}) mismatches localhost GOOGLE_OAUTH_REDIRECT_URI (${redirectValidation.uri}).`
    });
  }

  if (opts.verifyConnection || opts.sendTest) {
    if (!targetUrl) {
      checks.push({
        id: 'gmail_live_status',
        label: 'Live Gmail OAuth Status',
        status: 'BLOCKED',
        summary: 'No target --url or APP_URL/WORKER_URL specified for live status verification.'
      });
    } else {
      try {
        const headers: Record<string, string> = {};
        if (opts.adminToken) {
          headers.Authorization = `Bearer ${opts.adminToken}`;
        }
        const endpoint = opts.adminToken
          ? `${targetUrl}/api/system/email-config/gmail/status`
          : `${targetUrl}/api/auth/email/provider-status`;
        const res = await fetchFn(endpoint, { headers });
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.toLowerCase().includes('application/json')) {
          checks.push({
            id: 'gmail_live_status',
            label: 'Live Gmail OAuth Status',
            status: 'FAIL',
            summary: `Expected JSON from ${endpoint}, got '${contentType}' (HTTP ${res.status}).`
          });
        } else {
          const data: any = await res.json();
          liveStatus = data;
          const gmailSender = data?.gmailSender || data?.providerStatus?.gmailSender;
          const connectedEmail = String(gmailSender?.connectedEmail || '').toLowerCase();
          if (!res.ok) {
            checks.push({
              id: 'gmail_live_status',
              label: 'Live Gmail OAuth Status',
              status: 'FAIL',
              summary: `Live status endpoint returned HTTP ${res.status}: ${data?.error || 'unknown error'}`
            });
          } else if (gmailSender?.connected && connectedEmail && connectedEmail !== ADMIN_DESIGNATED_GMAIL_SENDER) {
            checks.push({
              id: 'gmail_live_status',
              label: 'Live Gmail OAuth Ownership',
              status: 'FAIL',
              summary: `Connected sender '${connectedEmail}' does not match designated Admin sender '${ADMIN_DESIGNATED_GMAIL_SENDER}'.`
            });
          } else if (gmailSender?.connected) {
            checks.push({
              id: 'gmail_live_status',
              label: 'Live Gmail OAuth Status',
              status: 'PASS',
              summary: `Gmail sender CONNECTED (${connectedEmail || ADMIN_DESIGNATED_GMAIL_SENDER}), scope=gmail.send, lastDeliveryState=${gmailSender.lastDeliveryState || 'IDLE'}.`
            });
          } else {
            checks.push({
              id: 'gmail_live_status',
              label: 'Live Gmail OAuth Status',
              status: 'PENDING',
              summary: `Server reachable, Gmail sender state is ${gmailSender?.connectionState || 'NOT_CONFIGURED'}. Complete Google OAuth consent in Admin Command Center.`,
              detail: Array.isArray(gmailSender?.missingOrInvalidConfig) && gmailSender.missingOrInvalidConfig.length > 0
                ? `Missing server config: ${gmailSender.missingOrInvalidConfig.join(', ')}`
                : undefined
            });
          }
        }
      } catch (err: any) {
        checks.push({
          id: 'gmail_live_status',
          label: 'Live Gmail OAuth Status',
          status: 'FAIL',
          summary: `Failed contacting ${targetUrl}: ${err?.message || err}`
        });
      }
    }
  }

  // 7. Authorized Real Email Delivery Probe (NEVER executes without explicit bound SEND_REAL_TEST_EMAIL approval)
  if (opts.sendTest) {
    if (!targetUrl || !opts.adminToken) {
      checks.push({
        id: 'gmail_send_test',
        label: 'Live Gmail Send Probe',
        status: 'BLOCKED',
        summary: '--send-test requires both --url=<appUrl> and --token=<adminJwt> (authenticated Admin session).'
      });
    } else {
      const recipient = (opts.toEmail || ADMIN_DESIGNATED_GMAIL_SENDER).trim().toLowerCase();
      const sendResource = {
        targetUrl,
        senderEmail: ADMIN_DESIGNATED_GMAIL_SENDER,
        recipientEmail: recipient,
        scope: 'https://www.googleapis.com/auth/gmail.send'
      };

      const sendGrant = await obtainVerifiedApproval({
        action: 'SEND_REAL_TEST_EMAIL',
        environment: targetEnv,
        resource: sendResource,
        summary: `Send 1 real verification probe email from ${ADMIN_DESIGNATED_GMAIL_SENDER} to ${recipient} via ${targetUrl}.`,
        priorGrant: opts.sendApproval,
        promptFn: opts.promptFn
      });
      const sendVerified = verifyBoundApproval(sendGrant, {
        action: 'SEND_REAL_TEST_EMAIL',
        environment: targetEnv,
        resource: sendResource
      });

      if (!sendVerified.valid) {
        testEmailDelivery = {
          lifecycleState: 'NOT_SENT',
          inboxReceiptVerified: false,
          inboxReadApproved: false,
          detail: `Blocked real test email (${sendVerified.reason}). Explicit operator approval required.`
        };
        checks.push({
          id: 'gmail_send_test',
          label: 'Live Gmail Send Probe Approval Gate',
          status: 'BLOCKED',
          summary: testEmailDelivery.detail
        });
      } else {
        try {
          const res = await fetchFn(`${targetUrl}/api/auth/email/connectivity-test`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${opts.adminToken}`,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({ recipientEmail: recipient })
          });
          const data: any = await res.json().catch(() => ({}));
          if (!res.ok || !data?.apiAccepted) {
            const msg = data?.error || `HTTP ${res.status}`;
            testEmailDelivery = {
              lifecycleState: 'FAILED',
              provider: data?.provider,
              inboxReceiptVerified: false,
              inboxReadApproved: false,
              detail: msg
            };
            checks.push({
              id: 'gmail_send_test',
              label: 'Live Gmail Send Probe',
              status: 'FAIL',
              summary: `Provider send probe failed: ${msg}`
            });
          } else {
            const messageId = String(data.providerMessageId || '');
            let inboxReceiptVerified = false;
            let inboxReadApproved = false;
            let detail = `Gmail API accepted message (provider=${data.provider}, messageId=${messageId}). Lifecycle=PROVIDER_ACCEPTED; inbox receipt requires human check or separately approved --verify-inbox.`;

            // Inbox read check strictly requires a SEPARATE explicit REQUEST_GMAIL_INBOX_READ_PERMISSION approval!
            if (opts.verifyInbox && opts.gmailReadToken && messageId) {
              const readResource = {
                targetUrl,
                mailboxOwner: ADMIN_DESIGNATED_GMAIL_SENDER,
                messageId,
                additionalScope: 'https://www.googleapis.com/auth/gmail.readonly'
              };
              const readGrant = await obtainVerifiedApproval({
                action: 'REQUEST_GMAIL_INBOX_READ_PERMISSION',
                environment: targetEnv,
                resource: readResource,
                summary: `Perform separate read-only Gmail metadata check on message ${messageId} using additional gmail.readonly permission.`,
                priorGrant: opts.inboxReadApproval,
                promptFn: opts.promptFn
              });
              const readCheck = verifyBoundApproval(readGrant, {
                action: 'REQUEST_GMAIL_INBOX_READ_PERMISSION',
                environment: targetEnv,
                resource: readResource
              });

              if (!readCheck.valid) {
                detail = `Gmail API accepted message (PROVIDER_ACCEPTED, id=${messageId}); extra inbox-read check skipped (${readCheck.reason}).`;
                checks.push({
                  id: 'gmail_inbox_read_gate',
                  label: 'Separate Inbox-Read Permission Gate',
                  status: 'BLOCKED',
                  summary: `Blocked additional gmail.readonly metadata lookup (${readCheck.reason}).`
                });
              } else {
                inboxReadApproved = true;
                try {
                  const gRes = await fetchFn(
                    `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(messageId)}?format=metadata&metadataHeaders=Subject`,
                    { headers: { Authorization: `Bearer ${opts.gmailReadToken}` } }
                  );
                  if (gRes.ok) {
                    inboxReceiptVerified = true;
                    detail = `Verified message ID ${messageId} present in mailbox metadata via separately approved readonly lookup (DELIVERY_CONFIRMED).`;
                  }
                } catch {
                  inboxReceiptVerified = false;
                }
              }
            }

            testEmailDelivery = {
              lifecycleState: inboxReceiptVerified ? 'DELIVERY_CONFIRMED' : 'PROVIDER_ACCEPTED',
              provider: data.provider,
              messageId,
              inboxReceiptVerified,
              inboxReadApproved,
              detail
            };
            checks.push({
              id: 'gmail_send_test',
              label: 'Live Gmail Send Probe',
              status: 'PASS',
              summary: detail
            });
          }
        } catch (err: any) {
          testEmailDelivery = {
            lifecycleState: 'FAILED',
            inboxReceiptVerified: false,
            inboxReadApproved: false,
            detail: err?.message || String(err)
          };
          checks.push({
            id: 'gmail_send_test',
            label: 'Live Gmail Send Probe',
            status: 'FAIL',
            summary: `Send probe error: ${err?.message || err}`
          });
        }
      }
    }
  }

  const { overallStatus } = summarizeChecks(checks);
  return { overallStatus, checks, liveStatus, testEmailDelivery };
}

async function main() {
  const { flags } = parseCliArgs();
  if (flags['generate-key']) {
    const { base64Key, hexKey } = generateAes256GcmKeyPair();
    console.log('\n=== Generated Local CSPRNG 32-Byte AES-256-GCM Encryption Key ===');
    console.log('Store strictly in server environment / Wrangler secrets. NEVER commit to Git.\n');
    console.log(`Option A (44-char Base64, 32 bytes): GMAIL_TOKEN_ENCRYPTION_KEY=${base64Key}`);
    console.log(`Option B (64-char Hex, 32 bytes):    GMAIL_TOKEN_ENCRYPTION_KEY=${hexKey}`);
    console.log('Also set: GMAIL_TOKEN_ENCRYPTION_KEY_ID=k1\n');
    return;
  }

  const result = await runGmailCheck({
    verifyConnection: Boolean(flags['verify-connection']),
    sendTest: Boolean(flags['send-test']),
    verifyInbox: Boolean(flags['verify-inbox']),
    appUrl: typeof flags.url === 'string' ? flags.url : undefined,
    adminToken: typeof flags.token === 'string' ? flags.token : undefined,
    toEmail: typeof flags.to === 'string' ? flags.to : undefined,
    gmailReadToken: typeof flags['gmail-read-token'] === 'string' ? flags['gmail-read-token'] : undefined,
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    printCheckMatrix('GMAIL OAUTH & SENDER CONFIGURATION CHECK', result.checks);
  }

  if (result.overallStatus === 'FAIL') {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:gmail-check] Error:', err?.message || err);
    process.exit(1);
  });
}
