import crypto from 'crypto';
import { db } from '../db.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import type { UserRecord } from '../types/index.ts';
import {
  ADMIN_DESIGNATED_GMAIL_SENDER,
  GMAIL_CALLBACK_PATH,
  GMAIL_OAUTH_SCOPES,
  GMAIL_SEND_SCOPE,
  RECOMMENDED_GMAIL_REDIRECT_URIS,
  GmailConnectionState,
  GmailCryptoError,
  GmailDeliveryLifecycleState,
  GmailEncryptionKeyRing,
  buildGmailCallbackUrl,
  constantTimeEqualWeb,
  decryptGmailSecret,
  encryptGmailSecret,
  formatConnectionStateLabel,
  generateCryptoUrlToken,
  getConfiguredGmailRedirectUri,
  isValidGoogleOAuthClientId,
  parseNormalizedEmailFromConfig,
  redactSensitiveAuthText,
  resolveGmailEncryptionKeyRing,
  rotateEncryptedGmailSecret,
  sanitizeEnvSecretValue,
  sanitizeOAuthAuthorizationCode,
  sanitizeTrustedAppOrigin,
  validateConfiguredGmailRedirectUri,
  validateFinalGmailCallbackUrl
} from '../../src/utils/gmailOAuthCrypto.ts';

export interface GmailSenderStatusSummary {
  designatedSender: string;
  connectedEmail: string | null;
  connectionState: GmailConnectionState;
  connectionLabel: string;
  lastDeliveryState: GmailDeliveryLifecycleState;
  lastDeliveryLabel: string;
  scopes: string[];
  clientConfigured: boolean;
  clientIdConfigured: boolean;
  clientIdValidFormat: boolean;
  clientSecretConfigured: boolean;
  encryptionKeyConfigured: boolean;
  encryptionKeyId: string;
  encryptionPreviousKeysCount: number;
  emailFromConfigured: boolean;
  emailFromMatchesDesignatedSender: boolean;
  redirectUriConfigured: boolean;
  missingOrInvalidConfig: string[];
  connected: boolean;
  oauthPending: boolean;
  callbackPath: string;
  callbackUrl: string;
  recommendedRedirectUris: readonly string[];
  connectedAt: string | null;
  connectedBy: string | null;
  lastSendAt: string | null;
  lastMessageId: string | null;
  lastErrorCode: string | null;
  lastError: string | null;
  updatedAt: string | null;
}

function getGmailOAuthClientCredentials() {
  const clientId = sanitizeEnvSecretValue(process.env.GMAIL_CLIENT_ID);
  const clientSecret = sanitizeEnvSecretValue(process.env.GMAIL_CLIENT_SECRET);
  const clientIdValidFormat = isValidGoogleOAuthClientId(clientId);
  return {
    clientId,
    clientSecret,
    clientIdConfigured: Boolean(clientId),
    clientIdValidFormat,
    clientSecretConfigured: Boolean(clientSecret),
    configured: Boolean(clientId && clientIdValidFormat && clientSecret)
  };
}

function getKeyRing(): GmailEncryptionKeyRing {
  return resolveGmailEncryptionKeyRing({
    GMAIL_TOKEN_ENCRYPTION_KEY: process.env.GMAIL_TOKEN_ENCRYPTION_KEY,
    GMAIL_TOKEN_ENCRYPTION_KEY_ID: process.env.GMAIL_TOKEN_ENCRYPTION_KEY_ID,
    GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS: process.env.GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS
  });
}

function tryGetKeyRing():
  | { ok: true; ring: GmailEncryptionKeyRing; code?: string; message?: string }
  | { ok: false; ring?: GmailEncryptionKeyRing; code: string; message: string } {
  try {
    return { ok: true, ring: getKeyRing() };
  } catch (err: any) {
    if (err instanceof GmailCryptoError) {
      return { ok: false, code: err.code, message: err.message };
    }
    return {
      ok: false,
      code: 'GMAIL_ENCRYPTION_KEY_MISSING',
      message: err?.message || 'GMAIL_TOKEN_ENCRYPTION_KEY is missing or invalid.'
    };
  }
}

async function revokeGoogleTokenBestEffort(token: string | undefined | null) {
  if (!token) return false;
  try {
    const res = await fetch('https://oauth2.googleapis.com/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: String(token) }).toString()
    });
    return res.ok;
  } catch {
    return false;
  }
}

function formatDeliveryLifecycleLabel(state: GmailDeliveryLifecycleState): string {
  switch (state) {
    case 'NOT_CONFIGURED':
      return 'Not configured';
    case 'OAUTH_PENDING':
      return 'OAuth connection pending';
    case 'CONNECTED':
      return 'Connected';
    case 'TOKEN_EXPIRED':
      return 'Token expired';
    case 'ACCESS_REVOKED':
      return 'Access revoked';
    case 'SENDING':
      return 'Sending';
    case 'PROVIDER_ACCEPTED':
      return 'Provider accepted';
    case 'DELIVERY_CONFIRMED':
      return 'Delivery confirmed';
    case 'FAILED':
      return 'Failed';
    default:
      return 'Not configured';
  }
}

export function getGmailSenderStatus(appOrigin?: string): GmailSenderStatusSummary {
  const clientCreds = getGmailOAuthClientCredentials();
  const keyCheck = tryGetKeyRing();
  const redirectCheck = validateConfiguredGmailRedirectUri(process.env);
  const configuredRedirect = redirectCheck.valid ? redirectCheck.uri : '';
  const safeOrigin = sanitizeTrustedAppOrigin(appOrigin, [process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) || 'http://localhost:3000';
  const callbackUrl = buildGmailCallbackUrl(safeOrigin, configuredRedirect);

  const emailFromCheck = parseNormalizedEmailFromConfig(process.env.EMAIL_FROM);
  const emailFromConfigured = emailFromCheck.valid;
  const emailFromMatchesDesignatedSender = emailFromCheck.valid && emailFromCheck.address === ADMIN_DESIGNATED_GMAIL_SENDER;

  const missingOrInvalidConfig: string[] = [];
  if (!clientCreds.clientIdConfigured) missingOrInvalidConfig.push('GMAIL_CLIENT_ID (missing)');
  else if (!clientCreds.clientIdValidFormat) missingOrInvalidConfig.push('GMAIL_CLIENT_ID (must end with .apps.googleusercontent.com)');
  if (!clientCreds.clientSecretConfigured) missingOrInvalidConfig.push('GMAIL_CLIENT_SECRET (missing)');
  if (!keyCheck.ok) missingOrInvalidConfig.push(`GMAIL_TOKEN_ENCRYPTION_KEY (${keyCheck.code === 'GMAIL_ENCRYPTION_KEY_INVALID_LENGTH' ? 'must decode to exact 32 bytes' : 'missing'})`);
  if (!emailFromCheck.configured) missingOrInvalidConfig.push(`EMAIL_FROM (missing; set to ${ADMIN_DESIGNATED_GMAIL_SENDER})`);
  else if (!emailFromCheck.valid) missingOrInvalidConfig.push(`EMAIL_FROM (${emailFromCheck.error || 'invalid RFC-compliant email address'})`);
  else if (!emailFromMatchesDesignatedSender) missingOrInvalidConfig.push(`EMAIL_FROM (does not match ${ADMIN_DESIGNATED_GMAIL_SENDER})`);
  if (!redirectCheck.provided) missingOrInvalidConfig.push(`GOOGLE_OAUTH_REDIRECT_URI (missing; expected ...${GMAIL_CALLBACK_PATH})`);
  else if (!redirectCheck.valid) missingOrInvalidConfig.push(`${redirectCheck.envVarName || 'GOOGLE_OAUTH_REDIRECT_URI'} (invalid: ${redirectCheck.reason || `must end with ${GMAIL_CALLBACK_PATH}`})`);

  let credRow: any = null;
  let hasPendingState = false;
  try {
    credRow = db.prepare("SELECT * FROM gmail_sender_credentials WHERE id = 'primary' LIMIT 1").first<any>();
    const pendingRow = db
      .prepare('SELECT state FROM gmail_oauth_states WHERE consumed = 0 AND expires_at > ? LIMIT 1')
      .bind(new Date().toISOString())
      .first<any>();
    hasPendingState = Boolean(pendingRow);
  } catch {
    // Table may not exist prior to migration
  }

  // Never mark CONNECTED before a real Google OAuth callback stores verified DB credentials
  let connectionState: GmailConnectionState = 'NOT_CONFIGURED';
  if (credRow?.connection_status) {
    connectionState = credRow.connection_status as GmailConnectionState;
  } else if (hasPendingState) {
    connectionState = 'OAUTH_PENDING';
  }

  // Only surface OAUTH_PENDING when no existing terminal/active credential state overrides it
  if (hasPendingState && connectionState === 'NOT_CONFIGURED') {
    connectionState = 'OAUTH_PENDING';
  }

  const rawLastSend = String(credRow?.last_send_status || 'IDLE').toUpperCase();
  let lastDeliveryState: GmailDeliveryLifecycleState = connectionState;
  if (rawLastSend === 'SENDING') lastDeliveryState = 'SENDING';
  else if (rawLastSend === 'PROVIDER_ACCEPTED') lastDeliveryState = 'PROVIDER_ACCEPTED';
  else if (rawLastSend === 'DELIVERY_CONFIRMED') lastDeliveryState = 'DELIVERY_CONFIRMED';
  else if (rawLastSend === 'FAILED') lastDeliveryState = 'FAILED';
  else lastDeliveryState = connectionState;

  const grantedScopes = credRow?.scope ? String(credRow.scope).split(/\s+/).filter(Boolean) : [];
  const hasRequiredSendScope = grantedScopes.includes(GMAIL_SEND_SCOPE);
  const matchesDesignatedSender =
    typeof credRow?.sender_email === 'string' &&
    credRow.sender_email.trim().toLowerCase() === ADMIN_DESIGNATED_GMAIL_SENDER;

  const connected =
    Boolean(credRow) &&
    connectionState === 'CONNECTED' &&
    clientCreds.configured &&
    keyCheck.ok &&
    Boolean(credRow?.encrypted_refresh_token) &&
    matchesDesignatedSender &&
    hasRequiredSendScope;

  return {
    designatedSender: ADMIN_DESIGNATED_GMAIL_SENDER,
    connectedEmail: credRow?.sender_email || (connected ? ADMIN_DESIGNATED_GMAIL_SENDER : null),
    connectionState,
    connectionLabel: formatConnectionStateLabel(connectionState),
    lastDeliveryState,
    lastDeliveryLabel: formatDeliveryLifecycleLabel(lastDeliveryState),
    scopes: grantedScopes.length > 0 ? grantedScopes : [...GMAIL_OAUTH_SCOPES],
    clientConfigured: clientCreds.configured,
    clientIdConfigured: clientCreds.clientIdConfigured,
    clientIdValidFormat: clientCreds.clientIdValidFormat,
    clientSecretConfigured: clientCreds.clientSecretConfigured,
    encryptionKeyConfigured: keyCheck.ok,
    encryptionKeyId: keyCheck.ok ? keyCheck.ring.activeKeyId : 'unconfigured',
    encryptionPreviousKeysCount: keyCheck.ok ? Math.max(0, keyCheck.ring.allKeys.length - 1) : 0,
    emailFromConfigured,
    emailFromMatchesDesignatedSender,
    redirectUriConfigured: Boolean(configuredRedirect),
    missingOrInvalidConfig,
    connected,
    oauthPending: hasPendingState,
    callbackPath: GMAIL_CALLBACK_PATH,
    callbackUrl,
    recommendedRedirectUris: RECOMMENDED_GMAIL_REDIRECT_URIS,
    connectedAt: credRow?.connected_at || null,
    connectedBy: credRow?.connected_by_username || null,
    lastSendAt: credRow?.last_send_at || null,
    lastMessageId: credRow?.last_message_id || null,
    lastErrorCode: credRow?.last_error_code || null,
    lastError: credRow?.last_error ? redactSensitiveAuthText(credRow.last_error) : null,
    updatedAt: credRow?.updated_at || null
  };
}

export function startGmailOAuthConnect(params: {
  adminUser: UserRecord;
  adminSessionId?: string;
  appOrigin: string;
  openerOrigin?: string;
  ipAddress?: string;
}): {
  success: boolean;
  status: number;
  errorCode?: string;
  error?: string;
  authorizationUrl?: string;
  redirectUri?: string;
  stateExpiresInSeconds?: number;
  browserBindingToken?: string;
  gmailSender?: GmailSenderStatusSummary;
} {
  if (params.adminUser.username.toLowerCase() !== 'secops_admin') {
    return {
      success: false,
      status: 403,
      errorCode: 'ADMIN_DESIGNATED_PRINCIPAL_ONLY',
      error: `Forbidden: Server-side Gmail OAuth sender for ${ADMIN_DESIGNATED_GMAIL_SENDER} may only be connected by secops_admin.`,
      gmailSender: getGmailSenderStatus(params.appOrigin)
    };
  }

  const clientCreds = getGmailOAuthClientCredentials();
  if (!clientCreds.clientIdConfigured || !clientCreds.clientSecretConfigured) {
    return {
      success: false,
      status: 503,
      errorCode: 'GMAIL_OAUTH_CLIENT_UNCONFIGURED',
      error:
        'Server-side Gmail OAuth is not configured: set GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET on the server before connecting.',
      gmailSender: getGmailSenderStatus(params.appOrigin)
    };
  }
  if (!clientCreds.clientIdValidFormat) {
    return {
      success: false,
      status: 503,
      errorCode: 'GMAIL_OAUTH_CLIENT_ID_INVALID',
      error:
        'GMAIL_CLIENT_ID must be a valid Google Web OAuth Client ID ending in .apps.googleusercontent.com.',
      gmailSender: getGmailSenderStatus(params.appOrigin)
    };
  }

  // Fail closed before starting OAuth if AES-256-GCM 32-byte key is missing or invalid
  const keyCheck = tryGetKeyRing();
  if (!keyCheck.ok) {
    return {
      success: false,
      status: 503,
      errorCode: keyCheck.code,
      error: keyCheck.message,
      gmailSender: getGmailSenderStatus(params.appOrigin)
    };
  }

  // Fail closed if an explicit GOOGLE_OAUTH_REDIRECT_URI / GMAIL_REDIRECT_URI env var is malformed
  const redirectCheck = validateConfiguredGmailRedirectUri(process.env);
  if (redirectCheck.provided && !redirectCheck.valid) {
    return {
      success: false,
      status: 503,
      errorCode: 'GMAIL_REDIRECT_URI_INVALID',
      error: redirectCheck.reason || `GOOGLE_OAUTH_REDIRECT_URI must be an exact callback URL ending with ${GMAIL_CALLBACK_PATH}.`,
      gmailSender: getGmailSenderStatus(params.appOrigin)
    };
  }

  const safeAppOrigin =
    sanitizeTrustedAppOrigin(params.appOrigin, [process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
    'http://localhost:3000';
  const safeOpenerOrigin = sanitizeTrustedAppOrigin(params.openerOrigin, [
    safeAppOrigin,
    process.env.APP_URL,
    process.env.ZERO_TRUST_ORIGIN
  ]);

  const state = generateCryptoUrlToken(32);
  const browserBindingToken = generateCryptoUrlToken(32);
  const browserBindingHash = crypto.createHash('sha256').update(browserBindingToken).digest('hex');
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(nowMs + 10 * 60 * 1000).toISOString();
  const redirectUri = buildGmailCallbackUrl(safeAppOrigin, redirectCheck.valid ? redirectCheck.uri : '');

  db.transaction(() => {
    db.prepare('UPDATE gmail_oauth_states SET consumed = 1, consumed_at = ? WHERE admin_user_id = ? AND consumed = 0')
      .bind(nowIso, params.adminUser.id)
      .run();

    db.prepare(
      `INSERT INTO gmail_oauth_states (
        state, admin_user_id, admin_username, admin_session_id,
        expected_sender_email, redirect_uri, opener_origin, browser_binding_hash, expires_at, consumed, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
    )
      .bind(
        state,
        params.adminUser.id,
        params.adminUser.username,
        params.adminSessionId || null,
        ADMIN_DESIGNATED_GMAIL_SENDER,
        redirectUri,
        safeOpenerOrigin,
        browserBindingHash,
        expiresAtIso,
        nowIso
      )
      .run();
  });

  const authParams = new URLSearchParams({
    client_id: clientCreds.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: GMAIL_OAUTH_SCOPES.join(' '),
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: 'true',
    login_hint: ADMIN_DESIGNATED_GMAIL_SENDER,
    state
  });
  const authorizationUrl = `https://accounts.google.com/o/oauth2/v2/auth?${authParams.toString()}`;

  auditRepository.record({
    username: params.adminUser.username,
    requested_function: '/api/system/email-config/gmail/connect',
    calculated_risk: 5,
    status: 'ALLOWED',
    reason: `[GMAIL OAUTH INITIATED] Administrator [${params.adminUser.username}] initiated server-side Gmail OAuth consent for [${ADMIN_DESIGNATED_GMAIL_SENDER}].`,
    verification_latency_ms: 0.8,
    event_type: 'ADMIN_GMAIL_OAUTH_INITIATED'
  });

  auditRepository.broadcast({
    type: 'EMAIL_GOVERNANCE_UPDATED',
    data: { action: 'GMAIL_OAUTH_PENDING', username: params.adminUser.username },
    timestamp: nowIso
  });

  return {
    success: true,
    status: 200,
    authorizationUrl,
    redirectUri,
    stateExpiresInSeconds: 600,
    browserBindingToken,
    gmailSender: getGmailSenderStatus(safeAppOrigin)
  };
}

export async function handleGmailOAuthCallback(params: {
  code?: string;
  state?: string;
  error?: string;
  errorDescription?: string;
  browserBindingCookie?: string | null;
  ipAddress?: string;
}): Promise<{
  success: boolean;
  status: number;
  connectionState: GmailConnectionState;
  errorCode?: string;
  message: string;
  senderEmail?: string;
  openerOrigin?: string | null;
}> {
  const cleanState = typeof params.state === 'string' ? params.state.trim() : '';
  if (!cleanState || cleanState.length < 16) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_STATE_MISSING',
      message: 'Missing or invalid OAuth CSRF state parameter.'
    };
  }

  const stateRow = db
    .prepare('SELECT * FROM gmail_oauth_states WHERE state = ? LIMIT 1')
    .bind(cleanState)
    .first<any>();

  if (!stateRow) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_STATE_INVALID',
      message: 'OAuth state is unknown or has been purged.'
    };
  }

  if (stateRow.consumed) {
    return {
      success: false,
      status: 409,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_STATE_REPLAYED',
      message: 'OAuth state token was already consumed. Start a new Connect Gmail Sender request.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const nowIso = new Date().toISOString();
  if (new Date(stateRow.expires_at).getTime() <= Date.now()) {
    db.prepare('UPDATE gmail_oauth_states SET consumed = 1, consumed_at = ? WHERE state = ?')
      .bind(nowIso, cleanState)
      .run();
    return {
      success: false,
      status: 410,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_STATE_EXPIRED',
      message: 'OAuth authorization session expired (10-minute limit). Please click Connect Gmail Sender again.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  // Verify HttpOnly browser session cookie digest BEFORE consuming state / exchanging authorization code
  const expectedBindingHash = typeof stateRow.browser_binding_hash === 'string' ? stateRow.browser_binding_hash.trim() : '';
  const presentedCookieToken = typeof params.browserBindingCookie === 'string' ? params.browserBindingCookie.trim() : '';
  const presentedBindingHash = presentedCookieToken
    ? crypto.createHash('sha256').update(presentedCookieToken).digest('hex')
    : '';
  const bindingValid = Boolean(expectedBindingHash && presentedBindingHash && constantTimeEqualWeb(presentedBindingHash, expectedBindingHash));

  if (!bindingValid) {
    db.prepare('UPDATE gmail_oauth_states SET consumed = 1, consumed_at = ? WHERE state = ? AND consumed = 0')
      .bind(nowIso, cleanState)
      .run();

    auditRepository.record({
      username: stateRow.admin_username || 'unknown',
      requested_function: '/api/oauth/gmail/callback',
      calculated_risk: 90,
      status: 'BLOCKED',
      reason: `[GMAIL OAUTH BINDING MISMATCH] Rejected OAuth callback for [${stateRow.admin_username}] due to missing or mismatched HttpOnly browser binding cookie.`,
      verification_latency_ms: 1.0,
      event_type: 'ADMIN_GMAIL_OAUTH_BINDING_MISMATCH'
    });

    return {
      success: false,
      status: 403,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_SESSION_BINDING_MISMATCH',
      message: 'OAuth callback browser session binding cookie is missing or invalid. Restart Connect Gmail Sender from your active Administrator browser session.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const cas = db
    .prepare('UPDATE gmail_oauth_states SET consumed = 1, consumed_at = ? WHERE state = ? AND consumed = 0')
    .bind(nowIso, cleanState)
    .run();

  if (!cas.changes) {
    return {
      success: false,
      status: 409,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_STATE_REPLAYED',
      message: 'OAuth state token was already consumed concurrently.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  if (params.error) {
    const isDenied = params.error === 'access_denied';
    const nextConnState: GmailConnectionState = isDenied ? 'ACCESS_REVOKED' : 'FAILED';
    const detail = params.errorDescription || params.error;

    auditRepository.record({
      username: stateRow.admin_username,
      requested_function: '/api/oauth/gmail/callback',
      calculated_risk: 20,
      status: 'BLOCKED',
      reason: `[GMAIL OAUTH CANCELLED/DENIED] Admin [${stateRow.admin_username}] OAuth callback returned [${params.error}]: ${detail}`,
      verification_latency_ms: 1.0,
      event_type: 'ADMIN_GMAIL_OAUTH_FAILED'
    });

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'GMAIL_OAUTH_CANCELLED', error: params.error },
      timestamp: nowIso
    });

    return {
      success: false,
      status: 400,
      connectionState: nextConnState,
      errorCode: isDenied ? 'OAUTH_ACCESS_DENIED' : 'OAUTH_CALLBACK_ERROR',
      message: isDenied
        ? `Google OAuth consent was cancelled or denied (${detail}). Ensure ${ADMIN_DESIGNATED_GMAIL_SENDER} is added as an Audience Test User in Google Cloud Console if the app is in Testing mode.`
        : `Google OAuth returned error: ${detail}`,
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const codeCheck = sanitizeOAuthAuthorizationCode(params.code);
  if (!codeCheck.valid) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: params.code ? 'OAUTH_CODE_INVALID' : 'OAUTH_CODE_MISSING',
      message: codeCheck.reason || 'Missing Google authorization code in callback query.',
      openerOrigin: stateRow.opener_origin || null
    };
  }
  const code = codeCheck.code;

  const stateUrlCheck = validateFinalGmailCallbackUrl(stateRow.redirect_uri);
  if (!stateUrlCheck.valid) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_REDIRECT_URI_INVALID',
      message: stateUrlCheck.reason || `OAuth state redirect URI must end with ${GMAIL_CALLBACK_PATH}.`,
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const redirectCheck = validateConfiguredGmailRedirectUri(process.env);
  if (redirectCheck.provided && !redirectCheck.valid) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_REDIRECT_URI_INVALID',
      message: redirectCheck.reason || `Server GOOGLE_OAUTH_REDIRECT_URI must match exact callback path ${GMAIL_CALLBACK_PATH}.`,
      openerOrigin: stateRow.opener_origin || null
    };
  }
  if (redirectCheck.valid && stateRow.redirect_uri !== redirectCheck.uri) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'OAUTH_REDIRECT_URI_MISMATCH',
      message: 'OAuth state redirect_uri does not match server configured redirect URI.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const clientCreds = getGmailOAuthClientCredentials();
  if (!clientCreds.configured) {
    return {
      success: false,
      status: 503,
      connectionState: 'NOT_CONFIGURED',
      errorCode: 'GMAIL_OAUTH_CLIENT_UNCONFIGURED',
      message: 'Server-side GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET are not configured.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const keyCheck = tryGetKeyRing();
  if (!keyCheck.ok) {
    return {
      success: false,
      status: 503,
      connectionState: 'FAILED',
      errorCode: keyCheck.code,
      message: keyCheck.message,
      openerOrigin: stateRow.opener_origin || null
    };
  }

  let tokenData: any;
  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: clientCreds.clientId,
        client_secret: clientCreds.clientSecret,
        redirect_uri: stateRow.redirect_uri,
        grant_type: 'authorization_code'
      }).toString()
    });
    tokenData = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenData?.access_token) {
      const msg =
        tokenData?.error_description || tokenData?.error || `Token exchange failed (HTTP ${tokenRes.status}).`;
      auditRepository.record({
        username: stateRow.admin_username,
        requested_function: '/api/oauth/gmail/callback',
        calculated_risk: 25,
        status: 'BLOCKED',
        reason: `[GMAIL OAUTH TOKEN EXCHANGE FAILED] ${msg}`,
        verification_latency_ms: 1.0,
        event_type: 'ADMIN_GMAIL_OAUTH_FAILED'
      });
      return {
        success: false,
        status: 502,
        connectionState: 'FAILED',
        errorCode: 'GMAIL_TOKEN_EXCHANGE_FAILED',
        message: `Google token exchange failed: ${msg}`,
        openerOrigin: stateRow.opener_origin || null
      };
    }
  } catch (err: any) {
    return {
      success: false,
      status: 502,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_TOKEN_EXCHANGE_NETWORK_ERROR',
      message: err?.message || 'Network failure contacting Google OAuth token endpoint.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  // Strictly verify that Google actually granted the required gmail.send scope
  const rawGrantedScope = typeof tokenData.scope === 'string' ? tokenData.scope.trim() : '';
  const grantedScopeSet = new Set(rawGrantedScope.split(/\s+/).filter(Boolean));
  if (!grantedScopeSet.has(GMAIL_SEND_SCOPE)) {
    await revokeGoogleTokenBestEffort(tokenData.refresh_token || tokenData.access_token);
    auditRepository.record({
      username: stateRow.admin_username,
      requested_function: '/api/oauth/gmail/callback',
      calculated_risk: 65,
      status: 'BLOCKED',
      reason: `[GMAIL OAUTH SCOPE DENIED] Granted scopes (${rawGrantedScope || 'none'}) omitted required ${GMAIL_SEND_SCOPE}. Grant was revoked and not stored.`,
      verification_latency_ms: 1.1,
      event_type: 'ADMIN_GMAIL_OAUTH_SCOPE_DENIED'
    });
    return {
      success: false,
      status: 403,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_SCOPE_NOT_GRANTED',
      message: `Required permission (${GMAIL_SEND_SCOPE}) was not granted on the Google consent screen. Approve Gmail send access and reconnect.`,
      openerOrigin: stateRow.opener_origin || null
    };
  }

  // Verify authenticated Google account matches designated sender saidineshreddyp255@gmail.com
  let googleEmail = '';
  let googleEmailVerified = false;
  let googleSub: string | null = null;
  try {
    const userinfoRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const userinfo: any = await userinfoRes.json().catch(() => ({}));
    if (!userinfoRes.ok || !userinfo?.email) {
      return {
        success: false,
        status: 502,
        connectionState: 'FAILED',
        errorCode: 'GMAIL_USERINFO_FAILED',
        message: 'Could not verify authenticated Google account identity from userinfo endpoint.',
        openerOrigin: stateRow.opener_origin || null
      };
    }
    googleEmail = String(userinfo.email).trim().toLowerCase();
    googleEmailVerified = userinfo.verified_email === true || userinfo.email_verified === true;
    googleSub = typeof userinfo.id === 'string' ? userinfo.id : typeof userinfo.sub === 'string' ? userinfo.sub : null;
  } catch (err: any) {
    return {
      success: false,
      status: 502,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_USERINFO_NETWORK_ERROR',
      message: err?.message || 'Network failure verifying authenticated Google account.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  if (!googleEmailVerified || googleEmail !== stateRow.expected_sender_email.toLowerCase()) {
    await revokeGoogleTokenBestEffort(tokenData.refresh_token || tokenData.access_token);

    auditRepository.record({
      username: stateRow.admin_username,
      requested_function: '/api/oauth/gmail/callback',
      calculated_risk: 80,
      status: 'BLOCKED',
      reason: `[GMAIL SENDER ACCOUNT MISMATCH] Rejected OAuth grant for [${googleEmail || 'unknown'}] (verified=${googleEmailVerified}). Expected [${stateRow.expected_sender_email}]. Tokens were NOT stored.`,
      verification_latency_ms: 1.2,
      event_type: 'ADMIN_GMAIL_OAUTH_MISMATCH'
    });

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'GMAIL_OAUTH_MISMATCH', expected: stateRow.expected_sender_email },
      timestamp: nowIso
    });

    return {
      success: false,
      status: 403,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_ACCOUNT_MISMATCH',
      message: `Authenticated Google account [${googleEmail || 'unknown'}] does not match required designated sender [${stateRow.expected_sender_email}]. Tokens were rejected and not stored.`,
      openerOrigin: stateRow.opener_origin || null
    };
  }

  // Enforce google_sub consistency if an existing sender binding exists
  const existingCred = db
    .prepare("SELECT google_sub, encrypted_refresh_token FROM gmail_sender_credentials WHERE id = 'primary' LIMIT 1")
    .first<any>();

  if (existingCred?.google_sub && googleSub && existingCred.google_sub !== googleSub) {
    await revokeGoogleTokenBestEffort(tokenData.refresh_token || tokenData.access_token);
    auditRepository.record({
      username: stateRow.admin_username,
      requested_function: '/api/oauth/gmail/callback',
      calculated_risk: 85,
      status: 'BLOCKED',
      reason: `[GMAIL SUB MISMATCH] Rejected OAuth grant because authenticated Google subject ID changed unexpectedly for [${googleEmail}]. Disconnect first before re-binding.`,
      verification_latency_ms: 1.2,
      event_type: 'ADMIN_GMAIL_OAUTH_MISMATCH'
    });
    return {
      success: false,
      status: 403,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_SUB_MISMATCH',
      message: 'Google account subject identity mismatch against existing sender binding. Disconnect first before reconnecting.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const keyRing = keyCheck.ring;
  let refreshTokenToStore = typeof tokenData.refresh_token === 'string' ? tokenData.refresh_token.trim() : '';

  if (!refreshTokenToStore && existingCred?.encrypted_refresh_token) {
    try {
      refreshTokenToStore = await decryptGmailSecret(existingCred.encrypted_refresh_token, keyRing);
    } catch {
      refreshTokenToStore = '';
    }
  }

  if (!refreshTokenToStore) {
    return {
      success: false,
      status: 400,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_REFRESH_TOKEN_MISSING',
      message:
        'Google did not return an offline refresh_token. Remove prior app access in Google Account permissions and reconnect with prompt=consent.',
      openerOrigin: stateRow.opener_origin || null
    };
  }

  const encryptedRefresh = await encryptGmailSecret(refreshTokenToStore, keyRing);
  const encryptedAccess = await encryptGmailSecret(String(tokenData.access_token), keyRing);
  const expiresInSec = Number(tokenData.expires_in) > 0 ? Number(tokenData.expires_in) : 3500;
  const accessExpiresIso = new Date(Date.now() + expiresInSec * 1000).toISOString();

  db.prepare(
    `INSERT INTO gmail_sender_credentials (
      id, sender_email, google_sub, scope, encrypted_refresh_token, cipher_version,
      encrypted_access_token, access_token_expires_at, connection_status,
      last_error_code, last_error, last_send_status, connected_at,
      connected_by_id, connected_by_username, updated_at
    ) VALUES ('primary', ?, ?, ?, ?, 'aes-256-gcm-v2', ?, ?, 'CONNECTED', NULL, NULL, 'IDLE', ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      sender_email = excluded.sender_email,
      google_sub = excluded.google_sub,
      scope = excluded.scope,
      encrypted_refresh_token = excluded.encrypted_refresh_token,
      cipher_version = excluded.cipher_version,
      encrypted_access_token = excluded.encrypted_access_token,
      access_token_expires_at = excluded.access_token_expires_at,
      connection_status = 'CONNECTED',
      last_error_code = NULL,
      last_error = NULL,
      connected_at = excluded.connected_at,
      connected_by_id = excluded.connected_by_id,
      connected_by_username = excluded.connected_by_username,
      updated_at = excluded.updated_at`
  )
    .bind(
      googleEmail,
      googleSub,
      rawGrantedScope,
      encryptedRefresh,
      encryptedAccess,
      accessExpiresIso,
      nowIso,
      stateRow.admin_user_id,
      stateRow.admin_username,
      nowIso
    )
    .run();

  auditRepository.record({
    username: stateRow.admin_username,
    requested_function: '/api/oauth/gmail/callback',
    calculated_risk: 0,
    status: 'ALLOWED',
    reason: `[GMAIL SENDER CONNECTED] Administrator [${stateRow.admin_username}] verified and encrypted offline Gmail OAuth sender credentials for [${googleEmail}].`,
    verification_latency_ms: 1.1,
    event_type: 'ADMIN_GMAIL_OAUTH_CONNECTED'
  });

  auditRepository.broadcast({
    type: 'EMAIL_GOVERNANCE_UPDATED',
    data: { action: 'GMAIL_OAUTH_CONNECTED', senderEmail: googleEmail },
    timestamp: nowIso
  });

  return {
    success: true,
    status: 200,
    connectionState: 'CONNECTED',
    senderEmail: googleEmail,
    message: `Server-side Gmail OAuth sender connected and encrypted for ${googleEmail}.`,
    openerOrigin: stateRow.opener_origin || null
  };
}

export async function getServerGmailAccessToken(): Promise<
  | { ok: true; accessToken: string; senderEmail: string; source: 'db_oauth' | 'env_refresh_token' }
  | {
      ok: false;
      configured: boolean;
      status: number;
      errorCode: string;
      error: string;
      connectionState: GmailConnectionState;
    }
> {
  const clientCreds = getGmailOAuthClientCredentials();
  let credRow: any = null;
  try {
    credRow = db.prepare("SELECT * FROM gmail_sender_credentials WHERE id = 'primary' LIMIT 1").first<any>();
  } catch {
    credRow = null;
  }

  if (credRow && (credRow.connection_status === 'TOKEN_EXPIRED' || credRow.connection_status === 'ACCESS_REVOKED')) {
    return {
      ok: false,
      configured: true,
      status: credRow.connection_status === 'ACCESS_REVOKED' ? 403 : 401,
      errorCode:
        credRow.last_error_code ||
        (credRow.connection_status === 'ACCESS_REVOKED' ? 'GMAIL_ACCESS_REVOKED' : 'GMAIL_TOKEN_EXPIRED'),
      error:
        credRow.last_error ||
        `Gmail OAuth sender status is ${credRow.connection_status}. Reconnect ${ADMIN_DESIGNATED_GMAIL_SENDER} from Admin Command Center.`,
      connectionState: credRow.connection_status
    };
  }

  if (credRow && credRow.connection_status === 'CONNECTED' && credRow.encrypted_refresh_token) {
    if (!clientCreds.configured) {
      return {
        ok: false,
        configured: true,
        status: 503,
        errorCode: 'GMAIL_OAUTH_CLIENT_UNCONFIGURED',
        error: 'GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be set to refresh stored Gmail OAuth credentials.',
        connectionState: 'FAILED'
      };
    }

    const keyCheck = tryGetKeyRing();
    if (!keyCheck.ok) {
      return {
        ok: false,
        configured: true,
        status: 503,
        errorCode: keyCheck.code,
        error: keyCheck.message,
        connectionState: 'FAILED'
      };
    }
    const keyRing = keyCheck.ring;

    // Non-destructive transparent rotation if refresh token was encrypted under an older key/version
    let rotatedRefreshCipher: string | null = null;
    let refreshToken = '';
    try {
      const rot = await rotateEncryptedGmailSecret(credRow.encrypted_refresh_token, keyRing);
      refreshToken = await decryptGmailSecret(rot.ciphertext, keyRing);
      if (rot.rotated) {
        rotatedRefreshCipher = rot.ciphertext;
        db.prepare(
          "UPDATE gmail_sender_credentials SET encrypted_refresh_token = ?, cipher_version = 'aes-256-gcm-v2', updated_at = ? WHERE id = 'primary'"
        )
          .bind(rotatedRefreshCipher, new Date().toISOString())
          .run();
      }
    } catch (err: any) {
      markGmailConnectionError({
        connectionState: 'FAILED',
        errorCode: 'GMAIL_TOKEN_DECRYPT_FAILED',
        error: err?.message || 'Unable to decrypt stored Gmail refresh token.'
      });
      return {
        ok: false,
        configured: true,
        status: 500,
        errorCode: 'GMAIL_TOKEN_DECRYPT_FAILED',
        error: 'Stored Gmail refresh token could not be decrypted. Reconnect Gmail Sender.',
        connectionState: 'FAILED'
      };
    }

    if (credRow.encrypted_access_token && credRow.access_token_expires_at) {
      const expiresMs = new Date(credRow.access_token_expires_at).getTime();
      if (Number.isFinite(expiresMs) && expiresMs > Date.now() + 60_000) {
        try {
          const cached = await decryptGmailSecret(credRow.encrypted_access_token, keyRing);
          if (cached) {
            return {
              ok: true,
              accessToken: cached,
              senderEmail: credRow.sender_email || ADMIN_DESIGNATED_GMAIL_SENDER,
              source: 'db_oauth'
            };
          }
        } catch {
          // Fall through to refresh
        }
      }
    }

    try {
      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: clientCreds.clientId,
          client_secret: clientCreds.clientSecret,
          refresh_token: refreshToken,
          grant_type: 'refresh_token'
        }).toString()
      });
      const tokenData: any = await tokenRes.json().catch(() => ({}));
      if (!tokenRes.ok || !tokenData?.access_token) {
        const oauthErr = String(tokenData?.error || '');
        const msg =
          tokenData?.error_description || oauthErr || `Google OAuth refresh failed (HTTP ${tokenRes.status}).`;
        const isRevoked = oauthErr === 'unauthorized_client' || tokenRes.status === 403 || msg.toLowerCase().includes('revoked');
        const nextState: GmailConnectionState = isRevoked ? 'ACCESS_REVOKED' : 'TOKEN_EXPIRED';
        const errCode = isRevoked ? 'GMAIL_ACCESS_REVOKED' : 'GMAIL_TOKEN_EXPIRED';
        markGmailConnectionError({
          connectionState: nextState,
          errorCode: errCode,
          error: msg
        });
        return {
          ok: false,
          configured: true,
          status: isRevoked ? 403 : 401,
          errorCode: errCode,
          error: msg,
          connectionState: nextState
        };
      }

      const newAccessToken = String(tokenData.access_token);
      const encryptedAccess = await encryptGmailSecret(newAccessToken, keyRing);
      const expiresIn = Number(tokenData.expires_in) > 0 ? Number(tokenData.expires_in) : 3500;
      const expiresIso = new Date(Date.now() + expiresIn * 1000).toISOString();

      db.prepare(
        `UPDATE gmail_sender_credentials
         SET encrypted_access_token = ?, access_token_expires_at = ?,
             last_error_code = NULL, last_error = NULL, updated_at = ?
         WHERE id = 'primary'`
      )
        .bind(encryptedAccess, expiresIso, new Date().toISOString())
        .run();

      return {
        ok: true,
        accessToken: newAccessToken,
        senderEmail: credRow.sender_email || ADMIN_DESIGNATED_GMAIL_SENDER,
        source: 'db_oauth'
      };
    } catch (err: any) {
      return {
        ok: false,
        configured: true,
        status: 502,
        errorCode: 'GMAIL_OAUTH_NETWORK_ERROR',
        error: err?.message || 'Network failure refreshing Gmail OAuth token.',
        connectionState: 'CONNECTED'
      };
    }
  }

  // Fallback to static env GMAIL_REFRESH_TOKEN if present
  const envRefresh = process.env.GMAIL_REFRESH_TOKEN?.trim();
  if (clientCreds.configured && envRefresh) {
    try {
      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: clientCreds.clientId,
          client_secret: clientCreds.clientSecret,
          refresh_token: envRefresh,
          grant_type: 'refresh_token'
        }).toString()
      });
      const tokenData: any = await tokenRes.json().catch(() => ({}));
      if (!tokenRes.ok || !tokenData?.access_token) {
        const msg =
          tokenData?.error_description || tokenData?.error || `Google OAuth refresh failed (HTTP ${tokenRes.status}).`;
        return {
          ok: false,
          configured: true,
          status: 401,
          errorCode: 'GMAIL_TOKEN_EXPIRED',
          error: msg,
          connectionState: 'TOKEN_EXPIRED'
        };
      }
      return {
        ok: true,
        accessToken: String(tokenData.access_token),
        senderEmail: process.env.GMAIL_SENDER_EMAIL?.trim() || ADMIN_DESIGNATED_GMAIL_SENDER,
        source: 'env_refresh_token'
      };
    } catch (err: any) {
      return {
        ok: false,
        configured: true,
        status: 502,
        errorCode: 'GMAIL_OAUTH_NETWORK_ERROR',
        error: err?.message || 'Network failure exchanging env Gmail refresh token.',
        connectionState: 'FAILED'
      };
    }
  }

  return {
    ok: false,
    configured: false,
    status: 503,
    errorCode: 'NOT_CONFIGURED',
    error: 'Server Gmail OAuth sender is not configured.',
    connectionState: 'NOT_CONFIGURED'
  };
}

export function markGmailConnectionError(params: {
  connectionState: GmailConnectionState;
  errorCode: string;
  error: string;
}) {
  const nowIso = new Date().toISOString();
  const safeErr = redactSensitiveAuthText(params.error).slice(0, 240);
  try {
    db.prepare(
      `UPDATE gmail_sender_credentials
       SET connection_status = ?, last_error_code = ?, last_error = ?,
           last_send_status = 'FAILED', encrypted_access_token = NULL,
           access_token_expires_at = NULL, updated_at = ?
       WHERE id = 'primary'`
    )
      .bind(params.connectionState, params.errorCode, safeErr, nowIso)
      .run();

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: params.connectionState, errorCode: params.errorCode },
      timestamp: nowIso
    });
  } catch {
    // ignore
  }
}

export function updateGmailSendLifecycle(params: {
  sendStatus: 'SENDING' | 'PROVIDER_ACCEPTED' | 'DELIVERY_CONFIRMED' | 'FAILED';
  messageId?: string;
  errorCode?: string;
  error?: string;
}) {
  const nowIso = new Date().toISOString();
  const safeErr = params.error ? redactSensitiveAuthText(params.error).slice(0, 240) : null;
  try {
    db.prepare(
      `UPDATE gmail_sender_credentials
       SET last_send_status = ?,
           last_send_at = CASE WHEN ? != 'SENDING' THEN ? ELSE last_send_at END,
           last_message_id = COALESCE(?, last_message_id),
           last_error_code = ?,
           last_error = ?,
           updated_at = ?
       WHERE id = 'primary'`
    )
      .bind(
        params.sendStatus,
        params.sendStatus,
        nowIso,
        params.messageId || null,
        params.errorCode || null,
        safeErr,
        nowIso
      )
      .run();
  } catch {
    // ignore
  }
}

export async function disconnectGmailSender(params: {
  adminUser: UserRecord;
  ipAddress?: string;
}): Promise<{
  success: boolean;
  status: number;
  errorCode?: string;
  error?: string;
  revokedRemote: boolean;
  gmailSender: GmailSenderStatusSummary;
}> {
  if (params.adminUser.username.toLowerCase() !== 'secops_admin') {
    return {
      success: false,
      status: 403,
      errorCode: 'ADMIN_DESIGNATED_PRINCIPAL_ONLY',
      error: `Forbidden: Server-side Gmail OAuth sender may only be disconnected by secops_admin.`,
      revokedRemote: false,
      gmailSender: getGmailSenderStatus()
    };
  }

  let revokedRemote = false;
  let credRow: any = null;
  try {
    credRow = db.prepare("SELECT * FROM gmail_sender_credentials WHERE id = 'primary' LIMIT 1").first<any>();
  } catch {
    credRow = null;
  }

  const keyCheck = tryGetKeyRing();
  if (credRow?.encrypted_refresh_token && keyCheck.ok) {
    try {
      const refreshToken = await decryptGmailSecret(credRow.encrypted_refresh_token, keyCheck.ring);
      revokedRemote = await revokeGoogleTokenBestEffort(refreshToken);
    } catch {
      revokedRemote = false;
    }
  }

  const nowIso = new Date().toISOString();
  db.transaction(() => {
    db.prepare("DELETE FROM gmail_sender_credentials WHERE id = 'primary'").run();
    db.prepare('UPDATE gmail_oauth_states SET consumed = 1, consumed_at = ? WHERE consumed = 0')
      .bind(nowIso)
      .run();
  });

  auditRepository.record({
    username: params.adminUser.username,
    requested_function: '/api/system/email-config/gmail/disconnect',
    calculated_risk: 10,
    status: 'ALLOWED',
    reason: `[GMAIL SENDER DISCONNECTED] Administrator [${params.adminUser.username}] disconnected and wiped stored Gmail OAuth sender tokens (remoteRevoke=${revokedRemote}).`,
    verification_latency_ms: 0.9,
    event_type: 'ADMIN_GMAIL_OAUTH_DISCONNECTED'
  });

  auditRepository.broadcast({
    type: 'EMAIL_GOVERNANCE_UPDATED',
    data: { action: 'GMAIL_OAUTH_DISCONNECTED', username: params.adminUser.username },
    timestamp: nowIso
  });

  return {
    success: true,
    status: 200,
    revokedRemote,
    gmailSender: getGmailSenderStatus()
  };
}
