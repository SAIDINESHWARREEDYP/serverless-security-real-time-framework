import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { db } from '../db.ts';
import {
  GmailSenderStatusSummary,
  getGmailSenderStatus,
  getServerGmailAccessToken,
  markGmailConnectionError,
  updateGmailSendLifecycle
} from './gmailOAuth.service.ts';
import {
  type GmailDeliveryLifecycleState,
  parseNormalizedEmailFromConfig,
  redactSensitiveAuthText
} from '../../src/utils/gmailOAuthCrypto.ts';

export const ADMIN_DESIGNATED_EMAIL = 'saidineshreddyp255@gmail.com';

export type EmailPurpose = 'OWNERSHIP_VERIFICATION' | 'LOGIN_OTP' | 'ADMIN_RECOVERY_ALERT' | 'APPROVAL_NOTIFICATION';

export interface EmailProviderStatus {
  configured: boolean;
  configuredProvider: 'resend' | 'gmail_oauth2_server' | 'client_oauth_bridge_required';
  resendConfigured: boolean;
  emailFromConfigured: boolean;
  sendingDomain: string | null;
  domainVerified: boolean;
  domainVerificationStatus: 'verified' | 'unverified' | 'send_only_key' | 'missing_email_from' | 'invalid_credentials' | 'not_configured';
  gmailServerOAuthConfigured: boolean;
  senderAddress: string;
  oauthClientId: string | null;
  oauthConsentTestingNote: string;
  gmailSender?: GmailSenderStatusSummary;
}

export interface SendServerEmailParams {
  to: string;
  subject: string;
  textBody: string;
  purpose: EmailPurpose;
  userId?: string | null;
  username: string;
  idempotencyKey?: string;
  transientGmailAccessToken?: string;
}

export interface SendServerEmailResult {
  success: boolean;
  status: number;
  provider: 'resend' | 'gmail_oauth2_server' | 'gmail_oauth_bridge' | 'unconfigured';
  providerMessageId?: string;
  error?: string;
  providerErrorCode?: string;
  retryAfterSeconds?: number;
  deliveryLifecycleState?: GmailDeliveryLifecycleState;
}

const UNVERIFIED_OR_PLACEHOLDER_DOMAINS = new Set([
  'resend.dev',
  'zerotrust.local',
  'localhost',
  'example.com',
  'example.org',
  'example.net'
]);

const resendDomainVerifyCache = new Map<
  string,
  {
    checkedAt: number;
    valid: boolean;
    status: number;
    domainVerificationStatus: EmailProviderStatus['domainVerificationStatus'];
    error?: string;
    errorCode?: string;
  }
>();

export function parseAndValidateEmailFrom(rawFrom?: string | null): {
  valid: boolean;
  formattedFrom?: string;
  address?: string;
  domain?: string;
  error?: string;
} {
  const parsed = parseNormalizedEmailFromConfig(rawFrom);
  if (!parsed.configured) {
    return {
      valid: false,
      error: 'EMAIL_FROM is not configured. Set EMAIL_FROM to an address on a Resend-verified sending domain.'
    };
  }
  if (!parsed.valid) {
    return {
      valid: false,
      error: parsed.error || 'EMAIL_FROM address is invalid: Please provide a valid RFC-compliant email address.'
    };
  }

  const addrCheck = normalizeAndValidateEmail(parsed.address);
  if (!addrCheck.valid || !addrCheck.normalized) {
    return {
      valid: false,
      error: `EMAIL_FROM address is invalid: ${addrCheck.error || 'Please provide a valid RFC-compliant email address.'}`
    };
  }

  const address = addrCheck.normalized;
  const domain = address.split('@')[1] || '';

  if (
    !domain ||
    domain.endsWith('.local') ||
    domain.endsWith('.invalid') ||
    domain.endsWith('.test') ||
    UNVERIFIED_OR_PLACEHOLDER_DOMAINS.has(domain) ||
    domain.endsWith('.resend.dev')
  ) {
    return {
      valid: false,
      address,
      domain,
      error: `EMAIL_FROM domain "${domain}" is not a verified custom sending domain. Configure EMAIL_FROM using your Resend-verified domain.`
    };
  }

  const formattedFrom = parsed.displayName ? `${parsed.displayName} <${address}>` : address;
  return { valid: true, formattedFrom, address, domain };
}

export async function verifyResendSendingDomain(
  resendApiKey: string,
  domain: string,
  forceRefresh = false
): Promise<{
  valid: boolean;
  status: number;
  domainVerificationStatus: EmailProviderStatus['domainVerificationStatus'];
  error?: string;
  errorCode?: string;
}> {
  const keyHash = crypto.createHash('sha256').update(resendApiKey).digest('hex').slice(0, 16);
  const cacheKey = `${keyHash}:${domain.toLowerCase()}`;
  const cached = resendDomainVerifyCache.get(cacheKey);
  if (!forceRefresh && cached && Date.now() - cached.checkedAt < 60_000) {
    return cached;
  }

  try {
    const res = await fetch('https://api.resend.com/domains', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${resendApiKey}`
      }
    });
    const body: any = await res.json().catch(() => ({}));
    const rawMsg = String(body?.message || body?.error || '');

    if (res.status === 401 || res.status === 403) {
      if (rawMsg.toLowerCase().includes('restricted to only send emails')) {
        const result = {
          checkedAt: Date.now(),
          valid: true,
          status: 200,
          domainVerificationStatus: 'send_only_key' as const
        };
        resendDomainVerifyCache.set(cacheKey, result);
        return result;
      }
      const failResult = {
        checkedAt: Date.now(),
        valid: false,
        status: 401,
        domainVerificationStatus: 'invalid_credentials' as const,
        errorCode: 'RESEND_CREDENTIALS_INVALID',
        error: rawMsg || 'RESEND_API_KEY was rejected or revoked by Resend.'
      };
      resendDomainVerifyCache.delete(cacheKey);
      return failResult;
    }

    if (!res.ok) {
      return {
        valid: false,
        status: 502,
        domainVerificationStatus: 'unverified',
        errorCode: 'RESEND_DOMAIN_CHECK_FAILED',
        error: rawMsg || `Unable to verify Resend sending domain (HTTP ${res.status}).`
      };
    }

    const domains: any[] = Array.isArray(body?.data) ? body.data : [];
    const targetLower = domain.toLowerCase();
    const matched = domains.find((d) => String(d?.name || '').trim().toLowerCase() === targetLower);
    if (!matched) {
      const failResult = {
        checkedAt: Date.now(),
        valid: false,
        status: 502,
        domainVerificationStatus: 'unverified' as const,
        errorCode: 'RESEND_DOMAIN_NOT_FOUND',
        error: `Sending domain "${domain}" is not registered under this Resend account.`
      };
      resendDomainVerifyCache.set(cacheKey, failResult);
      return failResult;
    }

    if (String(matched.status || '').toLowerCase() !== 'verified') {
      const failResult = {
        checkedAt: Date.now(),
        valid: false,
        status: 502,
        domainVerificationStatus: 'unverified' as const,
        errorCode: 'RESEND_DOMAIN_NOT_VERIFIED',
        error: `Sending domain "${domain}" is currently "${matched.status || 'unverified'}" on Resend. Complete DNS verification before sending.`
      };
      resendDomainVerifyCache.set(cacheKey, failResult);
      return failResult;
    }

    const okResult = {
      checkedAt: Date.now(),
      valid: true,
      status: 200,
      domainVerificationStatus: 'verified' as const
    };
    resendDomainVerifyCache.set(cacheKey, okResult);
    return okResult;
  } catch (err: any) {
    return {
      valid: false,
      status: 502,
      domainVerificationStatus: 'unverified',
      errorCode: 'RESEND_NETWORK_ERROR',
      error: err?.message || 'Network failure contacting Resend domains API.'
    };
  }
}

function getFirebasePublicOAuthClientId(): string | null {
  const envClientId =
    process.env.VITE_GOOGLE_OAUTH_CLIENT_ID?.trim() ||
    process.env.GOOGLE_OAUTH_CLIENT_ID?.trim();
  if (envClientId && envClientId.endsWith('.apps.googleusercontent.com') && envClientId.length >= 28) {
    return envClientId;
  }
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf-8'));
    const candidate = typeof parsed?.oAuthClientId === 'string' ? parsed.oAuthClientId.trim() : '';
    return candidate && candidate.endsWith('.apps.googleusercontent.com') ? candidate : null;
  } catch {
    return null;
  }
}

export function normalizeAndValidateEmail(raw: unknown): {
  valid: boolean;
  normalized?: string;
  error?: string;
} {
  if (typeof raw !== 'string') {
    return { valid: false, error: 'Authentication email must be a string.' };
  }
  if (/[\r\n\0\x01-\x1F\x7F]/.test(raw)) {
    return { valid: false, error: 'Email address contains invalid control characters.' };
  }
  const normalized = raw.trim().toLowerCase();
  if (!normalized) {
    return { valid: false, error: 'Authentication email cannot be empty.' };
  }
  if (normalized.length > 254) {
    return { valid: false, error: 'Authentication email exceeds 254-character maximum.' };
  }
  const emailRegex = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
  if (!emailRegex.test(normalized)) {
    return { valid: false, error: 'Please provide a valid RFC-compliant email address.' };
  }
  const [local, domain] = normalized.split('@');
  if (!local || local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return { valid: false, error: 'Invalid email local-part syntax.' };
  }
  if (!domain || !domain.includes('.')) {
    return { valid: false, error: 'Email domain must include a valid top-level domain.' };
  }
  return { valid: true, normalized };
}

export function maskEmailAddress(email?: string | null): string | null {
  if (!email || !email.includes('@')) return null;
  const clean = email.trim().toLowerCase();
  const [local, domain] = clean.split('@');
  if (!local || !domain) return null;
  const prefix = local.length <= 2 ? local[0] || 'u' : local.slice(0, 2);
  return `${prefix}••••@${domain}`;
}

export function getEmailProviderStatus(appOrigin?: string): EmailProviderStatus {
  const gmailSender = getGmailSenderStatus(appOrigin);
  const resendConfigured = Boolean(process.env.RESEND_API_KEY?.trim());
  const parsedFrom = parseAndValidateEmailFrom(process.env.EMAIL_FROM);
  const emailFromConfigured = Boolean(parsedFrom.valid && parsedFrom.formattedFrom);
  const gmailServerOAuthConfigured = Boolean(gmailSender.connected);

  const configuredProvider: EmailProviderStatus['configuredProvider'] = gmailServerOAuthConfigured
    ? 'gmail_oauth2_server'
    : resendConfigured && emailFromConfigured
    ? 'resend'
    : 'client_oauth_bridge_required';

  const senderAddress = gmailServerOAuthConfigured
    ? gmailSender.connectedEmail || ADMIN_DESIGNATED_EMAIL
    : parsedFrom.address ||
      process.env.EMAIL_FROM?.trim() ||
      process.env.GMAIL_SENDER_EMAIL?.trim() ||
      'security-noreply@zerotrust.local';

  let domainVerificationStatus: EmailProviderStatus['domainVerificationStatus'] = 'not_configured';
  if (resendConfigured) {
    domainVerificationStatus = emailFromConfigured ? 'verified' : 'missing_email_from';
  }

  return {
    configured: gmailServerOAuthConfigured || (resendConfigured && emailFromConfigured),
    configuredProvider,
    resendConfigured,
    emailFromConfigured,
    sendingDomain: parsedFrom.domain || null,
    domainVerified: resendConfigured && emailFromConfigured,
    domainVerificationStatus,
    gmailServerOAuthConfigured,
    senderAddress,
    oauthClientId: getFirebasePublicOAuthClientId(),
    oauthConsentTestingNote:
      'Connect Gmail Sender (saidineshreddyp255@gmail.com) via server-side OAuth (ensure it is added under Google Cloud OAuth Test Users while in Testing mode), or configure RESEND_API_KEY + verified EMAIL_FROM.',
    gmailSender
  };
}

export async function getLiveEmailProviderStatus(appOrigin?: string): Promise<EmailProviderStatus> {
  const base = getEmailProviderStatus(appOrigin);
  const resendKey = process.env.RESEND_API_KEY?.trim();
  const parsedFrom = parseAndValidateEmailFrom(process.env.EMAIL_FROM);
  if (!resendKey) return base;
  if (!parsedFrom.valid || !parsedFrom.domain) {
    return {
      ...base,
      configured: base.gmailServerOAuthConfigured,
      configuredProvider: base.gmailServerOAuthConfigured ? 'gmail_oauth2_server' : 'client_oauth_bridge_required',
      domainVerified: false,
      domainVerificationStatus: 'missing_email_from'
    };
  }
  const check = await verifyResendSendingDomain(resendKey, parsedFrom.domain);
  const configured = base.gmailServerOAuthConfigured || check.valid;
  return {
    ...base,
    configured,
    configuredProvider: base.gmailServerOAuthConfigured
      ? 'gmail_oauth2_server'
      : check.valid
      ? 'resend'
      : 'client_oauth_bridge_required',
    domainVerified: check.valid,
    domainVerificationStatus: check.domainVerificationStatus
  };
}

function sanitizeHeaderVal(val: string): string {
  return String(val || '').replace(/[\r\n]/g, ' ').replace(/[^\x20-\x7E]/g, '-').trim();
}

export function buildAsciiMimeMessage(params: {
  to: string;
  from?: string;
  subject: string;
  textBody: string;
}): string {
  const safeTo = sanitizeHeaderVal(params.to);
  const safeSubject = sanitizeHeaderVal(params.subject);
  const safeFrom = params.from ? sanitizeHeaderVal(params.from) : '';
  const safeBody = String(params.textBody || '')
    .replace(/\r?\n/g, '\r\n')
    .replace(/[^\x09\x0A\x0D\x20-\x7E]/g, '-');

  const headers = [
    ...(safeFrom ? [`From: ${safeFrom}`] : []),
    `To: ${safeTo}`,
    `Date: ${new Date().toUTCString()}`,
    `Subject: ${safeSubject}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 7bit'
  ];

  return `${headers.join('\r\n')}\r\n\r\n${safeBody}`;
}

function encodeBase64UrlAscii(raw: string): string {
  return Buffer.from(raw, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function recordEmailDeliveryMetadata(entry: {
  userId?: string | null;
  username: string;
  purpose: EmailPurpose;
  recipientEmail: string;
  provider: string;
  deliveryStatus: 'SENT' | 'FAILED' | 'BLOCKED';
  providerMessageId?: string;
  errorCode?: string;
  errorDetail?: string;
  idempotencyKey?: string;
}) {
  try {
    const id = `edlv_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const dbPurpose = entry.purpose === 'APPROVAL_NOTIFICATION' ? 'OWNERSHIP_VERIFICATION' : entry.purpose;
    const safeErr = entry.errorDetail ? redactSensitiveAuthText(entry.errorDetail).slice(0, 220) : null;

    db.prepare(
      `INSERT INTO email_delivery_records (
        id, user_id, username, purpose, recipient_email, provider, delivery_status,
        provider_message_id, error_code, error_detail, idempotency_key, delivery_confirmed, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
    )
      .bind(
        id,
        entry.userId || null,
        entry.username,
        dbPurpose,
        entry.recipientEmail,
        entry.provider,
        entry.deliveryStatus,
        entry.providerMessageId || null,
        entry.errorCode || null,
        safeErr,
        entry.idempotencyKey || null,
        new Date().toISOString()
      )
      .run();
  } catch {
    // Non-fatal fallback for legacy schema without new columns
    try {
      const id = `edlv_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
      const dbPurpose = entry.purpose === 'APPROVAL_NOTIFICATION' ? 'OWNERSHIP_VERIFICATION' : entry.purpose;
      const safeErr = entry.errorDetail ? redactSensitiveAuthText(entry.errorDetail).slice(0, 220) : null;
      db.prepare(
        `INSERT INTO email_delivery_records (
          id, user_id, username, purpose, recipient_email, provider, delivery_status,
          provider_message_id, error_detail, idempotency_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          id,
          entry.userId || null,
          entry.username,
          dbPurpose,
          entry.recipientEmail,
          entry.provider,
          entry.deliveryStatus,
          entry.providerMessageId || null,
          safeErr,
          entry.idempotencyKey || null,
          new Date().toISOString()
        )
        .run();
    } catch {
      // ignore
    }
  }
}

async function exchangeGoogleRefreshToken(): Promise<string> {
  const clientId = process.env.GMAIL_CLIENT_ID?.trim() || '';
  const clientSecret = process.env.GMAIL_CLIENT_SECRET?.trim() || '';
  const refreshToken = process.env.GMAIL_REFRESH_TOKEN?.trim() || '';

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
      grant_type: 'refresh_token'
    }).toString()
  });

  const tokenData: any = await tokenRes.json().catch(() => ({}));
  if (!tokenRes.ok || !tokenData?.access_token) {
    throw new Error(
      tokenData?.error_description || tokenData?.error || `Google OAuth refresh token exchange failed (HTTP ${tokenRes.status}).`
    );
  }
  return String(tokenData.access_token);
}

export async function sendServerEmail(params: SendServerEmailParams): Promise<SendServerEmailResult> {
  const emailCheck = normalizeAndValidateEmail(params.to);
  if (!emailCheck.valid || !emailCheck.normalized) {
    return {
      success: false,
      status: 400,
      provider: 'unconfigured',
      error: emailCheck.error || 'Invalid recipient email address.'
    };
  }
  const recipient = emailCheck.normalized;

  const resendApiKey = process.env.RESEND_API_KEY?.trim();
  const transientToken = params.transientGmailAccessToken?.trim();

  // 1. Primary Provider: Server-Side Admin Gmail OAuth2 Sender (DB encrypted credentials or env refresh token)
  const gmailAuth = await getServerGmailAccessToken();
  if (gmailAuth.ok) {
    updateGmailSendLifecycle({ sendStatus: 'SENDING' });
    try {
      const rawMime = buildAsciiMimeMessage({
        to: recipient,
        from: gmailAuth.senderEmail,
        subject: params.subject,
        textBody: params.textBody
      });
      const encodedRaw = encodeBase64UrlAscii(rawMime);

      const gmailRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${gmailAuth.accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ raw: encodedRaw })
      });
      const gmailBody: any = await gmailRes.json().catch(() => ({}));

      if (gmailRes.status === 401 || gmailRes.status === 403) {
        const msg =
          gmailBody?.error?.message ||
          'Google Gmail authorization expired or was revoked (HTTP 401/403). Reconnect Gmail Sender in Admin Command Center.';
        const nextState = gmailRes.status === 403 ? 'ACCESS_REVOKED' : 'TOKEN_EXPIRED';
        const errCode = gmailRes.status === 403 ? 'GMAIL_ACCESS_REVOKED' : 'GMAIL_TOKEN_EXPIRED';
        markGmailConnectionError({
          connectionState: nextState,
          errorCode: errCode,
          error: msg
        });
        recordEmailDeliveryMetadata({
          userId: params.userId,
          username: params.username,
          purpose: params.purpose,
          recipientEmail: recipient,
          provider: 'gmail_oauth2_server',
          deliveryStatus: 'FAILED',
          errorCode: errCode,
          errorDetail: msg,
          idempotencyKey: params.idempotencyKey
        });
        return {
          success: false,
          status: gmailRes.status,
          provider: 'gmail_oauth2_server',
          error: msg,
          providerErrorCode: errCode,
          deliveryLifecycleState: nextState
        };
      }

      if (!gmailRes.ok || !gmailBody?.id) {
        const msg = gmailBody?.error?.message || `Gmail API failed with HTTP ${gmailRes.status}.`;
        updateGmailSendLifecycle({
          sendStatus: 'FAILED',
          errorCode: 'GMAIL_UPSTREAM_FAILURE',
          error: msg
        });
        recordEmailDeliveryMetadata({
          userId: params.userId,
          username: params.username,
          purpose: params.purpose,
          recipientEmail: recipient,
          provider: 'gmail_oauth2_server',
          deliveryStatus: 'FAILED',
          errorCode: 'GMAIL_UPSTREAM_FAILURE',
          errorDetail: msg,
          idempotencyKey: params.idempotencyKey
        });
        return {
          success: false,
          status: 502,
          provider: 'gmail_oauth2_server',
          error: msg,
          providerErrorCode: 'GMAIL_UPSTREAM_FAILURE',
          deliveryLifecycleState: 'FAILED'
        };
      }

      const messageId = String(gmailBody.id);
      updateGmailSendLifecycle({
        sendStatus: 'PROVIDER_ACCEPTED',
        messageId
      });
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'gmail_oauth2_server',
        deliveryStatus: 'SENT',
        providerMessageId: messageId,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: true,
        status: 200,
        provider: 'gmail_oauth2_server',
        providerMessageId: messageId,
        deliveryLifecycleState: 'PROVIDER_ACCEPTED'
      };
    } catch (err: any) {
      const msg = err?.message || 'Gmail OAuth delivery exception.';
      updateGmailSendLifecycle({
        sendStatus: 'FAILED',
        errorCode: 'GMAIL_DISPATCH_EXCEPTION',
        error: msg
      });
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'gmail_oauth2_server',
        deliveryStatus: 'FAILED',
        errorCode: 'GMAIL_DISPATCH_EXCEPTION',
        errorDetail: msg,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: false,
        status: 502,
        provider: 'gmail_oauth2_server',
        error: msg,
        providerErrorCode: 'GMAIL_DISPATCH_EXCEPTION',
        deliveryLifecycleState: 'FAILED'
      };
    }
  } else if (!gmailAuth.ok && 'configured' in gmailAuth && gmailAuth.configured && !resendApiKey && !transientToken) {
    const gmailErr = gmailAuth as {
      ok: false;
      configured: boolean;
      status: number;
      errorCode: string;
      error: string;
      connectionState: any;
    };
    // Stored Gmail OAuth was configured but expired/revoked — surface exact failure state fail-closed
    recordEmailDeliveryMetadata({
      userId: params.userId,
      username: params.username,
      purpose: params.purpose,
      recipientEmail: recipient,
      provider: 'gmail_oauth2_server',
      deliveryStatus: 'FAILED',
      errorCode: gmailErr.errorCode,
      errorDetail: gmailErr.error,
      idempotencyKey: params.idempotencyKey
    });
    return {
      success: false,
      status: gmailErr.status,
      provider: 'gmail_oauth2_server',
      error: gmailErr.error,
      providerErrorCode: gmailErr.errorCode,
      deliveryLifecycleState: gmailErr.connectionState
    };
  }

  // 2. Fallback Provider: Server Resend Provider (Strict verified sending domain + credentials validation)
  if (resendApiKey) {
    const parsedFrom = parseAndValidateEmailFrom(process.env.EMAIL_FROM);
    if (!parsedFrom.valid || !parsedFrom.formattedFrom || !parsedFrom.domain) {
      const msg = parsedFrom.error || 'EMAIL_FROM is not configured with a verified Resend sending domain.';
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'resend',
        deliveryStatus: 'FAILED',
        errorCode: 'EMAIL_FROM_UNVERIFIED_OR_MISSING',
        errorDetail: msg,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: false,
        status: 503,
        provider: 'resend',
        error: msg,
        providerErrorCode: 'EMAIL_FROM_UNVERIFIED_OR_MISSING',
        deliveryLifecycleState: 'FAILED'
      };
    }

    const domainCheck = await verifyResendSendingDomain(resendApiKey, parsedFrom.domain);
    if (!domainCheck.valid) {
      const errMsg = domainCheck.error || 'Resend sending domain verification failed.';
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'resend',
        deliveryStatus: 'FAILED',
        errorCode: domainCheck.errorCode || 'RESEND_DOMAIN_NOT_VERIFIED',
        errorDetail: errMsg,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: false,
        status: domainCheck.status,
        provider: 'resend',
        error: errMsg,
        providerErrorCode: domainCheck.errorCode || 'RESEND_DOMAIN_NOT_VERIFIED',
        deliveryLifecycleState: 'FAILED'
      };
    }

    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendApiKey}`,
          'Content-Type': 'application/json',
          ...(params.idempotencyKey ? { 'Idempotency-Key': params.idempotencyKey } : {})
        },
        body: JSON.stringify({
          from: parsedFrom.formattedFrom,
          to: [recipient],
          subject: sanitizeHeaderVal(params.subject),
          text: params.textBody
        })
      });
      const body: any = await res.json().catch(() => ({}));
      if (!res.ok || !body?.id) {
        const msg = String(body?.message || body?.error || `Email provider Resend rejected delivery (HTTP ${res.status}).`);
        const lowerMsg = msg.toLowerCase();
        const isCredentialErr = res.status === 401 || (res.status === 403 && !lowerMsg.includes('domain'));
        const isDomainErr = res.status === 403 && lowerMsg.includes('domain');
        const isRateLimit = res.status === 429;
        const retryHeader = Number(res.headers.get('retry-after') || '0');
        const retryAfterSeconds = isRateLimit ? (Number.isFinite(retryHeader) && retryHeader > 0 ? Math.ceil(retryHeader) : 20) : undefined;

        if (isCredentialErr || isDomainErr) {
          const keyHash = crypto.createHash('sha256').update(resendApiKey).digest('hex').slice(0, 16);
          resendDomainVerifyCache.delete(`${keyHash}:${parsedFrom.domain.toLowerCase()}`);
        }

        const providerErrorCode = isCredentialErr
          ? 'RESEND_CREDENTIALS_INVALID'
          : isDomainErr
          ? 'RESEND_DOMAIN_NOT_VERIFIED'
          : isRateLimit
          ? 'RESEND_RATE_LIMITED'
          : res.status === 422
          ? 'RESEND_VALIDATION_ERROR'
          : 'RESEND_DELIVERY_FAILED';

        recordEmailDeliveryMetadata({
          userId: params.userId,
          username: params.username,
          purpose: params.purpose,
          recipientEmail: recipient,
          provider: 'resend',
          deliveryStatus: 'FAILED',
          errorCode: providerErrorCode,
          errorDetail: msg,
          idempotencyKey: params.idempotencyKey
        });
        return {
          success: false,
          status: isCredentialErr ? 401 : isRateLimit ? 429 : 502,
          provider: 'resend',
          error: msg,
          providerErrorCode,
          ...(retryAfterSeconds ? { retryAfterSeconds } : {}),
          deliveryLifecycleState: 'FAILED'
        };
      }

      const messageId = String(body.id);
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'resend',
        deliveryStatus: 'SENT',
        providerMessageId: messageId,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: true,
        status: 200,
        provider: 'resend',
        providerMessageId: messageId,
        deliveryLifecycleState: 'PROVIDER_ACCEPTED'
      };
    } catch (err: any) {
      const msg = err?.message || 'Network failure connecting to Resend API.';
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: 'resend',
        deliveryStatus: 'FAILED',
        errorCode: 'RESEND_NETWORK_ERROR',
        errorDetail: msg,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: false,
        status: 502,
        provider: 'resend',
        error: msg,
        providerErrorCode: 'RESEND_NETWORK_ERROR',
        deliveryLifecycleState: 'FAILED'
      };
    }
  }

  // 3. Transient User-Authorized Gmail OAuth Access Token Bridge (legacy/client bridge fallback)
  if (transientToken) {
    const providerLabel = 'gmail_oauth_bridge' as const;
    try {
      const rawMime = buildAsciiMimeMessage({
        to: recipient,
        subject: params.subject,
        textBody: params.textBody
      });
      const encodedRaw = encodeBase64UrlAscii(rawMime);

      const gmailRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${transientToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ raw: encodedRaw })
      });
      const gmailBody: any = await gmailRes.json().catch(() => ({}));

      if (gmailRes.status === 401 || gmailRes.status === 403) {
        const msg =
          gmailBody?.error?.message ||
          'Google Gmail authorization expired or lacks gmail.send permission (HTTP 401/403).';
        recordEmailDeliveryMetadata({
          userId: params.userId,
          username: params.username,
          purpose: params.purpose,
          recipientEmail: recipient,
          provider: providerLabel,
          deliveryStatus: 'FAILED',
          errorCode: 'GMAIL_OAUTH_EXPIRED_OR_DENIED',
          errorDetail: msg,
          idempotencyKey: params.idempotencyKey
        });
        return {
          success: false,
          status: 401,
          provider: providerLabel,
          error: msg,
          providerErrorCode: 'GMAIL_OAUTH_EXPIRED_OR_DENIED',
          deliveryLifecycleState: gmailRes.status === 403 ? 'ACCESS_REVOKED' : 'TOKEN_EXPIRED'
        };
      }

      if (!gmailRes.ok || !gmailBody?.id) {
        const msg = gmailBody?.error?.message || `Gmail API failed with HTTP ${gmailRes.status}.`;
        recordEmailDeliveryMetadata({
          userId: params.userId,
          username: params.username,
          purpose: params.purpose,
          recipientEmail: recipient,
          provider: providerLabel,
          deliveryStatus: 'FAILED',
          errorCode: 'GMAIL_UPSTREAM_FAILURE',
          errorDetail: msg,
          idempotencyKey: params.idempotencyKey
        });
        return {
          success: false,
          status: 502,
          provider: providerLabel,
          error: msg,
          providerErrorCode: 'GMAIL_UPSTREAM_FAILURE',
          deliveryLifecycleState: 'FAILED'
        };
      }

      const messageId = String(gmailBody.id);
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: providerLabel,
        deliveryStatus: 'SENT',
        providerMessageId: messageId,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: true,
        status: 200,
        provider: providerLabel,
        providerMessageId: messageId,
        deliveryLifecycleState: 'PROVIDER_ACCEPTED'
      };
    } catch (err: any) {
      const msg = err?.message || 'Gmail OAuth delivery exception.';
      recordEmailDeliveryMetadata({
        userId: params.userId,
        username: params.username,
        purpose: params.purpose,
        recipientEmail: recipient,
        provider: providerLabel,
        deliveryStatus: 'FAILED',
        errorCode: 'GMAIL_DISPATCH_EXCEPTION',
        errorDetail: msg,
        idempotencyKey: params.idempotencyKey
      });
      return {
        success: false,
        status: 502,
        provider: providerLabel,
        error: msg,
        providerErrorCode: 'GMAIL_DISPATCH_EXCEPTION',
        deliveryLifecycleState: 'FAILED'
      };
    }
  }

  // 4. Fail Closed: No Email Provider Configured
  const unconfiguredMsg =
    'Server email provider is not configured (connect Gmail Sender OAuth or configure RESEND_API_KEY + verified EMAIL_FROM).';
  recordEmailDeliveryMetadata({
    userId: params.userId,
    username: params.username,
    purpose: params.purpose,
    recipientEmail: recipient,
    provider: 'unconfigured',
    deliveryStatus: 'FAILED',
    errorCode: 'EMAIL_PROVIDER_NOT_CONFIGURED',
    errorDetail: unconfiguredMsg,
    idempotencyKey: params.idempotencyKey
  });
  return {
    success: false,
    status: 503,
    provider: 'unconfigured',
    error: unconfiguredMsg,
    providerErrorCode: 'EMAIL_PROVIDER_NOT_CONFIGURED',
    deliveryLifecycleState: 'NOT_CONFIGURED'
  };
}

export function listRecentDeliveryRecords(limit = 50, userIdFilter?: string) {
  const safeLimit = Math.max(1, Math.min(200, limit));
  try {
    const rows = userIdFilter
      ? (db
          .prepare('SELECT id, user_id, username, recipient_email, purpose, provider, provider_message_id, delivery_status, error_code, error_detail, idempotency_key, delivery_confirmed, created_at FROM email_delivery_records WHERE user_id = ? ORDER BY created_at DESC LIMIT ?')
          .bind(userIdFilter, safeLimit)
          .all().results as any[])
      : (db
          .prepare('SELECT id, user_id, username, recipient_email, purpose, provider, provider_message_id, delivery_status, error_code, error_detail, idempotency_key, delivery_confirmed, created_at FROM email_delivery_records ORDER BY created_at DESC LIMIT ?')
          .bind(safeLimit)
          .all().results as any[]);
    return rows.map((row) => {
      const masked = maskEmailAddress(row.recipient_email) || 'masked-recipient';
      const safeDetail = row.error_detail ? redactSensitiveAuthText(row.error_detail) : null;
      return {
        id: row.id,
        user_id: row.user_id,
        username: row.username,
        masked_email: masked,
        recipient_masked: masked,
        purpose: row.purpose,
        provider: row.provider,
        provider_message_id: row.provider_message_id || null,
        delivery_status: row.delivery_status,
        error_code: row.error_code || null,
        error_detail: safeDetail,
        error_message: safeDetail,
        idempotency_key: row.idempotency_key || null,
        delivery_confirmed: Boolean(row.delivery_confirmed),
        created_at: row.created_at
      };
    });
  } catch {
    return [];
  }
}

export async function runSmtpConnectivityTest(params: {
  userId: string;
  username: string;
  role: string;
  appOrigin?: string;
  transientGmailAccessToken?: string;
}) {
  const testedAt = new Date().toISOString();

  // Per-user cooldown (10s) backed by SQLite so repeated test clicks cannot spam Gmail API
  try {
    const recent = db
      .prepare(
        "SELECT created_at FROM email_delivery_records WHERE user_id = ? AND idempotency_key LIKE 'smtp_connectivity_test_%' ORDER BY created_at DESC LIMIT 1"
      )
      .bind(params.userId)
      .first<{ created_at: string }>();
    if (recent?.created_at) {
      const elapsed = Date.now() - Date.parse(recent.created_at);
      if (Number.isFinite(elapsed) && elapsed >= 0 && elapsed < 10_000) {
        const retryAfterSeconds = Math.max(1, Math.ceil((10_000 - elapsed) / 1000));
        return {
          success: false,
          status: 429,
          retryAfterSeconds,
          testedAt,
          designatedRecipient: ADMIN_DESIGNATED_EMAIL,
          apiVerification: {
            executed: false,
            provider: 'rate_limited',
            httpStatus: 429,
            statusLabel: 'FAILED' as const,
            providerMessageId: null,
            errorCode: 'CONNECTIVITY_TEST_COOLDOWN',
            providerResponse: `Connectivity test cooldown active. Retry in ${retryAfterSeconds}s.`,
            testedAt
          },
          mailboxDeliveryExpectation: {
            verified: false as const,
            state: 'NOT_DELIVERED' as const,
            designatedRecipient: ADMIN_DESIGNATED_EMAIL,
            note: 'Connectivity probe skipped due to active rate-limit cooldown.'
          },
          gmailSender: getGmailSenderStatus(params.appOrigin),
          error: `Connectivity test cooldown active. Try again in ${retryAfterSeconds}s.`
        };
      }
    }
  } catch {
    // non-fatal cooldown check
  }

  const sendRes = await sendServerEmail({
    to: ADMIN_DESIGNATED_EMAIL,
    subject: `[Zero-Trust Connectivity Probe] Gmail API Test — ${params.username}`,
    textBody: [
      'Serverless Security Verification Framework',
      '==========================================',
      'SMTP / GMAIL API CONNECTIVITY DIAGNOSTIC PROBE',
      '',
      `Triggered By: ${params.username} (${params.role})`,
      `Designated Mailbox Target: ${ADMIN_DESIGNATED_EMAIL}`,
      `Timestamp (UTC): ${testedAt}`,
      '',
      'This diagnostic probe verifies server-side provider acceptance only.',
      'Confirm receipt in the designated inbox/spam folder separately.'
    ].join('\r\n'),
    purpose: 'ADMIN_RECOVERY_ALERT',
    userId: params.userId,
    username: params.username,
    idempotencyKey: `smtp_connectivity_test_${params.userId}_${Date.now()}`,
    transientGmailAccessToken: params.transientGmailAccessToken
  });

  const apiStatusLabel = sendRes.success
    ? ('PROVIDER_ACCEPTED' as const)
    : sendRes.provider === 'unconfigured' || sendRes.providerErrorCode === 'EMAIL_PROVIDER_NOT_CONFIGURED'
    ? ('NOT_CONFIGURED' as const)
    : ('FAILED' as const);

  const gmailSender = getGmailSenderStatus(params.appOrigin);

  return {
    success: sendRes.success,
    status: sendRes.status,
    testedAt,
    designatedRecipient: ADMIN_DESIGNATED_EMAIL,
    ...(sendRes.retryAfterSeconds ? { retryAfterSeconds: sendRes.retryAfterSeconds } : {}),
    apiVerification: {
      executed: true,
      provider: sendRes.provider,
      httpStatus: sendRes.status,
      statusLabel: apiStatusLabel,
      providerMessageId: sendRes.providerMessageId || null,
      errorCode: sendRes.providerErrorCode || null,
      providerResponse: sendRes.success
        ? `Provider (${sendRes.provider}) accepted diagnostic email (messageId=${sendRes.providerMessageId}).`
        : sendRes.error || `Provider (${sendRes.provider}) returned HTTP ${sendRes.status}.`,
      testedAt
    },
    mailboxDeliveryExpectation: {
      verified: false as const,
      state: sendRes.success
        ? ('MANUAL_INBOX_CONFIRMATION_REQUIRED' as const)
        : ('NOT_DELIVERED' as const),
      designatedRecipient: ADMIN_DESIGNATED_EMAIL,
      note: sendRes.success
        ? `Provider API accepted the probe (${sendRes.provider}), which does NOT guarantee inbox placement. Manually inspect ${ADMIN_DESIGNATED_EMAIL} inbox/spam to confirm delivery.`
        : `No email was accepted by the provider (${sendRes.error || 'unconfigured or failed'}); no inbox delivery to ${ADMIN_DESIGNATED_EMAIL} will occur.`
    },
    gmailSender,
    ...(sendRes.success ? {} : { error: sendRes.error })
  };
}

