import crypto from 'crypto';
import { db } from '../db.ts';
import { userRepository } from '../repositories/user.repository.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import { verifyPassword } from '../utils/crypto.ts';
import {
  generateTotpSecret,
  normalizeBase32Secret,
  verifyTotpToken,
  generateRecoveryCodes
} from '../../src/utils/mfa.ts';
import {
  ADMIN_DESIGNATED_EMAIL,
  getEmailProviderStatus,
  getLiveEmailProviderStatus,
  listRecentDeliveryRecords,
  maskEmailAddress,
  normalizeAndValidateEmail,
  sendServerEmail
} from './emailDelivery.service.ts';
import type { UserRecord } from '../types/index.ts';
import { AdminSessionManager } from '../../src/durableObjects/AdminSessionDO.ts';

const ADMIN_ROLES = new Set(['Admin', 'Super Administrator', 'Security Administrator']);
const EMAIL_OTP_TTL_MS = 5 * 60 * 1000;
const OWNERSHIP_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const ADMIN_DIRECT_TOKEN_TTL_MS = 10 * 60 * 1000; // 10-minute single-use link for Admin direct verification
const EMAIL_REQUEST_TTL_MS = 48 * 60 * 60 * 1000;
const EMAIL_OTP_COOLDOWN_MS = 30 * 1000;
const EMAIL_OTP_MAX_SENDS_PER_CHALLENGE = 3;
const RECOVERY_CODES_TTL_MS = 24 * 60 * 60 * 1000;
const RECOVERY_CODES_COUNT = 7;
export const EMAIL_PERMISSION_WINDOW_DAYS = 21;
export const MONTHLY_PERMISSION_DURATION_MS = EMAIL_PERMISSION_WINDOW_DAYS * 24 * 60 * 60 * 1000;

export function isAdminRole(role?: string): boolean {
  return Boolean(role && ADMIN_ROLES.has(role));
}

export function isMonthlyEmailPermissionExpired(user: {
  role?: string;
  auth_email_approved?: boolean | number;
  auth_email_approval_expires_at?: string | null;
}): boolean {
  if (isAdminRole(user.role)) return false;
  if (!user.auth_email_approved) return false;
  if (!user.auth_email_approval_expires_at) return false;
  const expMs = Date.parse(user.auth_email_approval_expires_at);
  return Number.isFinite(expMs) && expMs <= Date.now();
}

function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

function timingSafeHexEquals(hexA: string, hexB: string): boolean {
  if (!hexA || !hexB || hexA.length !== hexB.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(hexA, 'hex'), Buffer.from(hexB, 'hex'));
  } catch {
    return false;
  }
}

export class EmailAuthService {
  public isUserAdmin(role?: string): boolean {
    return isAdminRole(role);
  }

  public ensureAdminEmailConfigInitialized() {
    const existing = db
      .prepare("SELECT * FROM admin_email_config WHERE id = 'primary' LIMIT 1")
      .first<any>();
    if (existing) return existing;

    const adminUser =
      db.prepare("SELECT id, username, auth_email FROM users WHERE LOWER(username) = 'secops_admin' LIMIT 1").first<any>() ||
      db.prepare("SELECT id, username, auth_email FROM users WHERE role IN ('Admin', 'Super Administrator', 'Security Administrator') ORDER BY created_at ASC LIMIT 1").first<any>();

    if (!adminUser) return null;

    const nowIso = new Date().toISOString();
    db.prepare(
      `INSERT INTO admin_email_config (
        id, admin_user_id, admin_username, configured_email, ownership_verified, verified_at, updated_by_id, updated_by_username, updated_at
      ) VALUES ('primary', ?, ?, ?, 0, NULL, ?, ?, ?)`
    )
      .bind(
        adminUser.id,
        adminUser.username,
        ADMIN_DESIGNATED_EMAIL,
        adminUser.id,
        adminUser.username,
        nowIso
      )
      .run();

    if (!adminUser.auth_email) {
      db.prepare('UPDATE users SET auth_email = ? WHERE id = ?')
        .bind(ADMIN_DESIGNATED_EMAIL, adminUser.id)
        .run();
    }

    return db.prepare("SELECT * FROM admin_email_config WHERE id = 'primary' LIMIT 1").first<any>();
  }

  public getAdminEmailConfig() {
    const config = this.ensureAdminEmailConfigInitialized();
    const adminUser = config?.admin_user_id ? userRepository.findById(config.admin_user_id) : null;
    return {
      config: config
        ? {
            id: config.id,
            adminUserId: config.admin_user_id,
            adminUsername: config.admin_username,
            configuredEmail: config.configured_email,
            ownershipVerified: Boolean(config.ownership_verified),
            verifiedAt: config.verified_at || null,
            updatedByUsername: config.updated_by_username || null,
            updatedAt: config.updated_at,
            emailMfaActive: Boolean(
              config.ownership_verified &&
                adminUser?.auth_email &&
                adminUser.auth_email_verified &&
                adminUser.auth_email_approved
            )
          }
        : null,
      providerStatus: getEmailProviderStatus()
    };
  }

  public async getAdminEmailConfigLive() {
    const base = this.getAdminEmailConfig();
    return {
      ...base,
      providerStatus: await getLiveEmailProviderStatus()
    };
  }

  public checkEmailAvailability(normalizedEmail: string, targetUserId: string): {
    available: boolean;
    status?: number;
    error?: string;
  } {
    const adminCfg = this.ensureAdminEmailConfigInitialized();
    const emailLower = normalizedEmail.trim().toLowerCase();

    if (
      adminCfg &&
      String(adminCfg.configured_email || ADMIN_DESIGNATED_EMAIL).toLowerCase() === emailLower &&
      adminCfg.admin_user_id !== targetUserId
    ) {
      return {
        available: false,
        status: 403,
        error: 'This email address is reserved exclusively for the SecOps Administrator account.'
      };
    }

    if (emailLower === ADMIN_DESIGNATED_EMAIL && (!adminCfg || adminCfg.admin_user_id !== targetUserId)) {
      return {
        available: false,
        status: 403,
        error: 'Administrator designated email cannot be claimed by ordinary user accounts.'
      };
    }

    const existingApproved = db
      .prepare(
        'SELECT id, username FROM users WHERE LOWER(auth_email) = LOWER(?) AND auth_email_approved = 1 AND id != ? LIMIT 1'
      )
      .bind(emailLower, targetUserId)
      .first<any>();
    if (existingApproved) {
      return {
        available: false,
        status: 409,
        error: 'This authentication email is already associated with another account.'
      };
    }

    const existingPending = db
      .prepare(
        "SELECT id, user_id FROM email_association_requests WHERE LOWER(requested_email) = LOWER(?) AND approval_status = 'PENDING' AND expires_at > ? AND user_id != ? LIMIT 1"
      )
      .bind(emailLower, new Date().toISOString(), targetUserId)
      .first<any>();
    if (existingPending) {
      return {
        available: false,
        status: 409,
        error: 'This authentication email already has a pending association request on another account.'
      };
    }

    return { available: true };
  }

  public async submitEmailAssociationRequest(params: {
    userId: string;
    username: string;
    rawEmail: string;
    requestType: 'INITIAL' | 'CHANGE';
    appOrigin?: string;
    transientGmailAccessToken?: string;
  }): Promise<{
    success: boolean;
    status: number;
    error?: string;
    request?: any;
    verificationEmailSent?: boolean;
    providerMessageId?: string;
    provider?: string;
    deliveryError?: string;
  }> {
    const check = normalizeAndValidateEmail(params.rawEmail);
    if (!check.valid || !check.normalized) {
      return { success: false, status: 400, error: check.error || 'Invalid email address.' };
    }
    const normalizedEmail = check.normalized;

    const user = userRepository.findById(params.userId);
    if (!user) {
      return { success: false, status: 404, error: 'User identity not found.' };
    }

    if (
      params.requestType === 'CHANGE' &&
      user.auth_email &&
      user.auth_email.toLowerCase() === normalizedEmail &&
      user.auth_email_approved
    ) {
      return {
        success: false,
        status: 400,
        error: 'Requested email is already your active verified and approved authentication email.'
      };
    }

    const availability = this.checkEmailAvailability(normalizedEmail, user.id);
    if (!availability.available) {
      return {
        success: false,
        status: availability.status || 409,
        error: availability.error
      };
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const reqExpiresAt = new Date(nowMs + EMAIL_REQUEST_TTL_MS).toISOString();
    const tokExpiresAt = new Date(nowMs + OWNERSHIP_TOKEN_TTL_MS).toISOString();

    const requestId = `ear_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const challengeId = `eoc_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);

    db.transaction(() => {
      // Cancel any superseded pending requests for this user
      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE user_id = ? AND approval_status = 'PENDING' AND request_type IN ('INITIAL', 'CHANGE')"
      )
        .bind(user.id)
        .run();

      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
        .bind(nowIso, user.id)
        .run();

      // Revoke outstanding email MFA challenges if user requests an email address change
      if (params.requestType === 'CHANGE') {
        db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
          .bind(nowIso, user.id)
          .run();
      }

      db.prepare(
        `INSERT INTO email_association_requests (
          id, user_id, username, requested_email, request_type, ownership_verified,
          approval_status, requested_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, 0, 'PENDING', ?, ?)`
      )
        .bind(requestId, user.id, user.username, normalizedEmail, params.requestType, nowIso, reqExpiresAt)
        .run();

      db.prepare(
        `INSERT INTO email_ownership_challenges (
          id, request_id, user_id, target_email, token_hash, expires_at, consumed, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
        .bind(challengeId, requestId, user.id, normalizedEmail, tokenHash, tokExpiresAt, nowIso)
        .run();
    });

    const baseOrigin = (params.appOrigin || 'http://localhost:3000').replace(/\/+$/, '');
    const verificationLink = `${baseOrigin}/?verifyEmailToken=${encodeURIComponent(rawToken)}`;

    const emailRes = await sendServerEmail({
      to: normalizedEmail,
      subject: `[Zero-Trust Security] Verify Your Authentication Email (${user.username})`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        '',
        `Hello ${user.username},`,
        '',
        'An authentication email association request was submitted for your account.',
        `Requested Email: ${normalizedEmail}`,
        `Request Type: ${params.requestType}`,
        '',
        'Click the single-use ownership verification link below (valid for 24 hours):',
        verificationLink,
        '',
        'Important: Email MFA becomes active ONLY after BOTH:',
        '1. You complete email ownership verification via this link, AND',
        '2. A SecOps Administrator approves the request.',
        '',
        'If you did not submit this request, ignore this email and contact Security Operations.'
      ].join('\r\n'),
      purpose: 'OWNERSHIP_VERIFICATION',
      userId: user.id,
      username: user.username,
      idempotencyKey: `own_${requestId}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    auditRepository.record({
      username: user.username,
      requested_function:
        params.requestType === 'CHANGE' ? '/api/auth/email/change-request' : '/api/auth/register',
      calculated_risk: 10,
      status: 'ALLOWED',
      reason: `[EMAIL ASSOCIATION REQUESTED] User [${user.username}] (${user.id}) requested ${params.requestType} email [${maskEmailAddress(normalizedEmail)}]. Ownership verification ${emailRes.success ? 'dispatched' : 'pending delivery'}; awaiting verification & Admin approval.`,
      verification_latency_ms: 1.1,
      event_type: 'EMAIL_ASSOCIATION_REQUESTED'
    });

    const createdReq = db
      .prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1')
      .bind(requestId)
      .first<any>();

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'REQUEST_CREATED', userId: user.id, username: user.username, requestId },
      timestamp: new Date().toISOString()
    });

    return {
      success: true,
      status: 200,
      request: createdReq,
      verificationEmailSent: emailRes.success,
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId,
      ...(emailRes.error ? { deliveryError: emailRes.error } : {})
    };
  }

  public async resendUserOwnershipVerification(params: {
    userId: string;
    requestId?: string;
    appOrigin?: string;
    transientGmailAccessToken?: string;
  }) {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    const reqRow = params.requestId
      ? db
          .prepare("SELECT * FROM email_association_requests WHERE id = ? AND user_id = ? AND approval_status = 'PENDING' LIMIT 1")
          .bind(params.requestId, user.id)
          .first<any>()
      : db
          .prepare("SELECT * FROM email_association_requests WHERE user_id = ? AND approval_status = 'PENDING' ORDER BY requested_at DESC LIMIT 1")
          .bind(user.id)
          .first<any>();

    if (!reqRow) {
      return { success: false, status: 404, error: 'No pending email association request found to verify.' };
    }
    if (reqRow.ownership_verified) {
      return { success: false, status: 409, error: 'Email ownership has already been verified. Awaiting Administrator approval.' };
    }
    if (new Date(reqRow.expires_at).getTime() <= Date.now()) {
      db.prepare("UPDATE email_association_requests SET approval_status = 'EXPIRED' WHERE id = ?").bind(reqRow.id).run();
      return { success: false, status: 410, error: 'Email association request expired. Please submit a new request.' };
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const tokExpiresAt = new Date(nowMs + OWNERSHIP_TOKEN_TTL_MS).toISOString();
    const challengeId = `eoc_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);

    db.transaction(() => {
      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE request_id = ? AND consumed = 0')
        .bind(nowIso, reqRow.id)
        .run();
      db.prepare(
        `INSERT INTO email_ownership_challenges (
          id, request_id, user_id, target_email, token_hash, expires_at, consumed, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
        .bind(challengeId, reqRow.id, user.id, reqRow.requested_email, tokenHash, tokExpiresAt, nowIso)
        .run();
    });

    const baseOrigin = (params.appOrigin || 'http://localhost:3000').replace(/\/+$/, '');
    const verificationLink = `${baseOrigin}/?verifyEmailToken=${encodeURIComponent(rawToken)}`;

    const emailRes = await sendServerEmail({
      to: reqRow.requested_email,
      subject: `[Zero-Trust Security] Verify Your Authentication Email (${user.username})`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        '',
        `Hello ${user.username},`,
        '',
        'Use the single-use verification link below to verify ownership of your authentication email (valid for 24 hours):',
        verificationLink,
        '',
        `Requested Email: ${reqRow.requested_email}`
      ].join('\r\n'),
      purpose: 'OWNERSHIP_VERIFICATION',
      userId: user.id,
      username: user.username,
      idempotencyKey: `own_resend_${challengeId}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    if (!emailRes.success) {
      return {
        success: false,
        status: emailRes.status,
        error: emailRes.error || 'Failed to dispatch verification email.',
        providerErrorCode: emailRes.providerErrorCode,
        provider: emailRes.provider
      };
    }

    return {
      success: true,
      status: 200,
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId,
      maskedEmail: maskEmailAddress(reqRow.requested_email)
    };
  }

  public async requestAdminEmailVerificationOrChange(params: {
    adminUser: UserRecord;
    rawEmail?: string;
    appOrigin?: string;
    transientGmailAccessToken?: string;
  }): Promise<{
    success: boolean;
    status: number;
    error?: string;
    config?: any;
    providerStatus?: any;
    verificationEmailSent?: boolean;
    provider?: string;
    providerMessageId?: string;
    deliveryError?: string;
    errorCode?: string;
    retryAfterSeconds?: number;
  }> {
    if (!isAdminRole(params.adminUser.role)) {
      return { success: false, status: 403, error: 'Forbidden: Only Administrators may manage administrator email configuration.' };
    }

    const cfg = this.ensureAdminEmailConfigInitialized();
    if (!cfg) {
      return { success: false, status: 500, error: 'Primary administrator account not found.' };
    }
    if (cfg.admin_user_id !== params.adminUser.id && params.adminUser.username.toLowerCase() !== 'secops_admin') {
      return {
        success: false,
        status: 403,
        error: 'Forbidden: Only the bound verified administrator principal may alter designated administrator email settings.'
      };
    }

    let targetEmail = String(cfg.configured_email).trim().toLowerCase();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    let emailChanged = false;

    if (typeof params.rawEmail === 'string' && params.rawEmail.trim()) {
      const check = normalizeAndValidateEmail(params.rawEmail);
      if (!check.valid || !check.normalized) {
        return { success: false, status: 400, error: check.error || 'Invalid administrator email address.' };
      }
      if (check.normalized !== targetEmail) {
        const avail = this.checkEmailAvailability(check.normalized, cfg.admin_user_id);
        if (!avail.available && avail.status === 409) {
          return { success: false, status: 409, error: avail.error };
        }
        targetEmail = check.normalized;
        emailChanged = true;
      }
    }

    const rateCheck = this.checkAdminEmailRateLimit(
      cfg.admin_user_id,
      params.adminUser.username,
      '/api/system/email-config/admin'
    );
    if (!rateCheck.allowed) {
      return {
        success: false,
        status: 429,
        errorCode: 'ADMIN_VERIFICATION_RATE_LIMITED',
        retryAfterSeconds: rateCheck.retryAfterSeconds,
        error: rateCheck.error,
        config: this.getAdminEmailConfig().config
      };
    }

    const reqExpiresAt = new Date(nowMs + EMAIL_REQUEST_TTL_MS).toISOString();
    const tokExpiresAt = new Date(nowMs + OWNERSHIP_TOKEN_TTL_MS).toISOString();
    const requestId = `ear_adm_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const challengeId = `eoc_adm_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);

    db.transaction(() => {
      if (emailChanged) {
        db.prepare(
          `UPDATE admin_email_config
           SET configured_email = ?, ownership_verified = 0, verified_at = NULL,
               updated_by_id = ?, updated_by_username = ?, updated_at = ?
           WHERE id = 'primary'`
        )
          .bind(targetEmail, params.adminUser.id, params.adminUser.username, nowIso)
          .run();

        db.prepare(
          'UPDATE users SET auth_email = ?, auth_email_verified = 0, auth_email_approved = 0, auth_email_approved_at = NULL, auth_email_approved_by = NULL WHERE id = ?'
        )
          .bind(targetEmail, cfg.admin_user_id)
          .run();

        db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
          .bind(nowIso, cfg.admin_user_id)
          .run();
      }

      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE user_id = ? AND approval_status = 'PENDING' AND request_type = 'ADMIN_CONFIG'"
      )
        .bind(cfg.admin_user_id)
        .run();

      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
        .bind(nowIso, cfg.admin_user_id)
        .run();

      db.prepare(
        `INSERT INTO email_association_requests (
          id, user_id, username, requested_email, request_type, ownership_verified,
          approval_status, requested_at, expires_at
        ) VALUES (?, ?, ?, ?, 'ADMIN_CONFIG', 0, 'PENDING', ?, ?)`
      )
        .bind(requestId, cfg.admin_user_id, cfg.admin_username, targetEmail, nowIso, reqExpiresAt)
        .run();

      db.prepare(
        `INSERT INTO email_ownership_challenges (
          id, request_id, user_id, target_email, token_hash, expires_at, consumed, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
        .bind(challengeId, requestId, cfg.admin_user_id, targetEmail, tokenHash, tokExpiresAt, nowIso)
        .run();
    });

    if (emailChanged) {
      auditRepository.record({
        username: params.adminUser.username,
        requested_function: '/api/system/email-config/admin',
        calculated_risk: 15,
        status: 'ALLOWED',
        reason: `[ADMIN EMAIL CHANGED] Designated administrator email updated to ${targetEmail} by ${params.adminUser.username}. Ownership verification required before Email MFA activation.`,
        verification_latency_ms: 1.0,
        event_type: 'ADMIN_EMAIL_CONFIG_UPDATED'
      });
    }

    const baseOrigin = (params.appOrigin || 'http://localhost:3000').replace(/\/+$/, '');
    const verificationLink = `${baseOrigin}/?verifyEmailToken=${encodeURIComponent(rawToken)}`;

    const emailRes = await sendServerEmail({
      to: targetEmail,
      subject: `[Zero-Trust SecOps] Verify Administrator Email (${cfg.admin_username})`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        '',
        `Administrator Account: ${cfg.admin_username} (${cfg.admin_user_id})`,
        `Designated Admin Email: ${targetEmail}`,
        '',
        'Click the single-use verification link below to verify ownership of the administrator security inbox (valid for 24 hours):',
        verificationLink,
        '',
        'Once verified, administrator login OTPs will be delivered exclusively to this address.'
      ].join('\r\n'),
      purpose: 'OWNERSHIP_VERIFICATION',
      userId: cfg.admin_user_id,
      username: cfg.admin_username,
      idempotencyKey: `adm_own_${challengeId}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    auditRepository.record({
      username: params.adminUser.username,
      requested_function: '/api/system/email-config/admin/verify',
      calculated_risk: 10,
      status: emailRes.success ? 'ALLOWED' : 'BLOCKED',
      reason: emailRes.success
        ? `[ADMIN EMAIL VERIFICATION SENT] Ownership verification link dispatched to ${targetEmail} (msgId=${emailRes.providerMessageId}).`
        : `[ADMIN EMAIL VERIFICATION FAILED] Could not dispatch ownership verification link to ${targetEmail}: ${emailRes.error}`,
      verification_latency_ms: 1.1,
      event_type: emailRes.success ? 'ADMIN_EMAIL_VERIFICATION_SENT' : 'ADMIN_EMAIL_VERIFICATION_FAILED'
    });

    if (!emailRes.success) {
      db.prepare("UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE id = ?").bind(requestId).run();
      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE id = ?')
        .bind(new Date().toISOString(), challengeId)
        .run();
      const refreshedAfterCancel = this.getAdminEmailConfig();
      return {
        success: false,
        status: emailRes.status,
        errorCode: emailRes.providerErrorCode || 'EMAIL_PROVIDER_UNCONFIGURED',
        error: emailRes.error,
        config: refreshedAfterCancel.config,
        providerStatus: await getLiveEmailProviderStatus(baseOrigin),
        verificationEmailSent: false,
        provider: emailRes.provider,
        deliveryError: emailRes.error
      };
    }

    const latest = this.getAdminEmailConfig();
    return {
      success: true,
      status: 200,
      config: latest.config,
      providerStatus: await getLiveEmailProviderStatus(baseOrigin),
      verificationEmailSent: true,
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId
    };
  }

  private checkAdminEmailRateLimit(
    adminUserId: string,
    actorUsername: string,
    routePath: string
  ): { allowed: boolean; retryAfterSeconds?: number; error?: string } {
    const windowMs = 60_000;
    const cutoffIso = new Date(Date.now() - windowMs).toISOString();
    const row = db
      .prepare(
        "SELECT COUNT(*) as cnt, MIN(requested_at) as oldest FROM email_association_requests WHERE user_id = ? AND request_type = 'ADMIN_CONFIG' AND requested_at >= ?"
      )
      .bind(adminUserId, cutoffIso)
      .first<{ cnt: number; oldest: string | null }>();
    const count = Number(row?.cnt || 0);
    if (count >= 3) {
      const oldestMs = row?.oldest ? new Date(row.oldest).getTime() : Date.now();
      const retryAfterSeconds = Math.max(1, Math.min(60, Math.ceil((oldestMs + windowMs - Date.now()) / 1000)));
      auditRepository.record({
        username: actorUsername,
        requested_function: routePath,
        calculated_risk: 50,
        status: 'BLOCKED',
        reason: `[ADMIN EMAIL RATE LIMITED] Blocked repeated administrator verification email request (${count} requests within 60s window). Retry after ${retryAfterSeconds}s.`,
        verification_latency_ms: 0.7,
        event_type: 'ADMIN_EMAIL_RATE_LIMITED'
      });
      return {
        allowed: false,
        retryAfterSeconds,
        error: `Rate limit exceeded: too many administrator verification email requests. Try again in ${retryAfterSeconds}s.`
      };
    }
    return { allowed: true };
  }

  public async directActivateAdminEmail(params: {
    adminUser: UserRecord;
    rawEmail?: string;
    currentPassword?: string;
    adminSessionId?: string;
    appOrigin?: string;
    transientGmailAccessToken?: string;
    ipAddress?: string;
  }): Promise<{
    success: boolean;
    status: number;
    error?: string;
    errorCode?: string;
    config?: any;
    providerStatus?: any;
    verificationEmailSent?: boolean;
    provider?: string;
    providerMessageId?: string;
    expiresInSeconds?: number;
    retryAfterSeconds?: number;
  }> {
    if (!isAdminRole(params.adminUser.role)) {
      return {
        success: false,
        status: 403,
        error: 'Forbidden: Only Administrators may initiate designated admin email verification.'
      };
    }

    const cfg = this.ensureAdminEmailConfigInitialized();
    if (!cfg) {
      return { success: false, status: 500, error: 'Primary administrator account not found.' };
    }
    if (cfg.admin_user_id !== params.adminUser.id && params.adminUser.username.toLowerCase() !== 'secops_admin') {
      return {
        success: false,
        status: 403,
        error: 'Forbidden: Only the bound verified administrator principal may initiate administrator email verification.'
      };
    }

    // Step-up verification required: current password OR fresh (<5m) AdminSessionDO session
    let stepUpVerified = false;
    let stepUpError = 'Step-up verification required: provide your current Administrator password or an active Admin Session verified within the last 5 minutes.';
    let stepUpStatus = 401;

    if (typeof params.currentPassword === 'string' && params.currentPassword.length > 0) {
      if (verifyPassword(params.currentPassword, params.adminUser.password_salt, params.adminUser.password_hash)) {
        stepUpVerified = true;
      } else {
        stepUpError = 'Administrator password re-authentication failed.';
      }
    } else if (typeof params.adminSessionId === 'string' && params.adminSessionId.trim()) {
      const doCheck = await AdminSessionManager.verifyAndTouchSession({
        db: db as any,
        sessionId: params.adminSessionId.trim(),
        requireFreshAuth: true,
        freshAuthMaxAgeSeconds: 300,
        ipAddress: params.ipAddress
      });
      if (doCheck.valid) {
        stepUpVerified = true;
      } else {
        stepUpStatus = doCheck.status || 403;
        stepUpError = doCheck.error || stepUpError;
      }
    }

    if (!stepUpVerified) {
      auditRepository.record({
        username: params.adminUser.username,
        requested_function: '/api/system/email-config/admin/direct-activate',
        calculated_risk: 45,
        status: 'BLOCKED',
        reason: `[ADMIN STEP-UP REQUIRED] Blocked unverified admin direct email activation attempt: ${stepUpError}`,
        verification_latency_ms: 0.9,
        event_type: 'ADMIN_STEP_UP_REQUIRED'
      });
      return {
        success: false,
        status: stepUpStatus,
        errorCode: 'ADMIN_STEP_UP_REQUIRED',
        error: stepUpError
      };
    }

    let targetEmail = String(cfg.configured_email || ADMIN_DESIGNATED_EMAIL).trim().toLowerCase();
    let emailChanged = false;
    if (typeof params.rawEmail === 'string' && params.rawEmail.trim()) {
      const check = normalizeAndValidateEmail(params.rawEmail);
      if (!check.valid || !check.normalized) {
        return { success: false, status: 400, error: check.error || 'Invalid administrator email address.' };
      }
      if (check.normalized !== targetEmail) {
        const avail = this.checkEmailAvailability(check.normalized, cfg.admin_user_id);
        if (!avail.available && avail.status === 409) {
          return { success: false, status: 409, error: avail.error };
        }
        targetEmail = check.normalized;
        emailChanged = true;
      }
    }

    const rateCheck = this.checkAdminEmailRateLimit(
      cfg.admin_user_id,
      params.adminUser.username,
      '/api/system/email-config/admin/direct-activate'
    );
    if (!rateCheck.allowed) {
      return {
        success: false,
        status: 429,
        errorCode: 'ADMIN_VERIFICATION_RATE_LIMITED',
        retryAfterSeconds: rateCheck.retryAfterSeconds,
        error: rateCheck.error,
        config: this.getAdminEmailConfig().config
      };
    }

    const liveStatus = await getLiveEmailProviderStatus(params.appOrigin);
    if (!liveStatus.configured && !params.transientGmailAccessToken) {
      const latest = this.getAdminEmailConfig();
      auditRepository.record({
        username: params.adminUser.username,
        requested_function: '/api/system/email-config/admin/direct-activate',
        calculated_risk: 25,
        status: 'BLOCKED',
        reason: `[ADMIN EMAIL FAIL-CLOSED] Live email delivery provider unconfigured; refused to issue or activate admin email without real 10-minute verification link dispatch.`,
        verification_latency_ms: 0.8,
        event_type: 'EMAIL_PROVIDER_UNCONFIGURED'
      });
      return {
        success: false,
        status: 503,
        errorCode: 'EMAIL_PROVIDER_UNCONFIGURED',
        error: 'Email verification unavailable (fail-closed): No live server email provider (RESEND_API_KEY + verified EMAIL_FROM or Google OAuth) is configured to deliver the 10-minute verification link.',
        config: latest.config,
        providerStatus: liveStatus,
        verificationEmailSent: false
      };
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const tokExpiresAt = new Date(nowMs + ADMIN_DIRECT_TOKEN_TTL_MS).toISOString();
    const reqExpiresAt = tokExpiresAt;
    const requestId = `ear_admdir_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const challengeId = `eoc_admdir_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);

    db.transaction(() => {
      if (emailChanged) {
        db.prepare(
          `UPDATE admin_email_config
           SET configured_email = ?, ownership_verified = 0, verified_at = NULL,
               updated_by_id = ?, updated_by_username = ?, updated_at = ?
           WHERE id = 'primary'`
        )
          .bind(targetEmail, params.adminUser.id, params.adminUser.username, nowIso)
          .run();

        db.prepare(
          `UPDATE users
           SET auth_email = ?, auth_email_verified = 0, auth_email_approved = 0,
               auth_email_approved_at = NULL, auth_email_approved_by = NULL
           WHERE id = ?`
        )
          .bind(targetEmail, cfg.admin_user_id)
          .run();
      }

      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE user_id = ? AND approval_status = 'PENDING' AND request_type = 'ADMIN_CONFIG'"
      )
        .bind(cfg.admin_user_id)
        .run();

      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
        .bind(nowIso, cfg.admin_user_id)
        .run();

      db.prepare(
        `INSERT INTO email_association_requests (
          id, user_id, username, requested_email, request_type, ownership_verified, approval_status, requested_at, expires_at
        ) VALUES (?, ?, ?, ?, 'ADMIN_CONFIG', 0, 'PENDING', ?, ?)`
      )
        .bind(requestId, cfg.admin_user_id, cfg.admin_username, targetEmail, nowIso, reqExpiresAt)
        .run();

      db.prepare(
        `INSERT INTO email_ownership_challenges (
          id, request_id, user_id, target_email, token_hash, expires_at, consumed, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
        .bind(challengeId, requestId, cfg.admin_user_id, targetEmail, tokenHash, tokExpiresAt, nowIso)
        .run();
    });

    const appOrigin = (params.appOrigin || process.env.APP_URL || 'http://localhost:3000').replace(/\/+$/, '');
    const verificationLink = `${appOrigin}/?verifyEmailToken=${encodeURIComponent(rawToken)}`;

    const emailRes = await sendServerEmail({
      to: targetEmail,
      subject: `[Zero-Trust SecOps] Confirm Administrator Email (10-Minute Link — ${cfg.admin_username})`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        '',
        `Administrator Account: ${cfg.admin_username} (${cfg.admin_user_id})`,
        `Designated Admin Email: ${targetEmail}`,
        '',
        'Step-up authentication succeeded. Click the single-use verification link below within 10 MINUTES to activate Administrator Email MFA:',
        verificationLink,
        '',
        'If you did not request this administrator email verification, immediately trigger Panic Revocation.'
      ].join('\r\n'),
      purpose: 'OWNERSHIP_VERIFICATION',
      userId: cfg.admin_user_id,
      username: cfg.admin_username,
      idempotencyKey: `adm_direct_${challengeId}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    const latest = this.getAdminEmailConfig();
    if (!emailRes.success) {
      db.prepare("UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE id = ?").bind(requestId).run();
      db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE id = ?').bind(new Date().toISOString(), challengeId).run();

      auditRepository.record({
        username: params.adminUser.username,
        requested_function: '/api/system/email-config/admin/direct-activate',
        calculated_risk: 25,
        status: 'BLOCKED',
        reason: `[ADMIN DIRECT LINK FAILED] Failed to deliver 10-minute verification link to ${targetEmail}: ${emailRes.error}`,
        verification_latency_ms: 1.0,
        event_type: 'ADMIN_EMAIL_VERIFICATION_FAILED'
      });

      return {
        success: false,
        status: emailRes.status,
        error: emailRes.error,
        config: latest.config,
        providerStatus: await getLiveEmailProviderStatus(),
        verificationEmailSent: false,
        provider: emailRes.provider
      };
    }

    auditRepository.record({
      username: params.adminUser.username,
      requested_function: '/api/system/email-config/admin/direct-activate',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: `[ADMIN EMAIL DIRECT LINK SENT] Step-up verified Admin [${params.adminUser.username}] dispatched single-use 10-minute verification link to [${targetEmail}] (msgId=${emailRes.providerMessageId}).`,
      verification_latency_ms: 0.9,
      event_type: 'ADMIN_EMAIL_VERIFICATION_SENT'
    });

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'ADMIN_DIRECT_LINK_DISPATCHED', username: cfg.admin_username, email: maskEmailAddress(targetEmail) },
      timestamp: nowIso
    });

    return {
      success: true,
      status: 200,
      config: latest.config,
      providerStatus: await getLiveEmailProviderStatus(),
      verificationEmailSent: true,
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId,
      expiresInSeconds: 600
    };
  }

  public verifyOwnershipToken(rawToken: string): {
    success: boolean;
    status: number;
    error?: string;
    requestType?: string;
    username?: string;
    maskedEmail?: string | null;
    requiresAdminApproval?: boolean;
  } {
    const cleanToken = typeof rawToken === 'string' ? rawToken.trim() : '';
    if (!cleanToken || cleanToken.length < 16) {
      return { success: false, status: 400, error: 'Invalid email verification token format.' };
    }

    const tokenHash = sha256Hex(cleanToken);
    const nowIso = new Date().toISOString();

    let auditEvent: {
      username: string;
      calculated_risk: number;
      status: 'ALLOWED' | 'BLOCKED';
      reason: string;
      event_type: string;
    } | null = null;

    const txResult = db.transaction((): {
      success: boolean;
      status: number;
      error?: string;
      requestType?: string;
      username?: string;
      maskedEmail?: string | null;
      requiresAdminApproval?: boolean;
    } => {
      const challenge = db
        .prepare('SELECT * FROM email_ownership_challenges WHERE token_hash = ? LIMIT 1')
        .bind(tokenHash)
        .first<any>();

      if (!challenge) {
        return { success: false, status: 404, error: 'Email verification link is invalid or does not exist.' };
      }
      if (challenge.consumed) {
        return { success: false, status: 409, error: 'This email verification link has already been used.' };
      }
      if (new Date(challenge.expires_at).getTime() <= Date.now()) {
        db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE id = ?')
          .bind(nowIso, challenge.id)
          .run();
        return { success: false, status: 410, error: 'This email verification link has expired. Request a new verification link.' };
      }

      const reqRow = db
        .prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1')
        .bind(challenge.request_id)
        .first<any>();
      if (!reqRow) {
        return { success: false, status: 404, error: 'Associated email request record not found.' };
      }
      if (reqRow.approval_status !== 'PENDING') {
        return {
          success: false,
          status: 409,
          error: `Email association request is no longer pending (status: ${reqRow.approval_status}).`
        };
      }
      if (new Date(reqRow.expires_at).getTime() <= Date.now()) {
        db.prepare("UPDATE email_association_requests SET approval_status = 'EXPIRED' WHERE id = ?")
          .bind(reqRow.id)
          .run();
        return { success: false, status: 410, error: 'Email association request has expired.' };
      }

      const casConsume = db
        .prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE id = ? AND consumed = 0')
        .bind(nowIso, challenge.id)
        .run();
      if (!casConsume.changes) {
        return { success: false, status: 409, error: 'Verification token has already been consumed.' };
      }

      const user = userRepository.findById(reqRow.user_id);
      if (!user) {
        return { success: false, status: 404, error: 'Target account no longer exists.' };
      }

      if (reqRow.request_type === 'ADMIN_CONFIG') {
        const adminCfg = this.ensureAdminEmailConfigInitialized();
        if (!adminCfg || adminCfg.admin_user_id !== user.id || !isAdminRole(user.role)) {
          return {
            success: false,
            status: 403,
            error: 'Administrator verification token binding mismatch.'
          };
        }

        db.prepare(
          `UPDATE email_association_requests
           SET ownership_verified = 1, ownership_verified_at = ?, approval_status = 'APPROVED',
               reviewed_at = ?, reviewed_by_id = ?, reviewed_by_username = ?
           WHERE id = ?`
        )
          .bind(nowIso, nowIso, user.id, user.username, reqRow.id)
          .run();

        db.prepare(
          `UPDATE admin_email_config
           SET configured_email = ?, ownership_verified = 1, verified_at = ?, updated_at = ?
           WHERE id = 'primary' AND admin_user_id = ?`
        )
          .bind(reqRow.requested_email, nowIso, nowIso, user.id)
          .run();

        db.prepare(
          `UPDATE users
           SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1,
               auth_email_approved_at = ?, auth_email_approved_by = 'OWNERSHIP_VERIFIED'
           WHERE id = ?`
        )
          .bind(reqRow.requested_email, nowIso, user.id)
          .run();

        auditEvent = {
          username: user.username,
          calculated_risk: 5,
          status: 'ALLOWED',
          reason: `[ADMIN EMAIL VERIFIED] Administrator ownership verified for ${reqRow.requested_email}; administrator Email MFA is now active.`,
          event_type: 'ADMIN_EMAIL_OWNERSHIP_VERIFIED'
        };

        return {
          success: true,
          status: 200,
          requestType: 'ADMIN_CONFIG',
          username: user.username,
          maskedEmail: maskEmailAddress(reqRow.requested_email),
          requiresAdminApproval: false
        };
      }

      // Ordinary user INITIAL / CHANGE request: ownership verified, still requires Admin approval!
      db.prepare(
        'UPDATE email_association_requests SET ownership_verified = 1, ownership_verified_at = ? WHERE id = ?'
      )
        .bind(nowIso, reqRow.id)
        .run();

      auditEvent = {
        username: user.username,
        calculated_risk: 10,
        status: 'ALLOWED',
        reason: `[EMAIL OWNERSHIP VERIFIED] User [${user.username}] (${user.id}) verified ownership of [${maskEmailAddress(reqRow.requested_email)}]. Awaiting Administrator approval before activation.`,
        event_type: 'EMAIL_OWNERSHIP_VERIFIED'
      };

      return {
        success: true,
        status: 200,
        requestType: reqRow.request_type,
        username: user.username,
        maskedEmail: maskEmailAddress(reqRow.requested_email),
        requiresAdminApproval: true
      };
    });

    if (auditEvent) {
      const recordedAudit = auditEvent as {
        username: string;
        calculated_risk: number;
        status: 'ALLOWED' | 'BLOCKED';
        reason: string;
        event_type: string;
      };
      auditRepository.record({
        username: recordedAudit.username,
        requested_function: '/api/auth/email/verify-ownership',
        calculated_risk: recordedAudit.calculated_risk,
        status: recordedAudit.status,
        reason: recordedAudit.reason,
        verification_latency_ms: 1.0,
        event_type: recordedAudit.event_type
      });
      auditRepository.broadcast({
        type: 'EMAIL_GOVERNANCE_UPDATED',
        data: { action: 'OWNERSHIP_VERIFIED', username: recordedAudit.username },
        timestamp: new Date().toISOString()
      });
    }

    return txResult;
  }

  public listEmailAssociationRequests(filter?: { status?: string; userId?: string }) {
    const nowIso = new Date().toISOString();
    try {
      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'EXPIRED' WHERE approval_status = 'PENDING' AND expires_at <= ?"
      )
        .bind(nowIso)
        .run();
    } catch {
      // ignore
    }

    let query = 'SELECT * FROM email_association_requests';
    const clauses: string[] = [];
    const params: any[] = [];

    if (filter?.userId) {
      clauses.push('user_id = ?');
      params.push(filter.userId);
    }
    if (filter?.status && filter.status !== 'ALL') {
      clauses.push('approval_status = ?');
      params.push(filter.status.toUpperCase());
    }
    if (clauses.length > 0) {
      query += ' WHERE ' + clauses.join(' AND ');
    }
    query += ' ORDER BY requested_at DESC LIMIT 200';

    const rows = db.prepare(query).bind(...params).all().results as any[];
    return rows.map((r) => ({
      ...r,
      permission_scope: r.permission_scope || 'STANDARD',
      effective_request_type: r.permission_scope === 'MONTHLY_RENEWAL' ? 'MONTHLY_RENEWAL' : r.request_type,
      ownership_verified: Boolean(r.ownership_verified),
      masked_email: maskEmailAddress(r.requested_email)
    }));
  }

  public reviewEmailAssociationRequest(params: {
    requestId: string;
    action: 'APPROVE' | 'REJECT';
    adminUser: UserRecord;
    reason?: string;
    ipAddress?: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    request?: any;
  } {
    if (!isAdminRole(params.adminUser.role)) {
      return { success: false, status: 403, error: 'Forbidden: Administrator RBAC clearance required.' };
    }

    const reqId = (params.requestId || '').trim();
    if (!reqId) {
      return { success: false, status: 400, error: 'Email association request ID is required.' };
    }

    const nowIso = new Date().toISOString();
    let auditPayload: {
      username: string;
      calculated_risk: number;
      status: 'ALLOWED' | 'BLOCKED';
      reason: string;
      event_type: string;
    } | null = null;

    const txOut = db.transaction((): {
      success: boolean;
      status: number;
      error?: string;
      request?: any;
    } => {
      const reqRow = db
        .prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1')
        .bind(reqId)
        .first<any>();

      if (!reqRow) {
        return { success: false, status: 404, error: 'Email association request not found.' };
      }

      if (reqRow.request_type === 'ADMIN_CONFIG') {
        return {
          success: false,
          status: 400,
          error: 'Administrator designated email uses direct ownership verification rather than request approval.'
        };
      }

      if (reqRow.approval_status !== 'PENDING') {
        return {
          success: false,
          status: 409,
          error: `Cannot ${params.action.toLowerCase()} request: already processed with status [${reqRow.approval_status}].`
        };
      }

      if (new Date(reqRow.expires_at).getTime() <= Date.now()) {
        db.prepare("UPDATE email_association_requests SET approval_status = 'EXPIRED' WHERE id = ?")
          .bind(reqRow.id)
          .run();
        return { success: false, status: 400, error: 'Cannot process an expired email association request.' };
      }

      // Prevent self-approval
      if (
        params.action === 'APPROVE' &&
        (reqRow.user_id === params.adminUser.id ||
          String(reqRow.username).toLowerCase() === params.adminUser.username.toLowerCase())
      ) {
        auditPayload = {
          username: params.adminUser.username,
          calculated_risk: 75,
          status: 'BLOCKED',
          reason: `[SELF-APPROVAL BLOCKED] Administrator [${params.adminUser.username}] attempted to approve their own email association request [${reqRow.id}].`,
          event_type: 'EMAIL_SELF_APPROVAL_BLOCKED'
        };
        return {
          success: false,
          status: 403,
          error: 'Zero-Trust Policy Violation: Users and administrators cannot approve their own email association requests.'
        };
      }

      const targetUser = userRepository.findById(reqRow.user_id);
      if (!targetUser || targetUser.username.toLowerCase() !== String(reqRow.username).toLowerCase()) {
        return {
          success: false,
          status: 409,
          error: 'Target user mismatch or user no longer exists.'
        };
      }

      if (params.action === 'REJECT') {
        const rejectReason = (params.reason || '').trim() || 'Rejected by SecOps Administrator.';
        const casReject = db
          .prepare(
            `UPDATE email_association_requests
             SET approval_status = 'REJECTED', reviewed_at = ?, reviewed_by_id = ?, reviewed_by_username = ?, rejection_reason = ?
             WHERE id = ? AND approval_status = 'PENDING'`
          )
          .bind(nowIso, params.adminUser.id, params.adminUser.username, rejectReason, reqRow.id)
          .run();

        if (!casReject.changes) {
          return { success: false, status: 409, error: 'Email association request was concurrently processed.' };
        }

        db.prepare('UPDATE email_ownership_challenges SET consumed = 1, consumed_at = ? WHERE request_id = ? AND consumed = 0')
          .bind(nowIso, reqRow.id)
          .run();

        userRepository.recordAdminApproval({
          id: `apr_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
          request_type: 'EMAIL_ASSOCIATION',
          target_id: reqRow.id,
          target_identifier: `${targetUser.username}:${reqRow.requested_email}`,
          action: 'REJECT',
          admin_id: params.adminUser.id,
          admin_username: params.adminUser.username,
          reason: rejectReason,
          timestamp: nowIso,
          ip_address: params.ipAddress
        });

        auditPayload = {
          username: params.adminUser.username,
          calculated_risk: 10,
          status: 'ALLOWED',
          reason: `[EMAIL ASSOCIATION REJECTED] Admin [${params.adminUser.username}] rejected email [${maskEmailAddress(reqRow.requested_email)}] for [${targetUser.username}] (${targetUser.id}). Existing auth factors unchanged.`,
          event_type: 'EMAIL_ASSOCIATION_REJECTED'
        };

        const updatedReq = db
          .prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1')
          .bind(reqRow.id)
          .first<any>();
        return { success: true, status: 200, request: updatedReq };
      }

      // APPROVE: Both ownership verification AND uniqueness MUST hold!
      if (!reqRow.ownership_verified) {
        return {
          success: false,
          status: 400,
          error: 'Email ownership verification must be completed before administrator approval.'
        };
      }

      const avail = this.checkEmailAvailability(reqRow.requested_email, targetUser.id);
      if (!avail.available) {
        return {
          success: false,
          status: avail.status || 409,
          error: avail.error
        };
      }

      const casApprove = db
        .prepare(
          `UPDATE email_association_requests
           SET approval_status = 'APPROVED', reviewed_at = ?, reviewed_by_id = ?, reviewed_by_username = ?
           WHERE id = ? AND approval_status = 'PENDING'`
        )
        .bind(nowIso, params.adminUser.id, params.adminUser.username, reqRow.id)
        .run();

      if (!casApprove.changes) {
        return { success: false, status: 409, error: 'Email association request was concurrently processed.' };
      }

      const approvalExpiresIso = isAdminRole(targetUser.role)
        ? null
        : new Date(Date.now() + MONTHLY_PERMISSION_DURATION_MS).toISOString();

      db.prepare(
        `UPDATE users
         SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1,
             auth_email_approved_at = ?, auth_email_approved_by = ?,
             auth_email_approval_expires_at = ?, auth_email_renewal_requested_at = NULL
         WHERE id = ?`
      )
        .bind(reqRow.requested_email, nowIso, params.adminUser.username, approvalExpiresIso, targetUser.id)
        .run();

      // Invalidate any prior active email MFA challenges so old OTPs cannot be used after activation/change
      db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
        .bind(nowIso, targetUser.id)
        .run();

      userRepository.recordAdminApproval({
        id: `apr_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
        request_type: reqRow.permission_scope === 'MONTHLY_RENEWAL' ? 'EMAIL_MONTHLY_RENEWAL' : 'EMAIL_ASSOCIATION',
        target_id: reqRow.id,
        target_identifier: `${targetUser.username}:${reqRow.requested_email}`,
        action: 'APPROVE',
        admin_id: params.adminUser.id,
        admin_username: params.adminUser.username,
        reason: params.reason || (reqRow.permission_scope === 'MONTHLY_RENEWAL' ? 'Personal email MFA renewal approved (21-day term)' : 'Verified email association approved (21-day term)'),
        timestamp: nowIso,
        ip_address: params.ipAddress
      });

      auditPayload = {
        username: params.adminUser.username,
        calculated_risk: 5,
        status: 'ALLOWED',
        reason: `[EMAIL ASSOCIATION APPROVED] Admin [${params.adminUser.username}] activated [${maskEmailAddress(reqRow.requested_email)}] for [${targetUser.username}] (${targetUser.id})${approvalExpiresIso ? ` valid until ${approvalExpiresIso}` : ''}.`,
        event_type: reqRow.permission_scope === 'MONTHLY_RENEWAL' ? 'ADMIN_EMAIL_MONTHLY_RENEWAL' : 'EMAIL_ASSOCIATION_APPROVED'
      };

      const updatedReq = db
        .prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1')
        .bind(reqRow.id)
        .first<any>();
      return { success: true, status: 200, request: updatedReq };
    });

    if (auditPayload) {
      auditRepository.record({
        username: (auditPayload as any).username,
        requested_function: `/api/system/email-requests/${reqId}/${params.action.toLowerCase()}`,
        calculated_risk: (auditPayload as any).calculated_risk,
        status: (auditPayload as any).status,
        reason: (auditPayload as any).reason,
        verification_latency_ms: 1.0,
        event_type: (auditPayload as any).event_type
      });
    }

    if (txOut.success) {
      auditRepository.broadcast({
        type: 'EMAIL_GOVERNANCE_UPDATED',
        data: { action: params.action, requestId: reqId },
        timestamp: nowIso
      });
    }

    return txOut;
  }

  public async notifyEmailReviewDecision(params: {
    request: any;
    action: 'APPROVE' | 'REJECT';
    adminUsername: string;
    reason?: string;
    transientGmailAccessToken?: string;
  }): Promise<{
    sent: boolean;
    provider?: string;
    providerMessageId?: string;
    error?: string;
  }> {
    const recipient = typeof params.request?.requested_email === 'string' ? params.request.requested_email.trim().toLowerCase() : '';
    if (!recipient) return { sent: false, error: 'Missing recipient email on reviewed request.' };
    const isApprove = params.action === 'APPROVE';
    const subject = isApprove
      ? `[Zero-Trust Security] Authentication Email Approved (${params.request.username})`
      : `[Zero-Trust Security] Authentication Email Request Rejected (${params.request.username})`;
    const textBody = [
      'Zero-Trust Serverless Security Verification Framework',
      '====================================================',
      '',
      `Account: ${params.request.username}`,
      `Email Address: ${recipient}`,
      `Decision: ${isApprove ? 'APPROVED' : 'REJECTED'} by SecOps Administrator (${params.adminUsername})`,
      ...(params.reason ? [`Reason: ${params.reason}`] : []),
      '',
      isApprove
        ? 'Your personal Email MFA permission has been activated for a 21-day governance window. Single-use 6-digit login codes will be dispatched exclusively to this inbox when requested.'
        : 'Your previous authentication factors remain unchanged. Contact your SecOps Administrator if you need assistance.'
    ].join('\r\n');

    const res = await sendServerEmail({
      to: recipient,
      subject,
      textBody,
      purpose: 'APPROVAL_NOTIFICATION',
      userId: params.request.user_id || null,
      username: params.request.username || 'user',
      idempotencyKey: `rev_${params.request.id}_${params.action.toLowerCase()}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });
    return {
      sent: res.success,
      provider: res.provider,
      providerMessageId: res.providerMessageId,
      error: res.error
    };
  }

  public requestMonthlyEmailRenewal(params: {
    userId: string;
    reason?: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    request?: any;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };
    if (isAdminRole(user.role)) {
      return {
        success: false,
        status: 400,
        error: 'Administrator accounts do not require monthly email permission renewal.'
      };
    }
    const authEmail = user.auth_email ? user.auth_email.trim().toLowerCase() : '';
    if (!authEmail || (!user.auth_email_verified && !user.auth_email_approved)) {
      return {
        success: false,
        status: 400,
        error: 'Associate and verify a personal authentication email first before requesting monthly renewal.'
      };
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const reqExpiresAt = new Date(nowMs + EMAIL_REQUEST_TTL_MS).toISOString();
    const requestId = `ear_ren_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;

    db.transaction(() => {
      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'CANCELLED' WHERE user_id = ? AND approval_status = 'PENDING' AND permission_scope = 'MONTHLY_RENEWAL'"
      )
        .bind(user.id)
        .run();

      db.prepare(
        `INSERT INTO email_association_requests (
          id, user_id, username, requested_email, request_type, permission_scope,
          ownership_verified, ownership_verified_at, approval_status, requested_at, expires_at
        ) VALUES (?, ?, ?, ?, 'CHANGE', 'MONTHLY_RENEWAL', 1, ?, 'PENDING', ?, ?)`
      )
        .bind(requestId, user.id, user.username, authEmail, nowIso, nowIso, reqExpiresAt)
        .run();

      db.prepare('UPDATE users SET auth_email_renewal_requested_at = ? WHERE id = ?')
        .bind(nowIso, user.id)
        .run();
    });

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/email/request-monthly-renewal',
      calculated_risk: 8,
      status: 'ALLOWED',
      reason: `[EMAIL PERMISSION RENEWAL REQUESTED] User [${user.username}] (${user.id}) requested 21-day permission renewal for personal email [${maskEmailAddress(authEmail)}].${params.reason ? ` Reason: ${params.reason}` : ''}`,
      verification_latency_ms: 0.9,
      event_type: 'EMAIL_MONTHLY_RENEWAL_REQUESTED'
    });

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'MONTHLY_RENEWAL_REQUESTED', userId: user.id, username: user.username, requestId },
      timestamp: nowIso
    });

    const created = db.prepare('SELECT * FROM email_association_requests WHERE id = ? LIMIT 1').bind(requestId).first<any>();
    return {
      success: true,
      status: 200,
      request: created
        ? {
            ...created,
            permission_scope: created.permission_scope || 'MONTHLY_RENEWAL',
            effective_request_type: 'MONTHLY_RENEWAL',
            ownership_verified: Boolean(created.ownership_verified),
            masked_email: maskEmailAddress(created.requested_email)
          }
        : null
    };
  }

  public renewUserMonthlyEmailPermission(params: {
    targetUsername: string;
    adminUser: UserRecord;
    durationDays?: number;
    reason?: string;
    ipAddress?: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    user?: any;
    expiresAt?: string;
  } {
    if (!isAdminRole(params.adminUser.role)) {
      return { success: false, status: 403, error: 'Forbidden: Administrator RBAC clearance required.' };
    }

    const targetUser = userRepository.findByUsername(params.targetUsername);
    if (!targetUser) {
      return { success: false, status: 404, error: `User '${params.targetUsername}' not found.` };
    }

    if (targetUser.id === params.adminUser.id || targetUser.username.toLowerCase() === params.adminUser.username.toLowerCase()) {
      return {
        success: false,
        status: 403,
        error: 'Zero-Trust Policy Violation: Administrators cannot approve/renew their own ordinary email permission requests.'
      };
    }

    const authEmail = targetUser.auth_email ? targetUser.auth_email.trim().toLowerCase() : '';
    if (!authEmail || (!targetUser.auth_email_verified && !targetUser.auth_email_approved)) {
      return {
        success: false,
        status: 400,
        error: `User '${targetUser.username}' does not have a verified personal authentication email eligible for monthly renewal.`
      };
    }

    const days = Math.min(EMAIL_PERMISSION_WINDOW_DAYS, Math.max(1, Number(params.durationDays || EMAIL_PERMISSION_WINDOW_DAYS)));
    const nowIso = new Date().toISOString();
    const expiresAtIso = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();

    db.transaction(() => {
      db.prepare(
        `UPDATE users
         SET auth_email_verified = 1, auth_email_approved = 1,
             auth_email_approved_at = ?, auth_email_approved_by = ?,
             auth_email_approval_expires_at = ?, auth_email_renewal_requested_at = NULL
         WHERE id = ?`
      )
        .bind(nowIso, params.adminUser.username, expiresAtIso, targetUser.id)
        .run();

      db.prepare(
        `UPDATE email_association_requests
         SET approval_status = 'APPROVED', reviewed_at = ?, reviewed_by_id = ?, reviewed_by_username = ?
         WHERE user_id = ? AND approval_status = 'PENDING' AND permission_scope = 'MONTHLY_RENEWAL'`
      )
        .bind(nowIso, params.adminUser.id, params.adminUser.username, targetUser.id)
        .run();

      userRepository.recordAdminApproval({
        id: `apr_ren_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
        request_type: 'EMAIL_MONTHLY_RENEWAL',
        target_id: targetUser.id,
        target_identifier: `${targetUser.username}:${authEmail}`,
        action: 'APPROVE',
        admin_id: params.adminUser.id,
        admin_username: params.adminUser.username,
        reason: params.reason || `Monthly ${days}-day personal email MFA permission renewed`,
        timestamp: nowIso,
        ip_address: params.ipAddress
      });
    });

    auditRepository.record({
      username: params.adminUser.username,
      requested_function: `/api/system/users/${targetUser.username}/renew-email-permission`,
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: `[ADMIN EMAIL MONTHLY RENEWAL] Admin [${params.adminUser.username}] renewed personal email MFA permission for [${targetUser.username}] (${maskEmailAddress(authEmail)}) for ${days} days until ${expiresAtIso}.`,
      verification_latency_ms: 0.9,
      event_type: 'ADMIN_EMAIL_MONTHLY_RENEWAL'
    });

    auditRepository.broadcast({
      type: 'EMAIL_GOVERNANCE_UPDATED',
      data: { action: 'MONTHLY_RENEWED', username: targetUser.username, expiresAt: expiresAtIso },
      timestamp: nowIso
    });

    return {
      success: true,
      status: 200,
      expiresAt: expiresAtIso,
      user: userRepository.sanitize(userRepository.findById(targetUser.id)!)
    };
  }

  public async sendLoginEmailOtp(params: {
    mfaChallengeId: string;
    username?: string;
    idempotencyKey?: string;
    transientGmailAccessToken?: string;
  }): Promise<{
    success: boolean;
    status: number;
    deliveryStatus: 'SENT' | 'FAILED';
    error?: string;
    provider?: string;
    providerMessageId?: string;
    providerErrorCode?: string;
    maskedEmail?: string | null;
    expiresInSeconds?: number;
    cooldownSeconds?: number;
    retryAfterSeconds?: number;
    idempotentReplay?: boolean;
    deliveryLifecycleState?: string;
  }> {
    const cid = (params.mfaChallengeId || '').trim();
    if (!cid) {
      return { success: false, status: 400, deliveryStatus: 'FAILED', error: 'MFA challenge identifier is required.' };
    }

    const challengeRow = db
      .prepare('SELECT * FROM mfa_challenges WHERE id = ? OR challenge_token = ? LIMIT 1')
      .bind(cid, cid)
      .first<any>();

    if (!challengeRow || challengeRow.consumed) {
      return {
        success: false,
        status: 401,
        deliveryStatus: 'FAILED',
        error: 'MFA challenge not found or already consumed. Please sign in again.'
      };
    }
    if (new Date(challengeRow.expires_at).getTime() <= Date.now()) {
      return {
        success: false,
        status: 401,
        deliveryStatus: 'FAILED',
        error: 'MFA challenge expired. Please sign in again.'
      };
    }
    if (Number(challengeRow.attempts || 0) >= Number(challengeRow.max_attempts || 5)) {
      return {
        success: false,
        status: 429,
        deliveryStatus: 'FAILED',
        error: 'MFA challenge locked due to failed verification attempts.'
      };
    }

    const user = userRepository.findById(challengeRow.user_id);
    if (!user) {
      return { success: false, status: 404, deliveryStatus: 'FAILED', error: 'User identity not found.' };
    }
    if (params.username && params.username.trim().toLowerCase() !== user.username.toLowerCase()) {
      return {
        success: false,
        status: 401,
        deliveryStatus: 'FAILED',
        error: 'MFA challenge binding mismatch for specified principal.'
      };
    }

    const targetEmail = user.auth_email ? user.auth_email.trim().toLowerCase() : '';
    if (!targetEmail || !user.auth_email_verified || !user.auth_email_approved) {
      return {
        success: false,
        status: 403,
        deliveryStatus: 'FAILED',
        error: 'Email MFA is unavailable: this account does not have a verified and administrator-approved authentication email.'
      };
    }

    if (isMonthlyEmailPermissionExpired(user)) {
      auditRepository.record({
        username: user.username,
        requested_function: '/api/auth/mfa/email/send',
        calculated_risk: 45,
        status: 'BLOCKED',
        reason: `[EMAIL PERMISSION EXPIRED] Blocked Email OTP dispatch for [${user.username}]; 21-day Administrator approval expired at ${user.auth_email_approval_expires_at}.`,
        verification_latency_ms: 0.9,
        event_type: 'EMAIL_MFA_MONTHLY_EXPIRED'
      });
      return {
        success: false,
        status: 403,
        deliveryStatus: 'FAILED',
        error: 'Email permission expired (21-day renewal required by SecOps Administrator). Submit a renewal request from Account Settings or use Authenticator / Recovery Codes.'
      };
    }

    const adminCfg = this.ensureAdminEmailConfigInitialized();
    const adminConfiguredEmail = String(adminCfg?.configured_email || ADMIN_DESIGNATED_EMAIL).toLowerCase();
    if (!isAdminRole(user.role) && (targetEmail === adminConfiguredEmail || targetEmail === ADMIN_DESIGNATED_EMAIL)) {
      auditRepository.record({
        username: user.username,
        requested_function: '/api/auth/mfa/email/send',
        calculated_risk: 95,
        status: 'BLOCKED',
        reason: `[POLICY VIOLATION BLOCKED] Blocked attempt to route ordinary user [${user.username}] OTP to administrator email.`,
        verification_latency_ms: 1.0,
        event_type: 'ADMIN_EMAIL_ROUTING_BLOCKED'
      });
      return {
        success: false,
        status: 403,
        deliveryStatus: 'FAILED',
        error: 'Security Policy Violation: Ordinary users cannot receive verification codes at the administrator email.'
      };
    }

    const cleanIdempotencyKey = params.idempotencyKey?.trim().slice(0, 80) || undefined;
    if (cleanIdempotencyKey) {
      const existingIdemp = db
        .prepare(
          "SELECT * FROM email_mfa_challenges WHERE mfa_challenge_id = ? AND idempotency_key = ? AND delivery_status = 'SENT' AND consumed = 0 LIMIT 1"
        )
        .bind(challengeRow.id, cleanIdempotencyKey)
        .first<any>();

      if (existingIdemp && new Date(existingIdemp.expires_at).getTime() > Date.now()) {
        return {
          success: true,
          status: 200,
          deliveryStatus: 'SENT',
          provider: 'idempotent_cache',
          providerMessageId: existingIdemp.provider_message_id || undefined,
          maskedEmail: maskEmailAddress(targetEmail),
          expiresInSeconds: Math.max(1, Math.floor((new Date(existingIdemp.expires_at).getTime() - Date.now()) / 1000)),
          idempotentReplay: true
        };
      }
    }

    // Enforce rate limits & resend cooldown across successful sends on this challenge
    const sentRows = db
      .prepare(
        "SELECT id, created_at FROM email_mfa_challenges WHERE mfa_challenge_id = ? AND delivery_status = 'SENT' ORDER BY created_at DESC"
      )
      .bind(challengeRow.id)
      .all().results as any[];

    if (sentRows.length >= EMAIL_OTP_MAX_SENDS_PER_CHALLENGE) {
      return {
        success: false,
        status: 429,
        deliveryStatus: 'FAILED',
        error: `Maximum Email OTP dispatches (${EMAIL_OTP_MAX_SENDS_PER_CHALLENGE}) reached for this login challenge. Please restart sign-in.`
      };
    }

    if (sentRows.length > 0) {
      const lastSentMs = new Date(sentRows[0].created_at).getTime();
      const elapsed = Date.now() - lastSentMs;
      if (elapsed < EMAIL_OTP_COOLDOWN_MS) {
        const retryAfterSeconds = Math.ceil((EMAIL_OTP_COOLDOWN_MS - elapsed) / 1000);
        return {
          success: false,
          status: 429,
          deliveryStatus: 'FAILED',
          retryAfterSeconds,
          error: `Please wait ${retryAfterSeconds}s before requesting another verification code.`
        };
      }
    }

    // Generate CSPRNG 6-digit single-use Email OTP & salted SHA-256 hash
    const otpPlaintext = String(crypto.randomInt(100000, 1000000));
    const otpSalt = crypto.randomBytes(16).toString('hex');
    const otpHash = sha256Hex(`${otpSalt}:${otpPlaintext}`);

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtMs = Math.min(new Date(challengeRow.expires_at).getTime(), nowMs + EMAIL_OTP_TTL_MS);
    const expiresAtIso = new Date(expiresAtMs).toISOString();
    const emailChallengeId = `emfa_${nowMs.toString(36)}_${crypto.randomBytes(4).toString('hex')}`;

    db.transaction(() => {
      db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE mfa_challenge_id = ? AND consumed = 0')
        .bind(nowIso, challengeRow.id)
        .run();

      db.prepare(
        `INSERT INTO email_mfa_challenges (
          id, mfa_challenge_id, user_id, target_email, otp_hash, otp_salt, expires_at,
          attempts, max_attempts, consumed, delivery_status, idempotency_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 5, 0, 'PENDING', ?, ?)`
      )
        .bind(
          emailChallengeId,
          challengeRow.id,
          user.id,
          targetEmail,
          otpHash,
          otpSalt,
          expiresAtIso,
          cleanIdempotencyKey || null,
          nowIso
        )
        .run();
    });

    const emailRes = await sendServerEmail({
      to: targetEmail,
      subject: `[Zero-Trust MFA] Your Login Verification Code for ${user.username}`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        '',
        `Account: ${user.username}`,
        `Authorized Email: ${targetEmail}`,
        `Login Verification Code (Single-Use): ${otpPlaintext}`,
        '',
        'This 6-digit verification code expires in 5 minutes and works once.',
        'If you did not initiate this sign-in attempt, revoke your session immediately.'
      ].join('\r\n'),
      purpose: 'LOGIN_OTP',
      userId: user.id,
      username: user.username,
      idempotencyKey: cleanIdempotencyKey || emailChallengeId,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    if (!emailRes.success) {
      db.prepare("UPDATE email_mfa_challenges SET delivery_status = 'FAILED', consumed = 1, consumed_at = ? WHERE id = ?")
        .bind(new Date().toISOString(), emailChallengeId)
        .run();

      auditRepository.record({
        username: user.username,
        requested_function: '/api/auth/mfa/email/send',
        calculated_risk: 25,
        status: 'BLOCKED',
        reason: `[EMAIL OTP DELIVERY FAILED] Failed sending Email OTP to ${maskEmailAddress(targetEmail)} (${emailRes.provider}): ${emailRes.error}`,
        verification_latency_ms: 1.2,
        event_type: 'EMAIL_MFA_OTP_FAILED'
      });

      return {
        success: false,
        status: emailRes.status,
        deliveryStatus: 'FAILED',
        provider: emailRes.provider,
        providerErrorCode: emailRes.providerErrorCode,
        retryAfterSeconds: emailRes.retryAfterSeconds,
        maskedEmail: maskEmailAddress(targetEmail),
        error: emailRes.error || 'Email provider failed to send verification code.',
        deliveryLifecycleState: emailRes.deliveryLifecycleState
      };
    }

    db.prepare("UPDATE email_mfa_challenges SET delivery_status = 'SENT', provider_message_id = ? WHERE id = ?")
      .bind(emailRes.providerMessageId || null, emailChallengeId)
      .run();

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/email/send',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: `[EMAIL OTP SENT] Single-use 6-digit Email OTP accepted by ${emailRes.provider} for ${maskEmailAddress(targetEmail)} (msgId=${emailRes.providerMessageId}).`,
      verification_latency_ms: 1.1,
      event_type: 'EMAIL_MFA_OTP_SENT'
    });

    return {
      success: true,
      status: 200,
      deliveryStatus: 'SENT',
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId,
      maskedEmail: maskEmailAddress(targetEmail),
      expiresInSeconds: Math.max(1, Math.floor((expiresAtMs - Date.now()) / 1000)),
      cooldownSeconds: Math.floor(EMAIL_OTP_COOLDOWN_MS / 1000),
      deliveryLifecycleState: emailRes.deliveryLifecycleState
    };
  }

  /**
   * Must be invoked inside an active BEGIN IMMEDIATE transaction in AuthService.verifyMfa
   */
  public verifyEmailOtpWithinTx(params: {
    mfaChallengeId: string;
    user: UserRecord;
    cleanCode: string;
  }): {
    valid: boolean;
    error?: string;
  } {
    const targetEmail = params.user.auth_email ? params.user.auth_email.trim().toLowerCase() : '';
    if (!targetEmail || !params.user.auth_email_verified || !params.user.auth_email_approved) {
      return {
        valid: false,
        error: 'Email MFA is unavailable for this account.'
      };
    }
    if (isMonthlyEmailPermissionExpired(params.user)) {
      return {
        valid: false,
        error: 'Email permission expired (21-day renewal required by SecOps Administrator).'
      };
    }
    if (!/^\d{6}$/.test(params.cleanCode)) {
      return { valid: false, error: 'Email verification code must be 6 digits.' };
    }

    const row = db
      .prepare(
        `SELECT * FROM email_mfa_challenges
         WHERE mfa_challenge_id = ? AND user_id = ? AND LOWER(target_email) = LOWER(?)
           AND delivery_status = 'SENT' AND consumed = 0
         ORDER BY created_at DESC LIMIT 1`
      )
      .bind(params.mfaChallengeId, params.user.id, targetEmail)
      .first<any>();

    if (!row) {
      return {
        valid: false,
        error: 'No active Email verification code found. Click "OK — Confirm & Send Code" first.'
      };
    }

    const attempts = Number(row.attempts || 0);
    const maxAttempts = Number(row.max_attempts || 5);
    if (attempts >= maxAttempts) {
      db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE id = ?')
        .bind(new Date().toISOString(), row.id)
        .run();
      return {
        valid: false,
        error: 'Email verification code locked due to maximum failed attempts. Request a new code.'
      };
    }

    if (new Date(row.expires_at).getTime() <= Date.now()) {
      db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE id = ?')
        .bind(new Date().toISOString(), row.id)
        .run();
      return {
        valid: false,
        error: 'Email verification code has expired. Click "OK — Confirm & Send Code" to send a fresh code.'
      };
    }

    const candidateHash = sha256Hex(`${row.otp_salt}:${params.cleanCode}`);
    if (!timingSafeHexEquals(candidateHash, String(row.otp_hash))) {
      const nextAttempts = attempts + 1;
      const exhausted = nextAttempts >= maxAttempts;
      db.prepare(
        `UPDATE email_mfa_challenges
         SET attempts = attempts + 1,
             consumed = CASE WHEN attempts + 1 >= COALESCE(max_attempts, 5) THEN 1 ELSE consumed END,
             consumed_at = CASE WHEN attempts + 1 >= COALESCE(max_attempts, 5) THEN ? ELSE consumed_at END
         WHERE id = ?`
      )
        .bind(new Date().toISOString(), row.id)
        .run();
      return {
        valid: false,
        error: exhausted
          ? 'Email verification code locked after maximum failed attempts. Request a new code.'
          : 'Invalid Email verification code.'
      };
    }

    const casRes = db
      .prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE id = ? AND consumed = 0')
      .bind(new Date().toISOString(), row.id)
      .run();

    if (!casRes.changes) {
      return { valid: false, error: 'Email verification code has already been consumed.' };
    }

    return { valid: true };
  }

  // ===========================================================================
  // PROTECTED AUTHENTICATOR (TOTP) ENROLLMENT, CONFIRMATION & REMOVAL
  // ===========================================================================
  public startTotpEnrollment(params: {
    userId: string;
    currentPassword: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    enrollmentId?: string;
    secret?: string;
    provisioningUri?: string;
    issuer?: string;
    expiresInSeconds?: number;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    if (!params.currentPassword || !verifyPassword(params.currentPassword, user.password_salt, user.password_hash)) {
      return {
        success: false,
        status: 401,
        error: 'Password reauthentication failed. Enter your current password to begin Authenticator enrollment.'
      };
    }

    const pendingSecret = generateTotpSecret(20);
    const enrollmentId = `totp_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const nowIso = new Date().toISOString();
    const expiresAtIso = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    db.transaction(() => {
      db.prepare('UPDATE totp_enrollment_challenges SET confirmed = 1 WHERE user_id = ? AND confirmed = 0')
        .bind(user.id)
        .run();

      db.prepare(
        `INSERT INTO totp_enrollment_challenges (
          id, user_id, pending_secret, expires_at, confirmed, created_at
        ) VALUES (?, ?, ?, ?, 0, ?)`
      )
        .bind(enrollmentId, user.id, pendingSecret, expiresAtIso, nowIso)
        .run();
    });

    const provisioningUri = `otpauth://totp/ServerlessSecOps:${encodeURIComponent(user.username)}?secret=${pendingSecret}&issuer=ServerlessSecOps&algorithm=SHA1&digits=6&period=30`;

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/totp/enroll-start',
      calculated_risk: 10,
      status: 'ALLOWED',
      reason: `[TOTP ENROLLMENT STARTED] Protected RFC 6238 Authenticator pairing session initiated for [${user.username}]. Pending live OTP confirmation.`,
      verification_latency_ms: 0.9,
      event_type: 'TOTP_ENROLLMENT_STARTED'
    });

    return {
      success: true,
      status: 200,
      enrollmentId,
      secret: pendingSecret,
      provisioningUri,
      issuer: 'ServerlessSecOps',
      expiresInSeconds: 600
    };
  }

  public confirmTotpEnrollment(params: {
    userId: string;
    enrollmentId: string;
    code: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    user?: any;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    const cleanCode = (params.code || '').trim().replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleanCode)) {
      return { success: false, status: 400, error: 'Enter the 6-digit code displayed in your Authenticator app.' };
    }

    const res = db.transaction((): { success: boolean; status: number; error?: string } => {
      const challenge = db
        .prepare('SELECT * FROM totp_enrollment_challenges WHERE id = ? AND user_id = ? LIMIT 1')
        .bind(params.enrollmentId.trim(), user.id)
        .first<any>();

      if (!challenge || challenge.confirmed) {
        return { success: false, status: 404, error: 'TOTP enrollment session not found or already completed.' };
      }
      if (new Date(challenge.expires_at).getTime() <= Date.now()) {
        return { success: false, status: 410, error: 'TOTP enrollment session expired. Start pairing again.' };
      }

      const secret = normalizeBase32Secret(challenge.pending_secret);
      const check = verifyTotpToken(cleanCode, secret, 0, 1);
      if (!check.valid || typeof check.timeWindow !== 'number') {
        return {
          success: false,
          status: 401,
          error: 'Invalid 6-digit Authenticator verification code. Verify your device clock and try again.'
        };
      }

      const casConfirm = db
        .prepare('UPDATE totp_enrollment_challenges SET confirmed = 1 WHERE id = ? AND confirmed = 0')
        .bind(challenge.id)
        .run();
      if (!casConfirm.changes) {
        return { success: false, status: 409, error: 'TOTP enrollment challenge already finalized.' };
      }

      db.prepare(
        'UPDATE users SET mfa_secret = ?, totp_enrolled = 1, mfa_enrolled = 1, mfa_enabled = 1, last_totp_step = ? WHERE id = ?'
      )
        .bind(secret, check.timeWindow, user.id)
        .run();

      return { success: true, status: 200 };
    });

    if (!res.success) return res;

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/totp/confirm',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: `[TOTP ENROLLED] RFC 6238 Authenticator app confirmed and activated for [${user.username}].`,
      verification_latency_ms: 1.0,
      event_type: 'TOTP_ENROLLMENT_CONFIRMED'
    });

    auditRepository.broadcast({
      type: 'TOTP_STATUS_UPDATED',
      data: { username: user.username, totpEnrolled: true, event: 'TOTP_ENROLLMENT_CONFIRMED' },
      timestamp: new Date().toISOString()
    });

    return {
      success: true,
      status: 200,
      user: userRepository.sanitize(userRepository.findById(user.id)!)
    };
  }

  public importTotpSecret(params: {
    userId: string;
    currentPassword: string;
    secret: string;
    code: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    user?: any;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    if (!params.currentPassword || !verifyPassword(params.currentPassword, user.password_salt, user.password_hash)) {
      return {
        success: false,
        status: 401,
        error: 'Password reauthentication failed. Enter your current password to import an Authenticator key.'
      };
    }

    const cleanedRawSecret = String(params.secret || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    if (cleanedRawSecret.length < 16 || cleanedRawSecret.length > 128) {
      return {
        success: false,
        status: 400,
        error: 'Scanned QR or key does not contain a valid Base32 TOTP secret (minimum 16 Base32 characters).'
      };
    }

    const normalizedSecret = normalizeBase32Secret(cleanedRawSecret);
    const cleanCode = String(params.code || '').trim().replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleanCode)) {
      return {
        success: false,
        status: 400,
        error: 'Enter the current 6-digit TOTP code for the scanned key to confirm import.'
      };
    }

    const check = verifyTotpToken(cleanCode, normalizedSecret, 0, 1);
    if (!check.valid || typeof check.timeWindow !== 'number') {
      return {
        success: false,
        status: 401,
        error: 'Invalid 6-digit verification code for the scanned Authenticator secret.'
      };
    }

    db.transaction(() => {
      db.prepare('UPDATE totp_enrollment_challenges SET confirmed = 1 WHERE user_id = ? AND confirmed = 0')
        .bind(user.id)
        .run();

      db.prepare(
        'UPDATE users SET mfa_secret = ?, totp_enrolled = 1, mfa_enrolled = 1, mfa_enabled = 1, last_totp_step = ? WHERE id = ?'
      )
        .bind(normalizedSecret, check.timeWindow, user.id)
        .run();
    });

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/totp/import',
      calculated_risk: 8,
      status: 'ALLOWED',
      reason: `[TOTP SECRET IMPORTED] RFC 6238 Authenticator secret imported via QR/key verification for [${user.username}].`,
      verification_latency_ms: 1.0,
      event_type: 'TOTP_SECRET_IMPORTED'
    });

    auditRepository.broadcast({
      type: 'TOTP_STATUS_UPDATED',
      data: { username: user.username, totpEnrolled: true, event: 'TOTP_SECRET_IMPORTED' },
      timestamp: new Date().toISOString()
    });

    return {
      success: true,
      status: 200,
      user: userRepository.sanitize(userRepository.findById(user.id)!)
    };
  }

  public removeTotpFactor(params: {
    userId: string;
    currentPassword: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    user?: any;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    if (!params.currentPassword || !verifyPassword(params.currentPassword, user.password_salt, user.password_hash)) {
      return {
        success: false,
        status: 401,
        error: 'Password reauthentication failed. Enter your current password to remove Authenticator.'
      };
    }

    const rotatedUnusedSecret = generateTotpSecret(20);
    db.prepare('UPDATE users SET mfa_secret = ?, totp_enrolled = 0, last_totp_step = 0 WHERE id = ?')
      .bind(rotatedUnusedSecret, user.id)
      .run();

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/totp/remove',
      calculated_risk: 15,
      status: 'ALLOWED',
      reason: `[TOTP REMOVED] Authenticator TOTP factor removed for [${user.username}] after password reauthentication.`,
      verification_latency_ms: 0.9,
      event_type: 'TOTP_FACTOR_REMOVED'
    });

    auditRepository.broadcast({
      type: 'TOTP_STATUS_UPDATED',
      data: { username: user.username, totpEnrolled: false, event: 'TOTP_FACTOR_REMOVED' },
      timestamp: new Date().toISOString()
    });

    return {
      success: true,
      status: 200,
      user: userRepository.sanitize(userRepository.findById(user.id)!)
    };
  }

  public regenerateRecoveryCodesWithPassword(params: {
    userId: string;
    currentPassword: string;
  }): {
    success: boolean;
    status: number;
    error?: string;
    plaintextCodes?: string[];
    codesCount?: number;
    expiresAt?: string;
    expiresInHours?: number;
    expiresInSeconds?: number;
  } {
    const user = userRepository.findById(params.userId);
    if (!user) return { success: false, status: 404, error: 'User identity not found.' };

    if (!params.currentPassword || !verifyPassword(params.currentPassword, user.password_salt, user.password_hash)) {
      return {
        success: false,
        status: 401,
        error: 'Password reauthentication required before regenerating recovery codes.'
      };
    }

    const { plaintextCodes, hashedCodes } = generateRecoveryCodes(RECOVERY_CODES_COUNT);
    const expiresAtIso = new Date(Date.now() + RECOVERY_CODES_TTL_MS).toISOString();
    db.prepare('UPDATE users SET mfa_backup_codes = ?, mfa_backup_codes_expires_at = ?, mfa_enabled = 1 WHERE id = ?')
      .bind(JSON.stringify(hashedCodes), expiresAtIso, user.id)
      .run();

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/recovery/regenerate',
      calculated_risk: 10,
      status: 'ALLOWED',
      reason: `[RECOVERY CODES REGENERATED] Regenerated ${RECOVERY_CODES_COUNT} single-use hashed recovery codes (24h expiry: ${expiresAtIso}) for [${user.username}] after password reauthentication.`,
      verification_latency_ms: 1.0,
      event_type: 'RECOVERY_CODES_REGENERATED'
    });

    auditRepository.broadcast({
      type: 'RECOVERY_CODES_UPDATED',
      data: { username: user.username, remainingCodes: plaintextCodes.length, expiresAt: expiresAtIso },
      timestamp: new Date().toISOString()
    });

    return {
      success: true,
      status: 200,
      plaintextCodes,
      codesCount: plaintextCodes.length,
      expiresAt: expiresAtIso,
      expiresInHours: 24,
      expiresInSeconds: Math.floor(RECOVERY_CODES_TTL_MS / 1000)
    };
  }

  public getRecoveryCodesOverview() {
    const allUsers = userRepository.findAllSanitized();
    const nowMs = Date.now();
    return allUsers.map((u) => {
      const expiresAt = u.recoveryCodesExpiresAt || null;
      const expMs = expiresAt ? Date.parse(expiresAt) : NaN;
      const secondsRemaining = expiresAt && Number.isFinite(expMs) ? Math.max(0, Math.floor((expMs - nowMs) / 1000)) : null;
      const ttlStatus: 'ACTIVE' | 'EXPIRED' | 'INITIAL' = !expiresAt
        ? 'INITIAL'
        : secondsRemaining === 0
        ? 'EXPIRED'
        : 'ACTIVE';
      return {
        id: u.id,
        username: u.username,
        role: u.role,
        status: u.status,
        remainingCodes: u.mfa_backup_codes_remaining ?? 0,
        expiresAt,
        ttlStatus,
        secondsRemaining,
        hashProtection: 'SHA-256_SINGLE_USE',
        authEmailMasked: u.authEmailMasked || null,
        emailMfaAvailable: Boolean(u.emailMfaAvailable),
        authEmailApprovalExpiresAt: u.authEmailApprovalExpiresAt || null,
        authEmailMonthlyExpired: Boolean(u.authEmailMonthlyExpired)
      };
    });
  }

  public async notifyAdminRecoveryAccess(params: {
    userId: string;
    reason?: string;
    transientGmailAccessToken?: string;
  }): Promise<{
    success: boolean;
    status: number;
    deliveryStatus: 'SENT' | 'FAILED';
    error?: string;
    provider?: string;
    providerMessageId?: string;
    providerErrorCode?: string;
    adminEmailMasked?: string;
    remainingCodes?: number;
    expiresAt?: string | null;
    retryAfterSeconds?: number;
  }> {
    const user = userRepository.findById(params.userId);
    if (!user) {
      return { success: false, status: 404, deliveryStatus: 'FAILED', error: 'User identity not found.' };
    }

    const adminCfg = this.ensureAdminEmailConfigInitialized();
    const adminEmail = String(adminCfg?.configured_email || ADMIN_DESIGNATED_EMAIL).trim().toLowerCase();

    // Enforce 30s per-user notification rate limit
    try {
      const recentAlert = db
        .prepare(
          "SELECT created_at FROM email_delivery_records WHERE user_id = ? AND purpose = 'ADMIN_RECOVERY_ALERT' AND delivery_status = 'SENT' AND (idempotency_key IS NULL OR idempotency_key NOT LIKE 'smtp_connectivity_test_%') ORDER BY created_at DESC LIMIT 1"
        )
        .bind(user.id)
        .first<{ created_at: string }>();
      if (recentAlert?.created_at) {
        const elapsed = Date.now() - new Date(recentAlert.created_at).getTime();
        if (elapsed < 30_000) {
          const retryAfterSeconds = Math.ceil((30_000 - elapsed) / 1000);
          return {
            success: false,
            status: 429,
            deliveryStatus: 'FAILED',
            retryAfterSeconds,
            error: `Admin recovery notification cooldown active. Try again in ${retryAfterSeconds}s.`
          };
        }
      }
    } catch {
      // ignore if table absent
    }

    const remainingCodes = Array.isArray(user.mfa_backup_codes) ? user.mfa_backup_codes.length : 0;
    const expiresAt = user.mfa_backup_codes_expires_at || null;
    const cleanReason = String(params.reason || '')
      .replace(/[\r\n\t]+/g, ' ')
      .trim()
      .slice(0, 240);

    const emailRes = await sendServerEmail({
      to: adminEmail,
      subject: `[Zero-Trust Admin Alert] Recovery Code Status Notification — ${user.username}`,
      textBody: [
        'Zero-Trust Serverless Security Verification Framework',
        '====================================================',
        'ADMINISTRATOR RECOVERY ACCESS NOTIFICATION',
        '',
        `Principal Username: ${user.username}`,
        `Immutable User ID: ${user.id}`,
        `Role: ${user.role}`,
        `Approved Auth Email: ${user.auth_email ? maskEmailAddress(user.auth_email) : 'Not configured'}`,
        `Remaining Single-Use Recovery Codes: ${remainingCodes}`,
        `24-Hour Refresh Expiration: ${expiresAt || 'Not refreshed with 24h TTL yet'}`,
        ...(cleanReason ? [`User Note: ${cleanReason}`] : []),
        '',
        'Security Guarantee: Plaintext recovery codes are NEVER transmitted via email.',
        `Timestamp (UTC): ${new Date().toISOString()}`
      ].join('\r\n'),
      purpose: 'ADMIN_RECOVERY_ALERT',
      userId: user.id,
      username: user.username,
      idempotencyKey: `admin_rec_alert_${user.id}_${Date.now()}`,
      transientGmailAccessToken: params.transientGmailAccessToken
    });

    if (!emailRes.success) {
      auditRepository.record({
        username: user.username,
        requested_function: '/api/auth/mfa/recovery/notify-admin',
        calculated_risk: 20,
        status: 'BLOCKED',
        reason: `[ADMIN RECOVERY ALERT FAILED] Failed sending recovery status notification to ${maskEmailAddress(adminEmail)}: ${emailRes.error}`,
        verification_latency_ms: 1.0,
        event_type: 'ADMIN_RECOVERY_NOTIFY_FAILED'
      });
      return {
        success: false,
        status: emailRes.status,
        deliveryStatus: 'FAILED',
        provider: emailRes.provider,
        providerErrorCode: emailRes.providerErrorCode,
        retryAfterSeconds: emailRes.retryAfterSeconds,
        adminEmailMasked: maskEmailAddress(adminEmail),
        remainingCodes,
        expiresAt,
        error: emailRes.error || 'Failed to deliver recovery notification to Administrator.'
      };
    }

    auditRepository.record({
      username: user.username,
      requested_function: '/api/auth/mfa/recovery/notify-admin',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: `[ADMIN RECOVERY NOTIFIED] Dispatched non-secret recovery status alert for [${user.username}] (${remainingCodes} remaining, expires=${expiresAt || 'unset'}) to ${maskEmailAddress(adminEmail)} (msgId=${emailRes.providerMessageId}).`,
      verification_latency_ms: 1.0,
      event_type: 'ADMIN_RECOVERY_NOTIFIED'
    });

    return {
      success: true,
      status: 200,
      deliveryStatus: 'SENT',
      provider: emailRes.provider,
      providerMessageId: emailRes.providerMessageId,
      adminEmailMasked: maskEmailAddress(adminEmail),
      remainingCodes,
      expiresAt
    };
  }

  public getUserEmailStatus(userId: string) {
    const nowIso = new Date().toISOString();
    try {
      db.prepare(
        "UPDATE email_association_requests SET approval_status = 'EXPIRED' WHERE user_id = ? AND approval_status = 'PENDING' AND expires_at <= ?"
      )
        .bind(userId, nowIso)
        .run();
    } catch {
      // ignore
    }

    const user = userRepository.findById(userId);
    if (!user) return null;

    const latestReq = db
      .prepare('SELECT * FROM email_association_requests WHERE user_id = ? ORDER BY requested_at DESC LIMIT 1')
      .bind(userId)
      .first<any>();

    const authEmail = user.auth_email ? user.auth_email.trim().toLowerCase() : null;
    const monthlyExpired = isMonthlyEmailPermissionExpired(user);
    const approvalExpiresAt = user.auth_email_approval_expires_at || null;
    const approvalExpiresMs = approvalExpiresAt ? Date.parse(approvalExpiresAt) : NaN;
    const daysRemaining =
      !isAdminRole(user.role) && user.auth_email_approved && approvalExpiresAt && Number.isFinite(approvalExpiresMs)
        ? Math.max(0, Math.ceil((approvalExpiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
        : null;
    const emailMfaAvailable = Boolean(authEmail && user.auth_email_verified && user.auth_email_approved && !monthlyExpired);
    const recoveryCodesRemaining = Array.isArray(user.mfa_backup_codes) ? user.mfa_backup_codes.length : 0;
    const recExpiresAt = user.mfa_backup_codes_expires_at || null;
    const recExpiresMs = recExpiresAt ? Date.parse(recExpiresAt) : NaN;
    const recoveryCodesExpired = Boolean(recExpiresAt && Number.isFinite(recExpiresMs) && recExpiresMs <= Date.now());

    const expiryWarning = Boolean(!isAdminRole(user.role) && user.auth_email_approved && daysRemaining !== null && daysRemaining <= 3);
    const providerSt = getEmailProviderStatus();
    const deliveryState = !providerSt.configured
      ? 'NOT_CONFIGURED'
      : !authEmail
      ? 'NOT_ASSOCIATED'
      : !user.auth_email_verified
      ? 'OWNERSHIP_PENDING'
      : !user.auth_email_approved
      ? 'ADMIN_APPROVAL_PENDING'
      : monthlyExpired
      ? 'PERMISSION_EXPIRED'
      : 'VERIFIED';

    return {
      userId: user.id,
      username: user.username,
      role: user.role,
      isAdmin: isAdminRole(user.role),
      defaultAdminEmail: ADMIN_DESIGNATED_EMAIL,
      authEmail,
      authEmailMasked: authEmail ? maskEmailAddress(authEmail) : null,
      authEmailVerified: Boolean(user.auth_email_verified),
      authEmailApproved: Boolean(user.auth_email_approved),
      authEmailApprovedAt: user.auth_email_approved_at || null,
      authEmailApprovedBy: user.auth_email_approved_by || null,
      authEmailApprovalExpiresAt: approvalExpiresAt,
      authEmailMonthlyExpired: monthlyExpired,
      authEmailDaysRemaining: daysRemaining,
      authEmailExpiryWarning: expiryWarning,
      deliveryState,
      authEmailRenewalRequestedAt: user.auth_email_renewal_requested_at || null,
      emailMfaAvailable,
      totpEnrolled: Boolean(user.totp_enrolled || (typeof user.last_totp_step === 'number' && user.last_totp_step > 0)),
      recoveryCodesRemaining,
      recoveryCodesExpiresAt: recExpiresAt,
      recoveryCodesExpired,
      latestRequest: latestReq
        ? {
            id: latestReq.id,
            requestedEmail: latestReq.requested_email,
            maskedEmail: maskEmailAddress(latestReq.requested_email),
            requestType: latestReq.request_type,
            permissionScope: latestReq.permission_scope || 'STANDARD',
            effectiveRequestType: latestReq.permission_scope === 'MONTHLY_RENEWAL' ? 'MONTHLY_RENEWAL' : latestReq.request_type,
            ownershipVerified: Boolean(latestReq.ownership_verified),
            approvalStatus: latestReq.approval_status,
            requestedAt: latestReq.requested_at,
            reviewedAt: latestReq.reviewed_at || null,
            reviewedByUsername: latestReq.reviewed_by_username || null,
            rejectionReason: latestReq.rejection_reason || null,
            expiresAt: latestReq.expires_at
          }
        : null,
      providerStatus: getEmailProviderStatus()
    };
  }

  public async getUserEmailStatusLive(userId: string) {
    const base = this.getUserEmailStatus(userId);
    if (!base) return null;
    return {
      ...base,
      providerStatus: await getLiveEmailProviderStatus()
    };
  }

  public getEmailDeliveryLogs(caller: UserRecord, limit = 50) {
    if (isAdminRole(caller.role)) {
      return listRecentDeliveryRecords(limit);
    }
    return listRecentDeliveryRecords(limit, caller.id);
  }
}

export const emailAuthService = new EmailAuthService();
