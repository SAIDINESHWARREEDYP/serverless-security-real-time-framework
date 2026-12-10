import crypto from 'crypto';
import { userRepository } from '../repositories/user.repository.ts';
import { sessionRepository, SessionPersistenceError } from '../repositories/session.repository.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import { policyRepository } from '../repositories/policy.repository.ts';
import {
  verifyPassword,
  hashPassword,
  signJwt,
  computeTotp,
  verifyTotp,
  generateTotpSecret,
  generateBackupCodes,
  verifyBackupCode,
  maskPhone,
  maskEmail
} from '../utils/crypto.ts';
import {
  verifyTotpToken,
  generateTotpToken,
  normalizeBase32Secret,
  verifyRecoveryCode,
  generateRecoveryCodes,
  getTotpRemainingSeconds
} from '../../src/utils/mfa.ts';
import { rateLimiter } from '../middleware/rateLimiter.ts';
import type { MfaChallengeSession, UserRecord, SanitizedUser } from '../types/index.ts';
import { CONFIG, getAdminLoginSecret } from '../config/env.ts';
import { db } from '../db.ts';
import { logger } from '../utils/logger.ts';
import { emailAuthService, isAdminRole } from './emailAuth.service.ts';
import { getEmailProviderStatus, maskEmailAddress } from './emailDelivery.service.ts';

class AuthService {
  private pendingEnrollmentCache = new Map<
    string,
    {
      userId: string;
      expiresAtMs: number;
      result: {
        success: true;
        mode: 'recovery_codes' | 'authenticator';
        username: string;
        secret?: string;
        provisioningUri?: string;
        backupCodes: string[];
        issuer: string;
      };
    }
  >();

  private clearEnrollmentCacheForUser(userId: string) {
    for (const [k, v] of this.pendingEnrollmentCache.entries()) {
      if (v.userId === userId || v.expiresAtMs <= Date.now()) {
        this.pendingEnrollmentCache.delete(k);
      }
    }
  }

  public async login(params: {
    username: string;
    password: string;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<{
    status: 'AUTHENTICATED' | 'MFA_REQUIRED' | 'PENDING_APPROVAL' | 'REJECTED' | 'SUSPENDED';
    token?: string;
    user?: SanitizedUser;
    mfaChallengeId?: string;
    enrollmentRequired?: boolean;
    phoneMasked?: string;
    emailMasked?: string | null;
    emailMfaAvailable?: boolean;
    emailMfaUnavailableReason?: string;
    authEmailApprovalExpiresAt?: string | null;
    authEmailMonthlyExpired?: boolean;
    totpAvailable?: boolean;
    totpEnrolled?: boolean;
    adminSecretConfigured?: boolean;
    providerStatus?: import('./emailDelivery.service.ts').EmailProviderStatus;
    methods?: string[];
    preferredMethod?: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret';
    recoveryCodesRemaining?: number;
    recoveryCodesExpiresAt?: string | null;
    attemptsLeft?: number;
    error?: string;
    remainingAttempts?: number;
  }> {
    const { username, password, ipAddress = '127.0.0.1' } = params;
    const identifier = `${ipAddress}:${username.trim().toLowerCase()}`;

    // 1. Check rate limit & brute force protection
    const rateCheck = rateLimiter.checkLoginAllowed(identifier);
    if (!rateCheck.allowed) {
      return {
        status: 'SUSPENDED',
        error: `Account temporarily locked out due to repeated login failures. Try again in ${rateCheck.remainingLockoutSeconds} seconds.`
      };
    }

    // 2. Lookup user in database (no dynamic user creation during login)
    const user = userRepository.findByUsername(username);
    if (!user) {
      const fail = rateLimiter.recordLoginFailure(identifier);
      auditRepository.record({
        username,
        requested_function: '/api/v1/auth/login',
        calculated_risk: 80,
        status: 'BLOCKED',
        reason: 'Failed login attempt: User not found.',
        verification_latency_ms: 1.2,
        event_type: 'LOGIN_FAILURE'
      });
      return {
        status: 'REJECTED',
        error: 'Invalid credentials or unapproved account.',
        remainingAttempts: fail.remainingAttempts
      };
    }

    // 3. Cryptographic Password Verification (Strict Constant-Time PBKDF2)
    const isPasswordValid = verifyPassword(password, user.password_salt, user.password_hash);

    if (!isPasswordValid) {
      const fail = rateLimiter.recordLoginFailure(identifier);
      auditRepository.record({
        username: user.username,
        requested_function: '/api/v1/auth/login',
        calculated_risk: Math.min(100, user.base_risk_score + 30),
        status: 'BLOCKED',
        reason: 'Failed login attempt: Cryptographic password verification failed.',
        verification_latency_ms: 1.5,
        event_type: 'INVALID_CREDENTIALS'
      });
      return {
        status: 'REJECTED',
        error: 'Authentication failed: Incorrect password for this identity.',
        remainingAttempts: fail.remainingAttempts
      };
    }

    // Password passed: reset failed attempts counter
    rateLimiter.recordLoginSuccess(identifier);

    // 4. Zero-Trust Approval Status Verification
    if (user.status === 'PENDING_APPROVAL') {
      return {
        status: 'PENDING_APPROVAL',
        user: userRepository.sanitize(user),
        error: 'Zero-Trust Gate: Account pending Administrator verification and clearance.'
      };
    }

    if (user.status === 'REJECTED') {
      return {
        status: 'REJECTED',
        error: 'Access Denied: Account clearance was rejected by SecOps Administration.'
      };
    }

    if (user.status === 'SUSPENDED') {
      return {
        status: 'SUSPENDED',
        error: 'Access Denied: Account is suspended due to elevated security threat profile.'
      };
    }

    // 5. Multi-Factor Authentication Check (Persistent mfa_challenges Registry)
    if (user.mfa_enabled) {
      const challengeId = `mfa_${crypto.randomBytes(16).toString('hex')}`;
      const challengeToken = `tok_${crypto.randomBytes(20).toString('hex')}`;
      let secretToUse = user.mfa_secret;
      if (!secretToUse || secretToUse.trim().length < 16) {
        secretToUse = generateTotpSecret(20);
        userRepository.update(user.id, { mfa_secret: secretToUse });
      } else if (secretToUse.length < 26) {
        secretToUse = normalizeBase32Secret(secretToUse);
        userRepository.update(user.id, { mfa_secret: secretToUse });
      }

      const nowIso = new Date().toISOString();
      const expiresAtIso = new Date(Date.now() + CONFIG.MFA_CHALLENGE_TTL_MS).toISOString();

      db.prepare(
        `INSERT INTO mfa_challenges (
          id, user_id, challenge_token, expires_at, attempts, max_attempts, consumed, created_at
        ) VALUES (?, ?, ?, ?, 0, ?, 0, ?)`
      ).bind(challengeId, user.id, challengeToken, expiresAtIso, CONFIG.MFA_MAX_ATTEMPTS, nowIso).run();

      auditRepository.record({
        username: user.username,
        requested_function: '/api/v1/auth/login',
        calculated_risk: user.base_risk_score,
        status: 'ALLOWED',
        reason: `[MFA CHALLENGE] Password verified for ${user.username}. Recovery-code or RFC 6238 TOTP verification required.`,
        verification_latency_ms: 1.1,
        event_type: 'MFA_CHALLENGE_ISSUED'
      });

      const authEmail = user.auth_email ? user.auth_email.trim().toLowerCase() : null;
      const approvalExpiresAt = user.auth_email_approval_expires_at || null;
      const approvalExpiresMs = approvalExpiresAt ? Date.parse(approvalExpiresAt) : NaN;
      const monthlyExpired = Boolean(
        !emailAuthService.isUserAdmin(user.role) &&
          user.auth_email_approved &&
          approvalExpiresAt &&
          Number.isFinite(approvalExpiresMs) &&
          approvalExpiresMs <= Date.now()
      );
      const emailMfaAvailable = Boolean(authEmail && user.auth_email_verified && user.auth_email_approved && !monthlyExpired);
      let emailMfaUnavailableReason: string | undefined;
      if (!authEmail) {
        emailMfaUnavailableReason = 'No authentication email associated with this account. Email MFA is unavailable until you register an email, verify ownership, and receive Administrator approval.';
      } else if (!user.auth_email_verified) {
        emailMfaUnavailableReason = 'Authentication email ownership link has not been verified yet.';
      } else if (!user.auth_email_approved) {
        emailMfaUnavailableReason = 'Authentication email is pending Administrator approval.';
      } else if (monthlyExpired) {
        emailMfaUnavailableReason = 'Personal authentication email permission expired (21-day Admin renewal required). Request renewal in Account Settings or use Authenticator / Recovery Codes.';
      }

      const hasTotpEnrolled = Boolean(
        user.totp_enrolled || (typeof user.last_totp_step === 'number' && user.last_totp_step > 0)
      );
      const isSecOpsAdminSecretEligible = isAdminRole(user.role) && user.username.toLowerCase() === 'secops_admin';
      const adminSecretCfg = isSecOpsAdminSecretEligible ? getAdminLoginSecret() : { configured: false };
      const enrollmentRequired = !user.mfa_enrolled && !hasTotpEnrolled && !emailMfaAvailable && !adminSecretCfg.configured;
      const methods: string[] = [];
      if (emailMfaAvailable) methods.push('email_otp');
      methods.push('authenticator');
      methods.push('backup_code');
      if (isSecOpsAdminSecretEligible) methods.push('admin_secret');

      const preferredMethod: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret' = emailMfaAvailable
        ? 'email_otp'
        : enrollmentRequired || !hasTotpEnrolled
        ? 'backup_code'
        : 'authenticator';
      const recoveryCodesRemaining = Array.isArray(user.mfa_backup_codes) ? user.mfa_backup_codes.length : 0;

      return {
        status: 'MFA_REQUIRED',
        mfaChallengeId: challengeId,
        enrollmentRequired,
        phoneMasked: maskPhone(user.phone),
        emailMasked: emailMfaAvailable && authEmail ? maskEmailAddress(authEmail) : null,
        emailMfaAvailable,
        ...(emailMfaUnavailableReason ? { emailMfaUnavailableReason } : {}),
        authEmailApprovalExpiresAt: approvalExpiresAt,
        authEmailMonthlyExpired: monthlyExpired,
        totpAvailable: hasTotpEnrolled,
        totpEnrolled: hasTotpEnrolled,
        ...(isSecOpsAdminSecretEligible ? { adminSecretConfigured: adminSecretCfg.configured } : {}),
        providerStatus: getEmailProviderStatus(),
        methods,
        preferredMethod,
        recoveryCodesRemaining,
        recoveryCodesExpiresAt: user.mfa_backup_codes_expires_at || null,
        attemptsLeft: CONFIG.MFA_MAX_ATTEMPTS,
        user: userRepository.sanitize(user)
      };
    }

    // 6. Issue Cryptographically Signed JWT & Persistent Session in D1
    try {
      return this.completeLoginSession(user, params.ipAddress, params.userAgent);
    } catch {
      return {
        status: 'REJECTED',
        error: 'Authentication session could not be established. Please try again.'
      };
    }
  }

  public async verifyMfa(params: {
    mfaChallengeId: string;
    code: string;
    method?: string;
    username?: string;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<{
    success: boolean;
    token?: string;
    user?: SanitizedUser;
    mfaMethod?: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret';
    recoveryCodesRemaining?: number;
    error?: string;
    errorCode?: string;
    statusCode?: number;
    attemptsLeft?: number;
  }> {
    const { mfaChallengeId, code, method, ipAddress, userAgent, username } = params;
    if (!mfaChallengeId || !mfaChallengeId.trim()) {
      return {
        success: false,
        statusCode: 400,
        error: 'MFA challenge identifier is required.'
      };
    }

    const challengeKey = mfaChallengeId.trim();
    const rawSecretCode = typeof code === 'string' ? code.trim() : '';
    const cleanCode = (code || '').trim().replace(/[\s\-]/g, '');

    let auditEventToRecord: {
      username: string;
      requested_function: string;
      calculated_risk: number;
      status: 'ALLOWED' | 'BLOCKED';
      reason: string;
      verification_latency_ms: number;
      event_type: string;
    }[] = [];

    let txOutcome:
      | { ok: true; user: UserRecord; mfaMethod: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret'; recoveryCodesRemaining: number }
      | { ok: false; error: string; errorCode?: string; statusCode?: number; attemptsLeft?: number } = {
      ok: false,
      error: 'MFA verification failed.'
    };

    db.exec('BEGIN IMMEDIATE;');
    try {
      const challengeRow = db.prepare(
        'SELECT * FROM mfa_challenges WHERE id = ? OR challenge_token = ? LIMIT 1'
      ).bind(challengeKey, challengeKey).first<any>();

      if (!challengeRow) {
        txOutcome = {
          ok: false,
          error: 'MFA challenge not found or expired. Please re-authenticate.'
        };
      } else if (challengeRow.consumed) {
        txOutcome = {
          ok: false,
          error: 'MFA challenge has already been consumed. Please re-authenticate.'
        };
      } else if (new Date(challengeRow.expires_at).getTime() <= Date.now()) {
        db.prepare('UPDATE mfa_challenges SET consumed = 1 WHERE id = ?').bind(challengeRow.id).run();
        txOutcome = {
          ok: false,
          error: 'MFA challenge timed out (5-minute security limit exceeded). Please re-enter credentials.'
        };
      } else {
        const currentAttempts = Number(challengeRow.attempts || 0);
        const maxAttempts = Number(challengeRow.max_attempts || CONFIG.MFA_MAX_ATTEMPTS);

        if (currentAttempts >= maxAttempts) {
          db.prepare('UPDATE mfa_challenges SET consumed = 1 WHERE id = ?').bind(challengeRow.id).run();
          txOutcome = {
            ok: false,
            error: 'MFA verification locked out. Maximum attempts exceeded. Please re-authenticate.',
            attemptsLeft: 0
          };
        } else {
          const user = userRepository.findById(challengeRow.user_id);
          if (!user) {
            db.prepare('UPDATE mfa_challenges SET consumed = 1 WHERE id = ?').bind(challengeRow.id).run();
            txOutcome = {
              ok: false,
              error: 'User record for MFA challenge not found. Please re-authenticate.'
            };
          } else if (username && username.trim().toLowerCase() !== user.username.toLowerCase()) {
            txOutcome = {
              ok: false,
              error: 'MFA challenge binding mismatch for specified principal.'
            };
          } else if (method !== 'email_otp' && method !== 'admin_secret' && (!user.mfa_secret || !user.mfa_secret.trim())) {
            txOutcome = {
              ok: false,
              error: 'MFA is not configured for this principal.'
            };
          } else {
            const backupHashes = Array.isArray(user.mfa_backup_codes) ? user.mfa_backup_codes : [];

            let isCodeValid = false;
            let verifiedMethod: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret' = 'authenticator';
            let verifiedStep: number | undefined;
            let consumedRecoveryCode = false;
            let remainingHashedCodes = backupHashes;
            let replayBlocked = false;
            let exhaustedRecoveryCodes = false;
            let expiredRecoveryCodes = false;
            let emailOtpError: string | undefined;
            let immediateFailure: { statusCode: number; errorCode: string; error: string; auditReason: string; eventType: string } | null = null;

            if (method === 'admin_secret') {
              const isEligibleAdmin = isAdminRole(user.role) && user.username.toLowerCase() === 'secops_admin';
              if (!isEligibleAdmin) {
                immediateFailure = {
                  statusCode: 403,
                  errorCode: 'ADMIN_SECRET_FORBIDDEN',
                  error: 'Forbidden: Administrator Secret Code authentication is restricted exclusively to the verified secops_admin principal.',
                  auditReason: `[ADMIN SECRET BLOCKED] Non-admin or unauthorized user [${user.username}] attempted admin_secret MFA.`,
                  eventType: 'ADMIN_SECRET_UNAUTHORIZED_ATTEMPT'
                };
              } else {
                const secretCfg = getAdminLoginSecret();
                if (!secretCfg.configured || !secretCfg.secret) {
                  immediateFailure = {
                    statusCode: 503,
                    errorCode: 'ADMIN_SECRET_NOT_CONFIGURED',
                    error: secretCfg.error || 'ADMIN_LOGIN_SECRET is not configured on the server.',
                    auditReason: `[ADMIN SECRET UNCONFIGURED] admin_secret attempt blocked fail-closed (secret unset or < 12 chars).`,
                    eventType: 'ADMIN_SECRET_UNCONFIGURED'
                  };
                } else {
                  const rlRow = db
                    .prepare('SELECT failed_attempts, locked_until FROM admin_secret_rate_limits WHERE identifier = ? LIMIT 1')
                    .bind(user.id)
                    .first<{ failed_attempts?: number; locked_until?: string | null }>();
                  const lockedUntilMs = rlRow?.locked_until ? Date.parse(rlRow.locked_until) : NaN;
                  if (Number.isFinite(lockedUntilMs) && lockedUntilMs > Date.now()) {
                    const remainSec = Math.ceil((lockedUntilMs - Date.now()) / 1000);
                    immediateFailure = {
                      statusCode: 429,
                      errorCode: 'ADMIN_SECRET_LOCKED',
                      error: `Administrator secret code temporarily locked after repeated failures. Retry in ${remainSec}s.`,
                      auditReason: `[ADMIN SECRET LOCKOUT] Locked secops_admin secret attempt blocked (${remainSec}s remaining).`,
                      eventType: 'ADMIN_SECRET_LOCKOUT'
                    };
                  } else {
                    const presentedDigest = crypto.createHash('sha256').update(rawSecretCode, 'utf8').digest();
                    const expectedDigest = crypto.createHash('sha256').update(secretCfg.secret, 'utf8').digest();
                    const nowStr = new Date().toISOString();
                    if (rawSecretCode.length > 0 && crypto.timingSafeEqual(presentedDigest, expectedDigest)) {
                      isCodeValid = true;
                      verifiedMethod = 'admin_secret';
                      db.prepare(
                        `INSERT INTO admin_secret_rate_limits (id, identifier, failed_attempts, first_failed_at, last_failed_at, locked_until, updated_at)
                         VALUES (?, ?, 0, NULL, NULL, NULL, ?)
                         ON CONFLICT(identifier) DO UPDATE SET failed_attempts = 0, first_failed_at = NULL, last_failed_at = NULL, locked_until = NULL, updated_at = excluded.updated_at`
                      )
                        .bind(`asrl_${user.id}`, user.id, nowStr)
                        .run();
                    } else {
                      const prevFails = Number(rlRow?.failed_attempts || 0);
                      const nextFails = prevFails + 1;
                      const lockMs = nextFails >= 5 ? Date.now() + 15 * 60 * 1000 : null;
                      const lockIso = lockMs ? new Date(lockMs).toISOString() : null;
                      db.prepare(
                        `INSERT INTO admin_secret_rate_limits (id, identifier, failed_attempts, first_failed_at, last_failed_at, locked_until, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(identifier) DO UPDATE SET
                           failed_attempts = excluded.failed_attempts,
                           first_failed_at = COALESCE(admin_secret_rate_limits.first_failed_at, excluded.first_failed_at),
                           last_failed_at = excluded.last_failed_at,
                           locked_until = excluded.locked_until,
                           updated_at = excluded.updated_at`
                      )
                        .bind(`asrl_${user.id}`, user.id, nextFails, nowStr, nowStr, lockIso, nowStr)
                        .run();
                      if (nextFails >= 5) {
                        immediateFailure = {
                          statusCode: 429,
                          errorCode: 'ADMIN_SECRET_LOCKED',
                          error: 'Administrator secret code verification failed 5 times and is now locked for 15 minutes.',
                          auditReason: `[ADMIN SECRET LOCKED] 5 consecutive failed ADMIN_LOGIN_SECRET attempts for ${user.username}.`,
                          eventType: 'ADMIN_SECRET_LOCKOUT'
                        };
                      }
                    }
                  }
                }
              }
            } else if (method === 'email_otp') {
              // Strict individual Email OTP verification (no fallback to TOTP/backup)
              const emailRes = emailAuthService.verifyEmailOtpWithinTx({
                mfaChallengeId: challengeRow.id,
                user,
                cleanCode
              });
              if (emailRes.valid) {
                isCodeValid = true;
                verifiedMethod = 'email_otp';
              } else {
                emailOtpError = emailRes.error || 'Invalid Email verification code.';
              }
            } else {
              const storedBase32Secret = normalizeBase32Secret(user.mfa_secret);

              // 1. RFC 6238 TOTP check when code is 6 digits and caller did not force backup_code
              if (method !== 'backup_code' && /^\d{6}$/.test(cleanCode)) {
                const totpResult = verifyTotpToken(cleanCode, storedBase32Secret, 0, 1);
                if (totpResult.valid) {
                  if (
                    typeof user.last_totp_step === 'number' &&
                    totpResult.timeWindow &&
                    totpResult.timeWindow <= user.last_totp_step
                  ) {
                    replayBlocked = true;
                    logger.warn('MFA_REPLAY_BLOCKED', 'MFA TOTP replay attempt blocked', {
                      userId: user.id,
                      metadata: { username: user.username, timeStep: totpResult.timeWindow }
                    });
                  } else {
                    isCodeValid = true;
                    verifiedMethod = 'authenticator';
                    verifiedStep = totpResult.timeWindow;
                  }
                }
              }

              // 2. Single-Use SHA-256 Recovery Code verification, 24h expiry enforcement & atomic consumption
              if (!isCodeValid && !replayBlocked && (method === 'backup_code' || cleanCode.length >= 8)) {
                const recoveryExpiresAtMs = user.mfa_backup_codes_expires_at
                  ? Date.parse(user.mfa_backup_codes_expires_at)
                  : NaN;
                if (user.mfa_backup_codes_expires_at && Number.isFinite(recoveryExpiresAtMs) && recoveryExpiresAtMs <= Date.now()) {
                  expiredRecoveryCodes = true;
                } else if (backupHashes.length === 0) {
                  exhaustedRecoveryCodes = true;
                } else {
                  const backupResult = verifyRecoveryCode(cleanCode, backupHashes);
                  if (backupResult.valid && backupResult.matchedHash) {
                    isCodeValid = true;
                    consumedRecoveryCode = true;
                    verifiedMethod = 'backup_code';
                    remainingHashedCodes = backupHashes.filter((h) => h !== backupResult.matchedHash);
                  }
                }
              }
            }

            if (immediateFailure) {
              auditEventToRecord.push({
                username: user.username,
                requested_function: '/api/v1/auth/mfa/verify',
                calculated_risk: immediateFailure.statusCode === 403 ? 95 : 50,
                status: 'BLOCKED',
                reason: immediateFailure.auditReason,
                verification_latency_ms: 1.0,
                event_type: immediateFailure.eventType
              });
              txOutcome = {
                ok: false,
                statusCode: immediateFailure.statusCode,
                errorCode: immediateFailure.errorCode,
                error: immediateFailure.error
              };
            } else if (replayBlocked) {
              auditEventToRecord.push({
                username: user.username,
                requested_function: '/api/v1/auth/mfa/verify',
                calculated_risk: Math.min(100, user.base_risk_score + 30),
                status: 'BLOCKED',
                reason: `[MFA REPLAY BLOCKED] TOTP time-step replay rejected for ${user.username}.`,
                verification_latency_ms: 1.1,
                event_type: 'MFA_REPLAY_BLOCKED'
              });
              txOutcome = {
                ok: false,
                error: 'Replay Attack Prevention: This TOTP time-step was already consumed. Please wait for the next 30-second token.',
                attemptsLeft: Math.max(0, maxAttempts - currentAttempts)
              };
            } else if (!isCodeValid) {
              const nextAttempts = currentAttempts + 1;
              const attemptsLeft = Math.max(0, maxAttempts - nextAttempts);
              const shouldConsume = nextAttempts >= maxAttempts ? 1 : 0;

              db.prepare('UPDATE mfa_challenges SET attempts = ?, consumed = ? WHERE id = ?')
                .bind(nextAttempts, shouldConsume, challengeRow.id)
                .run();

              auditEventToRecord.push({
                username: user.username,
                requested_function: '/api/v1/auth/mfa/verify',
                calculated_risk: Math.min(100, user.base_risk_score + 25),
                status: 'BLOCKED',
                reason: emailOtpError
                  ? `[EMAIL OTP REJECTED] ${user.username}: ${emailOtpError} (${attemptsLeft} attempts remaining).`
                  : expiredRecoveryCodes
                  ? `[RECOVERY CODES EXPIRED] ${user.username} attempted login with recovery codes expired after 24 hours (${attemptsLeft} attempts left).`
                  : exhaustedRecoveryCodes
                  ? `[RECOVERY CODES EXHAUSTED] ${user.username} attempted recovery-code verification with 0 valid codes remaining (${attemptsLeft} attempts left).`
                  : `[MFA REJECTED] Invalid ${method === 'backup_code' ? 'recovery code' : 'verification code'} submitted (${attemptsLeft} attempts remaining).`,
                verification_latency_ms: 1.4,
                event_type: attemptsLeft <= 0 ? 'MFA_LOCKOUT' : expiredRecoveryCodes ? 'RECOVERY_CODES_EXPIRED' : 'MFA_VERIFICATION_FAILURE'
              });

              txOutcome =
                attemptsLeft <= 0
                  ? {
                      ok: false,
                      error: 'MFA verification locked out. Maximum attempts exceeded. Please re-authenticate.',
                      attemptsLeft: 0
                    }
                  : emailOtpError
                  ? {
                      ok: false,
                      error: `${emailOtpError} ${attemptsLeft} attempts remaining.`,
                      attemptsLeft
                    }
                  : expiredRecoveryCodes
                  ? {
                      ok: false,
                      error: `Recovery codes have expired after 24 hours. Refresh them from Account Options or use Authenticator / Email OTP. ${attemptsLeft} attempts remaining.`,
                      attemptsLeft
                    }
                  : exhaustedRecoveryCodes
                  ? {
                      ok: false,
                      error: `No valid recovery codes remain for this account (0 remaining). Contact an Administrator to reset MFA or regenerate recovery codes. ${attemptsLeft} attempts remaining.`,
                      attemptsLeft
                    }
                  : {
                      ok: false,
                      error: `Invalid verification code. ${attemptsLeft} attempts remaining.`,
                      attemptsLeft
                    };
            } else {
              // Consume challenge strictly once inside BEGIN IMMEDIATE lock
              const consumeRes = db.prepare(
                'UPDATE mfa_challenges SET consumed = 1 WHERE id = ? AND consumed = 0'
              ).bind(challengeRow.id).run();

              if ((consumeRes.changes || 0) === 0) {
                txOutcome = {
                  ok: false,
                  error: 'MFA challenge already consumed. Please re-authenticate.'
                };
              } else {
                const wasFirstEnrollment = !user.mfa_enrolled;

                if (verifiedMethod === 'email_otp') {
                  db.prepare('UPDATE users SET mfa_enrolled = 1 WHERE id = ?').bind(user.id).run();
                  // Consume any leftover unused email OTPs for this MFA challenge
                  db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE mfa_challenge_id = ? AND consumed = 0')
                    .bind(new Date().toISOString(), challengeRow.id)
                    .run();
                } else if (consumedRecoveryCode) {
                  db.prepare(
                    'UPDATE users SET mfa_backup_codes = ?, mfa_enrolled = 1 WHERE id = ?'
                  ).bind(JSON.stringify(remainingHashedCodes), user.id).run();

                  auditEventToRecord.push({
                    username: user.username,
                    requested_function: '/api/v1/auth/mfa/verify',
                    calculated_risk: 15,
                    status: 'ALLOWED',
                    reason: `[RECOVERY CODE CONSUMED] Single-use recovery code verified & permanently invalidated for ${user.username} (${remainingHashedCodes.length} remaining).`,
                    verification_latency_ms: 1.2,
                    event_type: 'BACKUP_CODE_CONSUMED'
                  });

                  if (wasFirstEnrollment) {
                    auditEventToRecord.push({
                      username: user.username,
                      requested_function: '/api/v1/auth/mfa/verify',
                      calculated_risk: user.base_risk_score,
                      status: 'ALLOWED',
                      reason: `[RECOVERY ENROLLMENT COMPLETED] Laptop-only recovery-code MFA activated for ${user.username} (${remainingHashedCodes.length} backup codes remaining).`,
                      verification_latency_ms: 1.0,
                      event_type: 'RECOVERY_CODE_ENROLLMENT_COMPLETED'
                    });
                  }
                } else if (verifiedMethod === 'admin_secret') {
                  db.prepare('UPDATE users SET mfa_enrolled = 1 WHERE id = ?').bind(user.id).run();
                } else if (typeof verifiedStep === 'number') {
                  const totpCas = db.prepare(
                    'UPDATE users SET last_totp_step = ?, totp_enrolled = 1, mfa_enrolled = 1 WHERE id = ? AND COALESCE(last_totp_step, 0) < ?'
                  ).bind(verifiedStep, user.id, verifiedStep).run();
                  if (!totpCas.changes) {
                    db.prepare('UPDATE mfa_challenges SET consumed = 0 WHERE id = ?').bind(challengeRow.id).run();
                    txOutcome = {
                      ok: false,
                      error: 'Replay Attack Prevention: TOTP time-step concurrently consumed. Wait for the next 30-second token.',
                      attemptsLeft: Math.max(0, maxAttempts - currentAttempts)
                    };
                  }
                }

                if (txOutcome.ok !== false || txOutcome.error === 'MFA verification failed.') {
                  auditEventToRecord.push({
                    username: user.username,
                    requested_function: '/api/v1/auth/mfa/verify',
                    calculated_risk: user.base_risk_score,
                    status: 'ALLOWED',
                    reason:
                      verifiedMethod === 'admin_secret'
                        ? `[ADMIN SECRET VERIFIED] Primary administrator secops_admin authenticated using constant-time ADMIN_LOGIN_SECRET verification.`
                        : verifiedMethod === 'email_otp'
                        ? `[MFA AUTHORIZED] Multi-factor authentication confirmed via individual Email OTP (${maskEmailAddress(user.auth_email || '')}). Cryptographic JWT session established.`
                        : consumedRecoveryCode
                        ? `[MFA AUTHORIZED] Multi-factor authentication confirmed via single-use recovery code (${remainingHashedCodes.length} remaining). Cryptographic JWT session established.`
                        : `[MFA AUTHORIZED] Multi-factor authentication successfully confirmed via RFC 6238 TOTP. Cryptographic JWT session established.`,
                    verification_latency_ms: 1.2,
                    event_type: verifiedMethod === 'admin_secret' ? 'ADMIN_SECRET_MFA_VERIFIED' : 'MFA_SUCCESS'
                  });

                  const updatedUser = userRepository.findById(user.id) || user;
                  txOutcome = {
                    ok: true,
                    user: updatedUser,
                    mfaMethod: verifiedMethod,
                    recoveryCodesRemaining: remainingHashedCodes.length
                  };
                }
              }
            }
          }
        }
      }

      db.exec('COMMIT;');
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error
      }
      throw err;
    }

    for (const ev of auditEventToRecord) {
      auditRepository.record(ev);
    }

    if (!txOutcome.ok) {
      const failedOutcome = txOutcome as { ok: false; error: string; errorCode?: string; statusCode?: number; attemptsLeft?: number };
      return {
        success: false,
        error: failedOutcome.error,
        errorCode: failedOutcome.errorCode,
        statusCode: failedOutcome.statusCode,
        attemptsLeft: failedOutcome.attemptsLeft
      };
    }

    const okOutcome = txOutcome as {
      ok: true;
      user: UserRecord;
      mfaMethod: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret';
      recoveryCodesRemaining: number;
    };
    this.clearEnrollmentCacheForUser(okOutcome.user.id);
    try {
      const sessionRes = this.completeLoginSession(okOutcome.user, ipAddress, userAgent);
      return {
        success: true,
        token: sessionRes.token,
        user: sessionRes.user,
        mfaMethod: okOutcome.mfaMethod,
        recoveryCodesRemaining: okOutcome.recoveryCodesRemaining
      };
    } catch {
      return {
        success: false,
        statusCode: 503,
        errorCode: 'SESSION_PERSISTENCE_FAILED',
        error: 'Authentication session could not be established. Please sign in again.'
      };
    }
  }

  public completeLoginSession(user: UserRecord, ipAddress?: string, userAgent?: string) {
    // Issue genuine RFC 7519 HMAC-SHA256 Signed JWT
    const token = signJwt({
      sub: user.id,
      username: user.username,
      role: user.role,
      jti: `jti_${crypto.randomBytes(12).toString('hex')}`,
      expiresInSeconds: CONFIG.JWT_EXPIRY_SECONDS
    });

    // Atomically write persistent session records into SQLite; fail closed if persistence fails
    try {
      sessionRepository.createSession({
        userId: user.id,
        username: user.username,
        role: user.role,
        token,
        expiresInSeconds: CONFIG.JWT_EXPIRY_SECONDS,
        ipAddress,
        userAgent
      });
    } catch (err: any) {
      logger.error('SESSION_PERSISTENCE_FAILED', err?.message || 'Failed to persist session', {
        userId: user.username
      });
      if (err instanceof SessionPersistenceError) {
        throw err;
      }
      throw new SessionPersistenceError('Unable to persist authenticated session.');
    }

    userRepository.update(user.id, { last_login_at: new Date().toISOString() });

    return {
      status: 'AUTHENTICATED' as const,
      token,
      user: userRepository.sanitize(user)
    };
  }

  public setupMfa(userId: string): { secret: string; uri: string; backupCodes: string[] } {
    const user = userRepository.findById(userId);
    if (!user) throw new Error('User not found');

    const secret = generateTotpSecret();
    const { plaintextCodes, hashedCodes } = generateBackupCodes(8);

    userRepository.update(user.id, {
      mfa_secret: secret,
      mfa_backup_codes: hashedCodes,
      mfa_enabled: true,
      mfa_enrolled: true,
      totp_enrolled: true
    });

    const uri = `otpauth://totp/ServerlessSecOps:${encodeURIComponent(user.username)}?secret=${secret}&issuer=ServerlessSecOps&algorithm=SHA1&digits=6&period=30`;

    auditRepository.record({
      username: user.username,
      requested_function: '/api/v1/auth/mfa/setup',
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `MFA enrollment completed for user ${user.username}. 8 single-use recovery codes generated.`,
      verification_latency_ms: 0.8,
      event_type: 'MFA_ENROLLED'
    });

    return { secret, uri, backupCodes: plaintextCodes };
  }

  /**
   * Provides one-time MFA enrollment material for an active Factor-1 MFA challenge
   * ONLY if the identity has not yet completed MFA enrollment (mfa_enrolled = false and last_totp_step = 0).
   * Supports laptop-only 'recovery_codes' mode (no authenticator app required) or 'authenticator' TOTP QR mode.
   */
  public getChallengeEnrollment(
    mfaChallengeId: string,
    mode?: 'recovery_codes' | 'authenticator',
    forceRefresh = false
  ): {
    success: boolean;
    status?: number;
    error?: string;
    mode?: 'recovery_codes' | 'authenticator';
    username?: string;
    secret?: string;
    provisioningUri?: string;
    backupCodes?: string[];
    issuer?: string;
  } {
    const cid = (mfaChallengeId || '').trim();
    if (!cid) {
      return { success: false, status: 400, error: 'MFA challenge identifier is required.' };
    }

    const effectiveMode: 'recovery_codes' | 'authenticator' =
      mode === 'recovery_codes' ? 'recovery_codes' : 'authenticator';

    db.exec('BEGIN IMMEDIATE;');
    try {
      const challengeRow = db.prepare(
        'SELECT * FROM mfa_challenges WHERE id = ? OR challenge_token = ? LIMIT 1'
      ).bind(cid, cid).first<any>();

      if (!challengeRow || challengeRow.consumed) {
        db.exec('COMMIT;');
        return { success: false, status: 401, error: 'MFA challenge not found or already consumed. Please sign in again.' };
      }
      if (new Date(challengeRow.expires_at).getTime() <= Date.now()) {
        db.exec('COMMIT;');
        return { success: false, status: 401, error: 'MFA challenge expired. Please sign in again.' };
      }
      if (Number(challengeRow.attempts || 0) >= Number(challengeRow.max_attempts || CONFIG.MFA_MAX_ATTEMPTS)) {
        db.exec('COMMIT;');
        return { success: false, status: 429, error: 'MFA challenge locked due to failed attempts. Please sign in again.' };
      }

      const user = userRepository.findById(challengeRow.user_id);
      if (!user) {
        db.exec('COMMIT;');
        return { success: false, status: 404, error: 'User identity not found.' };
      }

      if (user.mfa_enrolled || (typeof user.last_totp_step === 'number' && user.last_totp_step > 0)) {
        this.clearEnrollmentCacheForUser(user.id);
        db.exec('COMMIT;');
        return {
          success: false,
          status: 403,
          error: 'MFA is already enrolled for this identity. Enter a recovery code, your 6-digit TOTP code, or contact an Administrator to reset MFA.'
        };
      }

      const cacheKey = `${challengeRow.id}:${effectiveMode}`;
      if (!forceRefresh) {
        const cached = this.pendingEnrollmentCache.get(cacheKey);
        if (cached && cached.expiresAtMs > Date.now()) {
          db.exec('COMMIT;');
          return cached.result;
        }
      }

      // Invalidate any prior mode cache for this challenge before generating a new set
      for (const k of Array.from(this.pendingEnrollmentCache.keys())) {
        if (k.startsWith(`${challengeRow.id}:`)) {
          this.pendingEnrollmentCache.delete(k);
        }
      }

      const { plaintextCodes, hashedCodes } = generateRecoveryCodes(8);
      const expiresAtMs = Math.min(new Date(challengeRow.expires_at).getTime(), Date.now() + 5 * 60 * 1000);

      if (effectiveMode === 'recovery_codes') {
        const upd = db.prepare(
          'UPDATE users SET mfa_backup_codes = ?, mfa_enabled = 1 WHERE id = ? AND COALESCE(mfa_enrolled, 0) = 0 AND COALESCE(last_totp_step, 0) = 0'
        ).bind(JSON.stringify(hashedCodes), user.id).run();
        if (!upd.changes) {
          db.exec('COMMIT;');
          return {
            success: false,
            status: 403,
            error: 'MFA is already enrolled for this identity. Enter a recovery code, your 6-digit TOTP code, or contact an Administrator to reset MFA.'
          };
        }

        const result = {
          success: true as const,
          mode: 'recovery_codes' as const,
          username: user.username,
          backupCodes: plaintextCodes,
          issuer: 'ServerlessSecOps'
        };
        this.pendingEnrollmentCache.set(cacheKey, { userId: user.id, expiresAtMs, result });
        db.exec('COMMIT;');

        auditRepository.record({
          username: user.username,
          requested_function: '/api/auth/mfa/enroll-challenge',
          calculated_risk: user.base_risk_score,
          status: 'ALLOWED',
          reason: `[RECOVERY ENROLLMENT ISSUED] Issued 8 single-use hashed recovery codes for laptop-only MFA setup (${user.username}). Pending confirmation.`,
          verification_latency_ms: 0.9,
          event_type: 'RECOVERY_CODE_ENROLLMENT_STARTED'
        });

        return result;
      }

      const secret = user.mfa_secret && user.mfa_secret.trim().length >= 16
        ? normalizeBase32Secret(user.mfa_secret)
        : generateTotpSecret(20);

      const updAuth = db.prepare(
        'UPDATE users SET mfa_secret = ?, mfa_backup_codes = ?, mfa_enabled = 1 WHERE id = ? AND COALESCE(mfa_enrolled, 0) = 0 AND COALESCE(last_totp_step, 0) = 0'
      ).bind(secret, JSON.stringify(hashedCodes), user.id).run();
      if (!updAuth.changes) {
        db.exec('COMMIT;');
        return {
          success: false,
          status: 403,
          error: 'MFA is already enrolled for this identity. Enter a recovery code, your 6-digit TOTP code, or contact an Administrator to reset MFA.'
        };
      }

      const provisioningUri = `otpauth://totp/ServerlessSecOps:${encodeURIComponent(user.username)}?secret=${secret}&issuer=ServerlessSecOps&algorithm=SHA1&digits=6&period=30`;
      const result = {
        success: true as const,
        mode: 'authenticator' as const,
        username: user.username,
        secret,
        provisioningUri,
        backupCodes: plaintextCodes,
        issuer: 'ServerlessSecOps'
      };
      this.pendingEnrollmentCache.set(cacheKey, { userId: user.id, expiresAtMs, result });
      db.exec('COMMIT;');

      auditRepository.record({
        username: user.username,
        requested_function: '/api/auth/mfa/enroll-challenge',
        calculated_risk: user.base_risk_score,
        status: 'ALLOWED',
        reason: `[FIRST-TIME MFA PAIRING] Issued one-time Authenticator QR & recovery codes for unenrolled identity ${user.username}.`,
        verification_latency_ms: 0.9,
        event_type: 'MFA_PAIRING_ISSUED'
      });

      return result;
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  /**
   * Deprecated legacy endpoint: never emits plaintext TOTP codes or recovery codes over API.
   * Individual single-use Email OTPs are dispatched server-side exclusively via /api/auth/mfa/email/send.
   */
  public prepareGmailDispatch(_params: {
    mfaChallengeId: string;
    username?: string;
    includeRecoveryCodes?: boolean;
    forceRefreshRecoveryCodes?: boolean;
  }): {
    success: boolean;
    status: number;
    error: string;
  } {
    return {
      success: false,
      status: 410,
      error:
        'Deprecated security policy: plaintext TOTP secrets and recovery codes are never emitted via API or email. Use POST /api/auth/mfa/email/send to dispatch a single-use Email OTP to your verified & approved authentication email.'
    };
  }

  public recordGmailDispatchAudit(params: {
    mfaChallengeId?: string;
    authenticatedUsername?: string;
    recipientEmail: string;
    deliveryStatus: 'SENT' | 'FAILED';
    deliveryMode: string;
    gmailMessageId?: string;
    errorDetail?: string;
  }): { success: boolean; status: number; errorCode: string; error: string } {
    let targetUsername = params.authenticatedUsername || '';

    if (!targetUsername && params.mfaChallengeId) {
      const cid = params.mfaChallengeId.trim();
      const challengeRow = db.prepare(
        'SELECT user_id FROM mfa_challenges WHERE id = ? OR challenge_token = ? LIMIT 1'
      ).bind(cid, cid).first<any>();
      if (challengeRow?.user_id) {
        const user = userRepository.findById(challengeRow.user_id);
        if (user) targetUsername = user.username;
      }
    }

    const auditActor = targetUsername || 'anonymous';
    auditRepository.record({
      username: auditActor,
      requested_function: '/api/auth/mfa/gmail-dispatch-audit',
      calculated_risk: 85,
      status: 'BLOCKED',
      reason: `[CLIENT AUDIT FORGERY BLOCKED] Rejected client-submitted email delivery audit claim (status=${params.deliveryStatus}${params.gmailMessageId ? `, claimedMsgId=${params.gmailMessageId}` : ''}). Only authoritative server-side dispatchers record delivery state.`,
      verification_latency_ms: 0.5,
      event_type: 'CLIENT_AUDIT_FORGERY_BLOCKED'
    });

    return {
      success: false,
      status: 410,
      errorCode: 'AUTHORITATIVE_SERVER_AUDIT_ONLY',
      error:
        'Client-manufactured email delivery audits are disabled. Authoritative email delivery telemetry is recorded exclusively by server-side dispatch endpoints.'
    };
  }

  public resetMfaEnrollment(targetUsernameOrId: string, adminUsername: string) {
    const user = userRepository.findByUsername(targetUsernameOrId) || userRepository.findById(targetUsernameOrId);
    if (!user) return null;
    const newSecret = generateTotpSecret(20);
    const { hashedCodes } = generateRecoveryCodes(8);

    // Revoke all existing sessions and consume pending MFA challenges on reset
    sessionRepository.revoke({
      username: user.username,
      revokedBy: adminUsername,
      reason: 'MFA enrollment reset by Administrator'
    });
    const nowIso = new Date().toISOString();
    db.prepare('UPDATE mfa_challenges SET consumed = 1 WHERE user_id = ? AND consumed = 0')
      .bind(user.id)
      .run();
    db.prepare('UPDATE email_mfa_challenges SET consumed = 1, consumed_at = ? WHERE user_id = ? AND consumed = 0')
      .bind(nowIso, user.id)
      .run();

    const updated = userRepository.update(user.id, {
      mfa_secret: newSecret,
      mfa_backup_codes: hashedCodes,
      mfa_enabled: true,
      mfa_enrolled: false,
      totp_enrolled: false,
      last_totp_step: 0
    });

    auditRepository.record({
      username: adminUsername,
      requested_function: `/api/system/users/${user.username}/mfa-reset`,
      calculated_risk: 15,
      status: 'ALLOWED',
      reason: `[ADMIN MFA RESET] MFA enrollment & recovery codes reset for ${user.username} by ${adminUsername} at ${new Date().toISOString()}; existing sessions revoked. Outcome: RESET_COMPLETED.`,
      verification_latency_ms: 1.0,
      event_type: 'MFA_ENROLLMENT_RESET'
    });

    return updated;
  }

  public logout(token: string, username: string) {
    sessionRepository.revoke({
      token,
      username,
      revokedBy: username,
      reason: 'User voluntary session termination'
    });
  }

  public revokeUserSession(targetUsername: string, revokedBy: string, reason?: string) {
    return sessionRepository.revoke({
      username: targetUsername,
      revokedBy,
      reason: reason || 'Terminated by Administrator via SecOps Console'
    });
  }

  public changePassword(userId: string, oldPlaintext: string, newPlaintext: string): boolean {
    const user = userRepository.findById(userId);
    if (!user) return false;
    if (!verifyPassword(oldPlaintext, user.password_salt, user.password_hash)) {
      return false;
    }

    userRepository.updatePassword(userId, newPlaintext);

    // Invalidate existing sessions on password change
    sessionRepository.revoke({
      username: user.username,
      revokedBy: user.username,
      reason: 'Password change invalidation'
    });

    auditRepository.record({
      username: user.username,
      requested_function: '/api/v1/auth/change-password',
      calculated_risk: 10,
      status: 'ALLOWED',
      reason: `Password updated successfully for ${user.username}. Existing sessions revoked in D1.`,
      verification_latency_ms: 1.5,
      event_type: 'PASSWORD_CHANGED'
    });

    return true;
  }
}

export const authService = new AuthService();
