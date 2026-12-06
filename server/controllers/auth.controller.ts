import { Request, Response } from 'express';
import { authService } from '../services/auth.service.ts';
import { emailAuthService } from '../services/emailAuth.service.ts';
import {
  getEmailProviderStatus,
  getLiveEmailProviderStatus,
  normalizeAndValidateEmail,
  runSmtpConnectivityTest as executeSmtpConnectivityTest
} from '../services/emailDelivery.service.ts';
import { userRepository } from '../repositories/user.repository.ts';
import { validateUsername, validatePassword, validateTotpCode } from '../validators/auth.validator.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import { verifyJwt } from '../utils/crypto.ts';
import { policyRepository } from '../repositories/policy.repository.ts';

function getAppOrigin(req: Request): string {
  const origin = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
  if (origin) return origin.replace(/\/+$/, '');
  const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
  const host = (req.headers['x-forwarded-host'] as string) || req.get('host') || 'localhost:3000';
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function extractTransientGmailToken(req: Request): string | undefined {
  const raw = req.headers['x-gmail-access-token'];
  if (typeof raw === 'string' && raw.trim().length >= 16) return raw.trim();
  return undefined;
}

export const authController = {
  async login(req: Request, res: Response) {
    const { username, password } = req.body;

    const usernameCheck = validateUsername(username);
    if (!usernameCheck.valid) {
      return res.status(400).json({
        type: 'https://serverless-securityverification.ai.studio/errors/INVALID_USERNAME',
        title: 'Validation Error',
        status: 400,
        detail: usernameCheck.error,
        instance: req.originalUrl,
        errorCode: 'INVALID_USERNAME'
      });
    }

    const passwordCheck = validatePassword(password);
    if (!passwordCheck.valid) {
      return res.status(400).json({
        type: 'https://serverless-securityverification.ai.studio/errors/INVALID_PASSWORD',
        title: 'Validation Error',
        status: 400,
        detail: passwordCheck.error,
        instance: req.originalUrl,
        errorCode: 'INVALID_PASSWORD'
      });
    }

    const ipAddress = req.ip || req.socket.remoteAddress || '127.0.0.1';
    const userAgent = req.headers['user-agent'] as string;

    const result = await authService.login({
      username,
      password,
      ipAddress,
      userAgent
    });

    if (result.status === 'REJECTED') {
      return res.status(401).json({
        success: false,
        error: result.error || 'Invalid credentials or unapproved account.',
        detail: result.error || 'Invalid credentials or unapproved account.',
        type: 'https://serverless-securityverification.ai.studio/errors/INVALID_CREDENTIALS',
        title: 'Unauthorized',
        status: 401,
        instance: req.originalUrl,
        errorCode: 'INVALID_CREDENTIALS',
        remainingAttempts: result.remainingAttempts
      });
    }

    if (result.status === 'PENDING_APPROVAL') {
      return res.status(403).json({
        success: false,
        pendingApproval: true,
        error: result.error || 'Zero-Trust Gate: Account pending Administrator verification and clearance.',
        detail: result.error,
        type: 'https://serverless-securityverification.ai.studio/errors/ACCOUNT_PENDING_APPROVAL',
        title: 'Pending Clearance',
        status: 403,
        instance: req.originalUrl,
        errorCode: 'ACCOUNT_PENDING_APPROVAL',
        user: result.user
      });
    }

    if (result.status === 'SUSPENDED') {
      return res.status(403).json({
        success: false,
        suspended: true,
        error: result.error || 'Account suspended by SecOps Security Policy.',
        detail: result.error,
        type: 'https://serverless-securityverification.ai.studio/errors/ACCOUNT_SUSPENDED',
        title: 'Account Suspended',
        status: 403,
        instance: req.originalUrl,
        errorCode: 'ACCOUNT_SUSPENDED'
      });
    }

    if (result.status === 'MFA_REQUIRED') {
      const nowMs = Date.now();
      return res.json({
        success: true,
        mfaRequired: true,
        enrollmentRequired: Boolean(result.enrollmentRequired),
        mfaSessionId: result.mfaChallengeId,
        mfaChallengeId: result.mfaChallengeId,
        username: result.user?.username,
        role: result.user?.role,
        phoneMasked: result.phoneMasked,
        emailMasked: result.emailMasked || null,
        emailMfaAvailable: Boolean(result.emailMfaAvailable),
        ...(result.emailMfaUnavailableReason ? { emailMfaUnavailableReason: result.emailMfaUnavailableReason } : {}),
        authEmailApprovalExpiresAt: result.authEmailApprovalExpiresAt || null,
        authEmailMonthlyExpired: Boolean(result.authEmailMonthlyExpired),
        totpAvailable: Boolean(result.totpAvailable),
        totpEnrolled: Boolean(result.totpEnrolled),
        ...(result.adminSecretConfigured !== undefined ? { adminSecretConfigured: Boolean(result.adminSecretConfigured) } : {}),
        providerStatus: result.providerStatus,
        methods: result.methods || ['authenticator', 'backup_code'],
        preferredMethod: result.preferredMethod || 'backup_code',
        recoveryCodesRemaining: result.recoveryCodesRemaining ?? 0,
        recoveryCodesExpiresAt: result.recoveryCodesExpiresAt || null,
        attemptsLeft: result.attemptsLeft,
        serverTime: nowMs,
        stepSeconds: 30,
        user: result.user,
        message: result.emailMfaAvailable
          ? 'Password verified. Choose Email Verification (click OK to send your code), Authenticator App, or Recovery Code.'
          : result.enrollmentRequired
          ? 'Password verified. First-time MFA setup required — pair an Authenticator app or confirm a single-use recovery code.'
          : 'Password verified. Enter a 6-digit Authenticator TOTP code or single-use recovery code.'
      });
    }

    return res.json({
      success: true,
      token: result.token,
      user: result.user,
      expiresInSeconds: 3600
    });
  },

  async verifyMfa(req: Request, res: Response) {
    const { mfaSessionId, mfaChallengeId, code, method, username } = req.body;
    const challengeId = (mfaChallengeId || mfaSessionId || '').trim();

    if (!challengeId) {
      return res.status(400).json({ success: false, error: 'Missing mfaChallengeId.' });
    }

    if (method === 'admin_secret') {
      if (typeof code !== 'string' || !code.trim()) {
        return res.status(400).json({ success: false, error: 'Administrator secret code is required.' });
      }
    } else {
      const codeCheck = validateTotpCode(code);
      if (!codeCheck.valid) {
        return res.status(400).json({ success: false, error: codeCheck.error });
      }
    }

    const ipAddress = req.ip || req.socket.remoteAddress || '127.0.0.1';
    const userAgent = req.headers['user-agent'] as string;

    const result = await authService.verifyMfa({
      mfaChallengeId: challengeId,
      code,
      method,
      username,
      ipAddress,
      userAgent
    });

    if (!result.success) {
      return res.status(result.statusCode || 401).json({
        success: false,
        ...(result.errorCode ? { errorCode: result.errorCode } : {}),
        error: result.error,
        attemptsLeft: result.attemptsLeft
      });
    }

    return res.json({
      success: true,
      token: result.token,
      user: result.user,
      mfaMethod: result.mfaMethod,
      recoveryCodesRemaining: result.recoveryCodesRemaining,
      message: 'MFA verified successfully. High-assurance Zero-Trust token issued.'
    });
  },

  async setupMfa(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    try {
      const mfaData = authService.setupMfa(req.user.id);
      return res.json({
        success: true,
        secret: mfaData.secret,
        provisioningUri: mfaData.uri,
        backupCodes: mfaData.backupCodes,
        message: 'Scan the TOTP URI in an authenticator app and store your backup recovery codes securely.'
      });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to setup MFA' });
    }
  },

  async enrollChallenge(req: Request, res: Response) {
    const challengeId = (req.body?.mfaChallengeId || req.body?.mfaSessionId || '').trim();
    const rawMode = req.body?.mode;
    const mode =
      rawMode === 'recovery_codes'
        ? 'recovery_codes'
        : rawMode === 'authenticator'
        ? 'authenticator'
        : undefined;

    const forceRefresh = Boolean(req.body?.forceRefresh);
    const out = authService.getChallengeEnrollment(challengeId, mode, forceRefresh);
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      mode: out.mode,
      username: out.username,
      ...(out.secret ? { secret: out.secret } : {}),
      ...(out.provisioningUri ? { provisioningUri: out.provisioningUri } : {}),
      backupCodes: out.backupCodes,
      issuer: out.issuer || 'ServerlessSecOps'
    });
  },

  async prepareGmailDispatch(req: Request, res: Response) {
    const challengeId = String(req.body?.mfaChallengeId || req.body?.mfaSessionId || '').trim();
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : undefined;
    const includeRecoveryCodes = req.body?.includeRecoveryCodes !== false;
    const forceRefreshRecoveryCodes = Boolean(req.body?.forceRefreshRecoveryCodes);

    const out = authService.prepareGmailDispatch({
      mfaChallengeId: challengeId,
      username,
      includeRecoveryCodes,
      forceRefreshRecoveryCodes
    });

    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }

    return res.json(out);
  },

  async gmailDispatchAudit(req: Request, res: Response) {
    let authenticatedUsername = req.user?.username;
    if (!authenticatedUsername) {
      const authHeader = req.headers['authorization'];
      if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
        const verified = verifyJwt(authHeader.slice(7).trim());
        if (verified.valid && verified.claims?.username) {
          authenticatedUsername = verified.claims.username;
        }
      }
    }

    const challengeId = typeof req.body?.mfaChallengeId === 'string' ? req.body.mfaChallengeId.trim() : undefined;
    const recipientEmail = typeof req.body?.recipientEmail === 'string' && req.body.recipientEmail.trim()
      ? req.body.recipientEmail.trim()
      : 'saidineshreddyp255@gmail.com';
    const deliveryStatus = req.body?.deliveryStatus === 'FAILED' ? 'FAILED' : 'SENT';
    const deliveryMode = typeof req.body?.deliveryMode === 'string' && req.body.deliveryMode.trim()
      ? req.body.deliveryMode.trim()
      : 'recovery_and_totp';
    const gmailMessageId = typeof req.body?.gmailMessageId === 'string' ? req.body.gmailMessageId.trim() : undefined;
    const errorDetail = typeof req.body?.errorDetail === 'string' ? req.body.errorDetail.trim().slice(0, 180) : undefined;

    const out = authService.recordGmailDispatchAudit({
      mfaChallengeId: challengeId,
      authenticatedUsername,
      recipientEmail,
      deliveryStatus,
      deliveryMode,
      gmailMessageId,
      errorDetail
    });

    if (!out.success) {
      return res.status(out.status || 410).json({
        success: false,
        errorCode: out.errorCode || 'AUTHORITATIVE_SERVER_AUDIT_ONLY',
        error: out.error
      });
    }

    return res.status(410).json({
      success: false,
      errorCode: 'AUTHORITATIVE_SERVER_AUDIT_ONLY',
      error: 'Client-manufactured email delivery audits are disabled.'
    });
  },

  async sendEmailMfaOtp(req: Request, res: Response) {
    const challengeId = String(req.body?.mfaChallengeId || req.body?.mfaSessionId || '').trim();
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : undefined;
    const idempotencyKey = typeof req.body?.idempotencyKey === 'string' ? req.body.idempotencyKey.trim() : undefined;
    const transientGmailAccessToken = extractTransientGmailToken(req);

    const out = await emailAuthService.sendLoginEmailOtp({
      mfaChallengeId: challengeId,
      username,
      idempotencyKey,
      transientGmailAccessToken
    });

    if (!out.success) {
      return res.status(out.status || 400).json({
        success: false,
        deliveryStatus: out.deliveryStatus,
        error: out.error,
        provider: out.provider,
        providerErrorCode: out.providerErrorCode,
        maskedEmail: out.maskedEmail,
        retryAfterSeconds: out.retryAfterSeconds,
        deliveryLifecycleState: out.deliveryLifecycleState
      });
    }

    return res.json({
      success: true,
      deliveryStatus: out.deliveryStatus,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      maskedEmail: out.maskedEmail,
      expiresInSeconds: out.expiresInSeconds,
      cooldownSeconds: out.cooldownSeconds ?? 30,
      idempotentReplay: Boolean(out.idempotentReplay),
      deliveryLifecycleState: out.deliveryLifecycleState,
      message: `Single-use 6-digit verification code accepted for delivery to ${out.maskedEmail}.`
    });
  },

  async verifyEmailOwnership(req: Request, res: Response) {
    const token = String(req.body?.token || req.query?.token || '').trim();
    const out = emailAuthService.verifyOwnershipToken(token);
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      requestType: out.requestType,
      username: out.username,
      maskedEmail: out.maskedEmail,
      requiresAdminApproval: out.requiresAdminApproval,
      message: out.requiresAdminApproval
        ? `Ownership verified for ${out.maskedEmail}. An Administrator must now approve your email before Email MFA is enabled.`
        : `Administrator email ownership verified for ${out.maskedEmail}. Email MFA is now active.`
    });
  },

  async getMyEmailStatus(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const status = await emailAuthService.getUserEmailStatusLive(req.user.id);
    if (!status) return res.status(404).json({ success: false, error: 'User identity not found.' });
    return res.json({ success: true, ...status });
  },

  async requestEmailChange(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const rawEmail = String(req.body?.email || req.body?.authEmail || req.body?.authenticationEmail || '').trim();
    if (!rawEmail) {
      return res.status(400).json({ success: false, error: 'New authentication email address is required.' });
    }

    const out = await emailAuthService.submitEmailAssociationRequest({
      userId: req.user.id,
      username: req.user.username,
      rawEmail,
      requestType: 'CHANGE',
      appOrigin: getAppOrigin(req),
      transientGmailAccessToken: extractTransientGmailToken(req)
    });

    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }

    return res.json({
      success: true,
      request: out.request,
      verificationEmailSent: out.verificationEmailSent,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      deliveryError: out.deliveryError,
      message: out.verificationEmailSent
        ? 'Email change requested. Verify ownership via the link sent to your new email, then await Administrator approval.'
        : 'Email change request recorded, but verification email could not be dispatched yet. Check email provider configuration and resend.'
    });
  },

  async resendEmailVerification(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const requestId = typeof req.body?.requestId === 'string' ? req.body.requestId.trim() : undefined;
    const out = await emailAuthService.resendUserOwnershipVerification({
      userId: req.user.id,
      requestId,
      appOrigin: getAppOrigin(req),
      transientGmailAccessToken: extractTransientGmailToken(req)
    });

    if (!out.success) {
      return res.status(out.status || 400).json({
        success: false,
        error: out.error,
        provider: out.provider,
        providerErrorCode: out.providerErrorCode
      });
    }

    return res.json({
      success: true,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      maskedEmail: out.maskedEmail,
      message: `Ownership verification link resent to ${out.maskedEmail}.`
    });
  },

  async requestMonthlyEmailRenewal(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 240) : undefined;
    const out = emailAuthService.requestMonthlyEmailRenewal({
      userId: req.user.id,
      reason
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      request: out.request,
      message: 'Monthly email MFA renewal request submitted to SecOps Administrator.'
    });
  },

  async getEmailProviderStatus(req: Request, res: Response) {
    return res.json({
      success: true,
      providerStatus: await getLiveEmailProviderStatus(getAppOrigin(req))
    });
  },

  async startTotpEnrollment(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const currentPassword = String(req.body?.currentPassword || req.body?.password || '');
    const out = emailAuthService.startTotpEnrollment({
      userId: req.user.id,
      currentPassword
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      enrollmentId: out.enrollmentId,
      secret: out.secret,
      provisioningUri: out.provisioningUri,
      issuer: out.issuer,
      expiresInSeconds: out.expiresInSeconds
    });
  },

  async confirmTotpEnrollment(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const enrollmentId = String(req.body?.enrollmentId || '').trim();
    const code = String(req.body?.code || '').trim();
    if (!enrollmentId) {
      return res.status(400).json({ success: false, error: 'enrollmentId is required.' });
    }
    const out = emailAuthService.confirmTotpEnrollment({
      userId: req.user.id,
      enrollmentId,
      code
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      user: out.user,
      message: 'Authenticator app confirmed and enabled for your account.'
    });
  },

  async importTotpSecret(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const currentPassword = String(req.body?.currentPassword || req.body?.password || '');
    const secret = String(req.body?.secret || '').trim();
    const code = String(req.body?.code || '').trim();
    if (!secret) {
      return res.status(400).json({ success: false, error: 'TOTP secret key is required.' });
    }
    const out = emailAuthService.importTotpSecret({
      userId: req.user.id,
      currentPassword,
      secret,
      code
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      user: out.user,
      message: 'Authenticator TOTP secret imported and activated for your account.'
    });
  },

  async removeTotpFactor(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const currentPassword = String(req.body?.currentPassword || req.body?.password || '');
    const out = emailAuthService.removeTotpFactor({
      userId: req.user.id,
      currentPassword
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      user: out.user,
      message: 'Authenticator TOTP factor removed. You may re-enroll anytime with password reauthentication.'
    });
  },

  async regenerateRecoveryCodes(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const currentPassword = String(req.body?.currentPassword || req.body?.password || '');
    const out = emailAuthService.regenerateRecoveryCodesWithPassword({
      userId: req.user.id,
      currentPassword
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      recoveryCodes: out.plaintextCodes,
      codesCount: out.codesCount ?? 7,
      expiresAt: out.expiresAt,
      expiresInHours: out.expiresInHours ?? 24,
      expiresInSeconds: out.expiresInSeconds ?? 86400,
      message: 'Generated 7 new single-use recovery codes (valid for 24 hours). Store them offline — they will never be shown again or emailed.'
    });
  },

  async notifyAdminRecovery(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ success: false, error: 'Unauthorized' });
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const out = await emailAuthService.notifyAdminRecoveryAccess({
      userId: req.user.id,
      reason,
      transientGmailAccessToken: extractTransientGmailToken(req)
    });
    if (!out.success) {
      return res.status(out.status || 400).json({
        success: false,
        deliveryStatus: out.deliveryStatus,
        error: out.error,
        provider: out.provider,
        providerErrorCode: out.providerErrorCode,
        adminEmailMasked: out.adminEmailMasked,
        retryAfterSeconds: out.retryAfterSeconds
      });
    }
    return res.json({
      success: true,
      deliveryStatus: out.deliveryStatus,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      adminEmailMasked: out.adminEmailMasked,
      remainingCodes: out.remainingCodes,
      expiresAt: out.expiresAt,
      message: `Recovery status notification sent to Administrator (${out.adminEmailMasked}).`
    });
  },

  async register(req: Request, res: Response) {
    const { username, password, role, department, requestJustification } = req.body;
    const rawAuthEmail =
      typeof req.body?.authEmail === 'string'
        ? req.body.authEmail.trim()
        : typeof req.body?.authenticationEmail === 'string'
        ? req.body.authenticationEmail.trim()
        : '';

    const userCheck = validateUsername(username);
    if (!userCheck.valid) {
      return res.status(400).json({ error: userCheck.error });
    }

    const passCheck = validatePassword(password);
    if (!passCheck.valid) {
      return res.status(400).json({ error: passCheck.error });
    }

    const requestedRole = typeof role === 'string' ? role.trim() : 'Developer';
    const privilegedRoles = ['Admin', 'Administrator', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor'];
    if (privilegedRoles.some((r) => r.toLowerCase() === requestedRole.toLowerCase())) {
      return res.status(403).json({
        error: 'Zero-Trust Policy Violation: Self-registration is restricted to Developer, Guest, or Viewer roles. Elevated administrative roles require SecOps Administrator provisioning.'
      });
    }

    const assignedRole = requestedRole === 'Guest' || requestedRole === 'Viewer' ? requestedRole : 'Developer';

    const existing = userRepository.findByUsername(username);
    if (existing) {
      return res.status(409).json({ error: `Identity [${username}] already exists in database.` });
    }

    let normalizedAuthEmail: string | null = null;
    if (rawAuthEmail) {
      const emailCheck = normalizeAndValidateEmail(rawAuthEmail);
      if (!emailCheck.valid || !emailCheck.normalized) {
        return res.status(400).json({ error: emailCheck.error || 'Invalid Authentication Email address.' });
      }
      normalizedAuthEmail = emailCheck.normalized;

      const avail = emailAuthService.checkEmailAvailability(normalizedAuthEmail, '__new_user__');
      if (!avail.available) {
        return res.status(avail.status || 409).json({ error: avail.error });
      }
    }

    const policy = policyRepository.getPolicy();
    const initialStatus = policy.requireAdminApprovalForNewLogins ? 'PENDING_APPROVAL' : 'APPROVED';

    const { user, mfaEnrollment } = userRepository.createWithEnrollment({
      username,
      password,
      role: assignedRole,
      department: department || 'General Engineering',
      status: initialStatus,
      request_justification: requestJustification || 'Self-service registration'
    });

    auditRepository.record({
      username: user.username,
      requested_function: '/api/v1/auth/register',
      calculated_risk: user.base_risk_score,
      status: 'ALLOWED',
      reason: `[USER REGISTERED] Principal [${user.username}] registered with role [${assignedRole}] and status [${initialStatus}].`,
      verification_latency_ms: 0.9,
      event_type: 'USER_REGISTERED'
    });

    let emailAssociation: any = null;
    if (normalizedAuthEmail) {
      const assocOut = await emailAuthService.submitEmailAssociationRequest({
        userId: user.id,
        username: user.username,
        rawEmail: normalizedAuthEmail,
        requestType: 'INITIAL',
        appOrigin: getAppOrigin(req),
        transientGmailAccessToken: extractTransientGmailToken(req)
      });
      emailAssociation = {
        requested: true,
        approvalStatus: assocOut.request?.approval_status || 'PENDING',
        ownershipVerified: false,
        verificationEmailSent: Boolean(assocOut.verificationEmailSent),
        provider: assocOut.provider,
        providerMessageId: assocOut.providerMessageId,
        ...(assocOut.deliveryError ? { deliveryError: assocOut.deliveryError } : {})
      };
    }

    return res.json({
      success: true,
      pendingApproval: initialStatus === 'PENDING_APPROVAL',
      status: initialStatus,
      user: userRepository.sanitize(user),
      mfaEnrollment,
      ...(emailAssociation ? { emailAssociation } : {}),
      message: initialStatus === 'PENDING_APPROVAL'
        ? `Account [${user.username}] registered and queued at Zero-Trust Gate awaiting Administrator approval.${normalizedAuthEmail ? ' Check your authentication email for the ownership verification link.' : ''}`
        : `Account [${user.username}] registered successfully!${normalizedAuthEmail ? ' Verify your authentication email ownership link and await Admin email approval to enable Email MFA.' : ''}`
    });
  },

  async logout(req: Request, res: Response) {
    const token = req.headers['authorization']?.split(' ')[1] || '';
    const username = req.user?.username || 'anonymous';
    authService.logout(token, username);
    return res.json({ success: true, message: 'Successfully logged out and session revoked.' });
  },

  async revokeSession(req: Request, res: Response) {
    if (!req.user) {
      return res.status(401).json({
        type: 'https://serverless-securityverification.ai.studio/errors/UNAUTHORIZED',
        title: 'Unauthorized',
        status: 401,
        detail: 'Authentication required for session revocation.',
        instance: req.originalUrl,
        errorCode: 'UNAUTHORIZED'
      });
    }

    const { username, token: targetToken, reason } = req.body;
    if (!username && !targetToken) {
      return res.status(400).json({
        type: 'https://serverless-securityverification.ai.studio/errors/INVALID_REQUEST',
        title: 'Bad Request',
        status: 400,
        detail: 'Target username or token is required for session revocation.',
        instance: req.originalUrl,
        errorCode: 'INVALID_REQUEST'
      });
    }

    const caller = req.user;
    const isSelfRevocation = username && username.toLowerCase() === caller.username.toLowerCase();
    const isAdmin = caller.role === 'Admin' || caller.role === 'Super Administrator' || caller.role === 'Security Administrator';

    // Prevent unauthorized users from revoking other users' sessions
    if (!isSelfRevocation && !isAdmin) {
      auditRepository.record({
        username: caller.username,
        requested_function: req.originalUrl,
        calculated_risk: 90,
        status: 'BLOCKED',
        reason: `[UNAUTHORIZED REVOCATION ATTEMPT] User [${caller.username}] attempted to revoke session for [${username}].`,
        verification_latency_ms: 0.8,
        event_type: 'UNAUTHORIZED_REVOCATION'
      });
      return res.status(403).json({
        type: 'https://serverless-securityverification.ai.studio/errors/FORBIDDEN',
        title: 'Forbidden',
        status: 403,
        detail: 'Insufficient clearance. Only Administrators may revoke other users sessions.',
        instance: req.originalUrl,
        errorCode: 'FORBIDDEN'
      });
    }

    // Verify target existence
    if (username) {
      const targetUser = userRepository.findByUsername(username);
      if (!targetUser) {
        return res.status(404).json({
          type: 'https://serverless-securityverification.ai.studio/errors/NOT_FOUND',
          title: 'Not Found',
          status: 404,
          detail: `Target principal [${username}] not found in database.`,
          instance: req.originalUrl,
          errorCode: 'USER_NOT_FOUND'
        });
      }
    }

    const result = authService.revokeUserSession(
      username || targetToken,
      caller.username,
      reason || (isSelfRevocation ? 'Self session termination' : 'Administrative session revocation')
    );

    auditRepository.record({
      username: caller.username,
      requested_function: req.originalUrl,
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `[SESSION REVOKED] ${isSelfRevocation ? 'Self-revocation' : 'Administrator [' + caller.username + ']'} terminated active session for [${username || targetToken}].`,
      verification_latency_ms: 1.1,
      event_type: 'SESSION_REVOCATION_EXECUTED'
    });

    return res.json({
      success: true,
      revoked: true,
      target: username || targetToken,
      revokedBy: caller.username,
      revokedCount: result.revokedCount,
      message: `Active session for principal [${username || targetToken}] successfully terminated in real-time D1 registry.`
    });
  },

  async changePassword(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    const { oldPassword, newPassword } = req.body;

    const passCheck = validatePassword(newPassword);
    if (!passCheck.valid) {
      return res.status(400).json({ error: passCheck.error });
    }

    const ok = authService.changePassword(req.user.id, oldPassword, newPassword);
    if (!ok) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }

    return res.json({
      success: true,
      message: 'Password changed successfully. Existing sessions have been revoked. Please sign in again.'
    });
  },

  async getMe(req: Request, res: Response) {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    const sanitized = userRepository.sanitize(req.user);
    return res.json({
      success: true,
      user: {
        ...sanitized,
        auth_email: req.user.auth_email || null
      },
      session: req.session ? {
        id: req.session.id,
        created_at: req.session.created_at,
        expires_at: req.session.expires_at,
        status: req.session.status
      } : undefined
    });
  },

  async runSmtpConnectivityTest(req: Request, res: Response) {
    if (!req.user) {
      return res.status(401).json({ success: false, error: 'Authentication required.' });
    }
    const out = await executeSmtpConnectivityTest({
      userId: req.user.id,
      username: req.user.username,
      role: req.user.role,
      appOrigin: getAppOrigin(req),
      transientGmailAccessToken: extractTransientGmailToken(req)
    });
    return res.status(out.status || (out.success ? 200 : 503)).json(out);
  }
};
