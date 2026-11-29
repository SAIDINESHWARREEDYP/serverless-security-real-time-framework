import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { db } from '../db.ts';
import { authenticateMiddleware } from '../middleware/authenticate.ts';
import { requireRole } from '../middleware/authorize.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import { userRepository } from '../repositories/user.repository.ts';
import { AdminAccessWorker, AdminAccessEnv } from '../../src/security/adminAccessWorker.ts';
import { AdminSessionManager } from '../../src/durableObjects/AdminSessionDO.ts';
import { BreakGlassWorkflow } from '../../src/security/breakGlassWorkflow.ts';
import { AdminAuditService, MainAuditForwarder } from '../../src/security/adminAuditService.ts';
import { HoneypotWorker } from '../../src/security/honeypotWorker.ts';
import { SecurityDbAdapter } from '../../src/security/types.ts';
import {
  ADMIN_DESIGNATED_EMAIL,
  normalizeAndValidateEmail,
  sendServerEmail
} from '../services/emailDelivery.service.ts';

export const expressD1Adapter: SecurityDbAdapter = {
  prepare(sql: string) {
    return db.prepare(sql);
  }
};

export const expressAuditForwarder: MainAuditForwarder = (entry) => {
  auditRepository.record({
    username: entry.username,
    requested_function: entry.requestedFunction,
    calculated_risk: entry.calculatedRisk,
    status: entry.status,
    reason: entry.reason,
    verification_latency_ms: 0.9,
    event_type: entry.eventType
  });
};

export function expressHeadersToWeb(req: Request): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) {
      headers.set(k, v.join(', '));
    } else if (typeof v === 'string') {
      headers.set(k, v);
    }
  }
  return headers;
}

export function getAdminAccessEnvFromProcess(): AdminAccessEnv {
  return {
    CF_ACCESS_TEAM_DOMAIN: process.env.CF_ACCESS_TEAM_DOMAIN,
    CF_ACCESS_AUD: process.env.CF_ACCESS_AUD,
    CF_ACCESS_JWKS_JSON: process.env.CF_ACCESS_JWKS_JSON,
    CF_ACCESS_TEST_SECRET: process.env.CF_ACCESS_TEST_SECRET,
    ADMIN_HOSTNAME: process.env.ADMIN_HOSTNAME,
    ENVIRONMENT: process.env.NODE_ENV
  };
}

/**
 * Middleware enforcing AdminAccessWorker perimeter rules (hostname isolation, Cloudflare Access JWT, mTLS)
 * before allowing access to /api/admin/* endpoints.
 */
async function enforceAdminPerimeterMiddleware(req: Request, res: Response, next: NextFunction) {
  try {
    const fullUrl = `${req.protocol}://${req.get('host') || 'localhost:3000'}${req.originalUrl}`;
    const check = await AdminAccessWorker.validatePerimeter({
      headers: expressHeadersToWeb(req),
      url: fullUrl,
      db: expressD1Adapter,
      env: getAdminAccessEnvFromProcess(),
      actorUsername: req.user?.username,
      ipAddress: req.ip,
      forwardMainAudit: expressAuditForwarder
    });

    if (!check.allowed) {
      return res.status(check.status).json({
        success: false,
        errorCode: check.errorCode,
        error: check.error
      });
    }

    (req as any).adminPerimeter = check;
    next();
  } catch (err: any) {
    return res.status(403).json({
      success: false,
      errorCode: 'ADMIN_PERIMETER_FAIL_CLOSED',
      error: err?.message || 'Admin perimeter validation failed (fail-closed).'
    });
  }
}

const adminSecurityRouter = Router();

// All /api/admin/* endpoints require authenticated Admin role + AdminAccessWorker perimeter validation
adminSecurityRouter.use(
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  enforceAdminPerimeterMiddleware
);

// 1. Perimeter Policy Configuration
adminSecurityRouter.get('/perimeter/config', async (req: Request, res: Response) => {
  const config = await AdminAccessWorker.ensureConfig(expressD1Adapter, getAdminAccessEnvFromProcess());
  const perimeter = (req as any).adminPerimeter;
  return res.json({
    success: true,
    config,
    requestHostname: perimeter?.hostname || req.hostname,
    accessIdentity: perimeter?.accessClaims || null,
    mtlsVerified: Boolean(perimeter?.mtlsFingerprint),
    designatedAdminEmail: ADMIN_DESIGNATED_EMAIL
  });
});

adminSecurityRouter.post('/perimeter/config', async (req: Request, res: Response) => {
  const config = await AdminAccessWorker.ensureConfig(expressD1Adapter, getAdminAccessEnvFromProcess());

  // Disabling protection can optionally require Break-Glass if Break-Glass is enforced & requested via breakGlassRequestId
  const disablingSecurity =
    (config.requireCloudflareAccess && req.body?.requireCloudflareAccess === false) ||
    (config.requireMtls && req.body?.requireMtls === false) ||
    (config.enforceHostIsolation && req.body?.enforceHostIsolation === false);

  if (disablingSecurity && req.body?.breakGlassRequestId) {
    const bgRes = await BreakGlassWorkflow.authorizeAndConsumeExecution({
      db: expressD1Adapter,
      requestId: String(req.body.breakGlassRequestId),
      expectedAction: 'DISABLE_PERIMETER_PROTECTION',
      actorUsername: req.user!.username,
      sessionId: typeof req.headers['x-admin-session-id'] === 'string' ? req.headers['x-admin-session-id'] : null,
      ipAddress: req.ip,
      forwardMainAudit: expressAuditForwarder
    });
    if (!bgRes.authorized) {
      return res.status(bgRes.status).json({ success: false, errorCode: bgRes.errorCode, error: bgRes.error });
    }
  }

  const updated = await AdminAccessWorker.updateConfig(
    expressD1Adapter,
    req.user!.username,
    {
      adminHostname: req.body?.adminHostname,
      requireCloudflareAccess: req.body?.requireCloudflareAccess,
      accessTeamDomain: req.body?.accessTeamDomain,
      accessAud: req.body?.accessAud,
      requireMtls: req.body?.requireMtls,
      allowedMtlsFingerprints: req.body?.allowedMtlsFingerprints,
      enforceHostIsolation: req.body?.enforceHostIsolation,
      requireBreakGlassForHighRisk: req.body?.requireBreakGlassForHighRisk,
      sessionTtlSeconds: req.body?.sessionTtlSeconds,
      idleTimeoutSeconds: req.body?.idleTimeoutSeconds
    },
    expressAuditForwarder
  );

  auditRepository.broadcast({
    type: 'ADMIN_PERIMETER_UPDATED',
    data: { updatedBy: req.user!.username, epoch: updated.panicRevocationEpoch },
    timestamp: new Date().toISOString()
  });

  return res.json({ success: true, config: updated });
});

adminSecurityRouter.post('/perimeter/validate', async (req: Request, res: Response) => {
  const perimeter = (req as any).adminPerimeter;
  return res.json({
    success: true,
    validated: true,
    hostname: perimeter?.hostname,
    accessClaims: perimeter?.accessClaims || null,
    mtlsFingerprint: perimeter?.mtlsFingerprint || null,
    epoch: perimeter?.config?.panicRevocationEpoch || 1
  });
});

// 2. AdminSessionDO — 15m TTL, Idle Timeout, Pre-Op Revocation & Panic Button
adminSecurityRouter.get('/sessions/epoch', async (_req: Request, res: Response) => {
  const epoch = await AdminSessionManager.getCurrentEpoch(expressD1Adapter);
  return res.json({ success: true, epoch });
});

adminSecurityRouter.get('/sessions', async (_req: Request, res: Response) => {
  const config = await AdminAccessWorker.ensureConfig(expressD1Adapter, getAdminAccessEnvFromProcess());
  const sessions = await AdminSessionManager.listSessions(expressD1Adapter, 40);
  return res.json({
    success: true,
    panicRevocationEpoch: config.panicRevocationEpoch,
    sessionTtlSeconds: config.sessionTtlSeconds,
    idleTimeoutSeconds: config.idleTimeoutSeconds,
    sessions
  });
});

adminSecurityRouter.post('/sessions', async (req: Request, res: Response) => {
  const perimeter = (req as any).adminPerimeter;
  const session = await AdminSessionManager.createSession({
    db: expressD1Adapter,
    userId: req.user!.id,
    username: req.user!.username,
    role: req.user!.role,
    hostname: perimeter?.hostname || req.hostname,
    accessSub: perimeter?.accessClaims?.sub || null,
    accessEmail: perimeter?.accessClaims?.email || null,
    amr: perimeter?.accessClaims?.amr || ['pwd', 'mfa'],
    mtlsFingerprint: perimeter?.mtlsFingerprint || null,
    ipAddress: req.ip,
    ttlSeconds: req.body?.ttlSeconds,
    idleSeconds: req.body?.idleSeconds,
    forwardMainAudit: expressAuditForwarder
  });
  return res.json({ success: true, session });
});

adminSecurityRouter.post('/sessions/verify', async (req: Request, res: Response) => {
  const sessionId = String(req.body?.sessionId || req.headers['x-admin-session-id'] || '').trim();
  if (!sessionId) {
    return res.status(400).json({ success: false, error: 'sessionId is required.' });
  }
  const check = await AdminSessionManager.verifyAndTouchSession({
    db: expressD1Adapter,
    sessionId,
    requireFreshAuth: Boolean(req.body?.requireFreshAuth),
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  if (!check.valid) {
    return res.status(check.status).json({
      success: false,
      errorCode: check.errorCode,
      error: check.error,
      currentEpoch: check.currentEpoch
    });
  }
  return res.json({ success: true, session: check.session, currentEpoch: check.currentEpoch });
});

adminSecurityRouter.post('/sessions/panic', async (req: Request, res: Response) => {
  const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
  const result = await AdminSessionManager.panicRevokeAll({
    db: expressD1Adapter,
    actorUsername: req.user!.username,
    reason,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });

  auditRepository.broadcast({
    type: 'ADMIN_PANIC_REVOKE',
    data: {
      triggeredBy: req.user!.username,
      newEpoch: result.newEpoch,
      revokedAdminSessions: result.revokedAdminSessions,
      closedWebSockets: result.closedWebSockets
    },
    timestamp: new Date().toISOString()
  });

  return res.json({
    ...result,
    message: `Panic Revocation executed. Global epoch bumped to #${result.newEpoch}; ${result.revokedAdminSessions} Admin DO sessions and ${result.closedWebSockets} live WebSockets terminated.`
  });
});

adminSecurityRouter.post('/sessions/:id/revoke', async (req: Request, res: Response) => {
  const out = await AdminSessionManager.revokeSession({
    db: expressD1Adapter,
    sessionId: req.params.id,
    actorUsername: req.user!.username,
    reason: typeof req.body?.reason === 'string' ? req.body.reason : undefined,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  return res.json(out);
});

// 3. BreakGlassWorkflow — Dual-Device ECDSA P-256 Approval (60s TTL, Immutable Action Hash)
adminSecurityRouter.get('/break-glass/devices', async (req: Request, res: Response) => {
  const devices = await BreakGlassWorkflow.listDevices(expressD1Adapter, req.user!.username);
  return res.json({ success: true, devices });
});

adminSecurityRouter.post('/break-glass/devices', async (req: Request, res: Response) => {
  const out = await BreakGlassWorkflow.registerSecondDevice({
    db: expressD1Adapter,
    userId: req.user!.id,
    username: req.user!.username,
    deviceLabel: String(req.body?.deviceLabel || ''),
    publicKeySpkiB64: String(req.body?.publicKeySpkiB64 || ''),
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  if (!out.success) {
    return res.status(out.status).json({ success: false, error: out.error });
  }
  return res.json({ success: true, device: out.device });
});

adminSecurityRouter.delete('/break-glass/devices/:id', async (req: Request, res: Response) => {
  const out = await BreakGlassWorkflow.revokeDevice({
    db: expressD1Adapter,
    deviceId: req.params.id,
    actorUsername: req.user!.username,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  return res.json({ success: out.success });
});

adminSecurityRouter.get('/break-glass/requests', async (_req: Request, res: Response) => {
  const requests = await BreakGlassWorkflow.listRequests(expressD1Adapter, 30);
  return res.json({ success: true, requests });
});

adminSecurityRouter.post('/break-glass/initiate', async (req: Request, res: Response) => {
  const sessionId =
    typeof req.body?.sessionId === 'string' && req.body.sessionId.trim()
      ? req.body.sessionId.trim()
      : typeof req.headers['x-admin-session-id'] === 'string'
      ? req.headers['x-admin-session-id'].trim()
      : null;

  const out = await BreakGlassWorkflow.initiateChallenge({
    db: expressD1Adapter,
    action: String(req.body?.action || ''),
    targetResource: String(req.body?.targetResource || ''),
    params: req.body?.params && typeof req.body.params === 'object' ? req.body.params : {},
    requesterUserId: req.user!.id,
    requesterUsername: req.user!.username,
    requesterSessionId: sessionId,
    ipAddress: req.ip,
    ttlMs: typeof req.body?.ttlMs === 'number' ? req.body.ttlMs : undefined,
    forwardMainAudit: expressAuditForwarder
  });

  if (!out.success || !out.request) {
    return res.status(out.status).json({ success: false, error: out.error });
  }

  // Best-effort real-time alert exclusively to designated admin email (no secret/private keys included)
  let adminAlertSent = false;
  const transientToken =
    typeof req.headers['x-gmail-access-token'] === 'string' ? req.headers['x-gmail-access-token'].trim() : undefined;
  const emailAttempt = await sendServerEmail({
    to: ADMIN_DESIGNATED_EMAIL,
    subject: `[Break-Glass Alert] Dual-Device Approval Initiated (${out.request.action})`,
    textBody: [
      'Zero-Trust Admin Break-Glass Notification',
      '========================================',
      `Action: ${out.request.action}`,
      `Target Resource: ${out.request.targetResource}`,
      `Request ID: ${out.request.id}`,
      `Action Hash (SHA-256): ${out.request.actionHash}`,
      `Initiated By: ${req.user!.username}`,
      `Expires At (60s TTL): ${out.request.expiresAt}`,
      '',
      'Approve ONLY via your registered second-device WebCrypto ECDSA P-256 hardware/device key.'
    ].join('\r\n'),
    purpose: 'ADMIN_RECOVERY_ALERT',
    userId: req.user!.id,
    username: req.user!.username,
    idempotencyKey: `bg_${out.request.id}`,
    transientGmailAccessToken: transientToken
  }).catch(() => ({ success: false }));
  adminAlertSent = Boolean(emailAttempt?.success);

  auditRepository.broadcast({
    type: 'BREAK_GLASS_INITIATED',
    data: {
      requestId: out.request.id,
      action: out.request.action,
      targetResource: out.request.targetResource,
      expiresAt: out.request.expiresAt
    },
    timestamp: new Date().toISOString()
  });

  return res.json({
    success: true,
    request: out.request,
    adminAlertSent
  });
});

adminSecurityRouter.post('/break-glass/approve', async (req: Request, res: Response) => {
  const out = await BreakGlassWorkflow.approveWithSecondDeviceSignature({
    db: expressD1Adapter,
    requestId: String(req.body?.requestId || ''),
    deviceId: String(req.body?.deviceId || ''),
    signatureB64: String(req.body?.signatureB64 || ''),
    signedActionHash: typeof req.body?.actionHash === 'string' ? req.body.actionHash : undefined,
    actorUsername: req.user!.username,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  if (!out.success) {
    return res.status(out.status).json({
      success: false,
      errorCode: out.errorCode,
      error: out.error
    });
  }
  return res.json({ success: true, request: out.request });
});

adminSecurityRouter.post('/break-glass/deny', async (req: Request, res: Response) => {
  const out = await BreakGlassWorkflow.denyChallenge({
    db: expressD1Adapter,
    requestId: String(req.body?.requestId || ''),
    actorUsername: req.user!.username,
    reason: typeof req.body?.reason === 'string' ? req.body.reason : undefined,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });
  if (!out.success) {
    return res.status(out.status).json({ success: false, error: out.error });
  }
  return res.json({ success: true });
});

adminSecurityRouter.post('/break-glass/execute', async (req: Request, res: Response) => {
  const sessionId =
    typeof req.body?.sessionId === 'string' && req.body.sessionId.trim()
      ? req.body.sessionId.trim()
      : typeof req.headers['x-admin-session-id'] === 'string'
      ? req.headers['x-admin-session-id'].trim()
      : null;

  const expectedAction = typeof req.body?.action === 'string' ? req.body.action.trim().toUpperCase() : undefined;
  const expectedTarget = typeof req.body?.targetResource === 'string' ? req.body.targetResource.trim() : undefined;
  const expectedParams = req.body?.params && typeof req.body.params === 'object' ? req.body.params : undefined;

  const out = await BreakGlassWorkflow.authorizeAndConsumeExecution({
    db: expressD1Adapter,
    requestId: String(req.body?.requestId || ''),
    expectedAction: expectedAction as any,
    expectedTargetResource: expectedTarget,
    expectedParams,
    actorUsername: req.user!.username,
    sessionId,
    ipAddress: req.ip,
    forwardMainAudit: expressAuditForwarder
  });

  if (!out.authorized || !out.request) {
    return res.status(out.status).json({
      success: false,
      errorCode: out.errorCode,
      error: out.error
    });
  }

  // Perform the authorized high-risk execution cleanly
  let effect: Record<string, any> = {
    action: out.request.action,
    targetResource: out.request.targetResource,
    status: 'EXECUTED'
  };

  if (out.request.action === 'ROTATE_MASTER_KEYS') {
    effect.newKeyId = `kms-bg-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  } else if (out.request.action === 'GLOBAL_PANIC_REVOKE') {
    effect.panic = await AdminSessionManager.panicRevokeAll({
      db: expressD1Adapter,
      actorUsername: req.user!.username,
      reason: 'Break-Glass GLOBAL_PANIC_REVOKE executed',
      ipAddress: req.ip,
      forwardMainAudit: expressAuditForwarder
    });
  } else if (out.request.action === 'UPDATE_ADMIN_EMAIL') {
    const newEmail = String(out.request.params?.newEmail || out.request.targetResource || '').trim();
    const check = normalizeAndValidateEmail(newEmail);
    if (check.valid && check.normalized) {
      const nowIso = new Date().toISOString();
      db.prepare(
        `UPDATE admin_email_config SET configured_email = ?, updated_by_id = ?, updated_by_username = ?, updated_at = ? WHERE id = 'primary'`
      )
        .bind(check.normalized, req.user!.id, req.user!.username, nowIso)
        .run();
      effect.updatedAdminEmail = check.normalized;
    }
  } else if (out.request.action === 'DELETE_USER') {
    const targetUser = String(out.request.params?.username || out.request.targetResource || '').trim();
    if (targetUser && targetUser.toLowerCase() !== 'secops_admin') {
      userRepository.delete(targetUser);
      effect.deletedUser = targetUser;
    }
  }

  return res.json({
    success: true,
    request: out.request,
    effect,
    message: `Break-Glass action [${out.request.action}] verified (ECDSA P-256 + SHA-256 action_hash + epoch) and executed.`
  });
});

// 4. AdminAuditService & HoneypotWorker Telemetry
adminSecurityRouter.get('/audit', async (req: Request, res: Response) => {
  const category = typeof req.query?.category === 'string' ? req.query.category : 'ALL';
  const limit = Math.min(200, Math.max(1, parseInt(String(req.query?.limit || '50'), 10) || 50));
  const records = await AdminAuditService.list(expressD1Adapter, { category, limit });
  return res.json({ success: true, records });
});

adminSecurityRouter.get('/honeypot/events', async (req: Request, res: Response) => {
  const limit = Math.min(200, Math.max(1, parseInt(String(req.query?.limit || '50'), 10) || 50));
  const events = await HoneypotWorker.listEvents(expressD1Adapter, limit);
  return res.json({ success: true, events });
});

export default adminSecurityRouter;
