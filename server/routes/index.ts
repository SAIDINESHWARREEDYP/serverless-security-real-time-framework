import crypto from 'crypto';
import { Router, Request, Response, NextFunction } from 'express';
import v1Router from './v1/index.ts';
import auditRoutes from './v1/audit.routes.ts';
import aiRoutes from './v1/ai.routes.ts';
import { authController } from '../controllers/auth.controller.ts';
import { userController } from '../controllers/user.controller.ts';
import { policyController } from '../controllers/policy.controller.ts';
import { auditController } from '../controllers/audit.controller.ts';
import { threatController } from '../controllers/threat.controller.ts';
import { analyticsController } from '../controllers/analytics.controller.ts';
import { healthController } from '../controllers/health.controller.ts';
import { verificationController } from '../controllers/verification.controller.ts';
import { authenticateMiddleware } from '../middleware/authenticate.ts';
import { requireRole } from '../middleware/authorize.ts';
import { loginRateLimitMiddleware } from '../middleware/rateLimiter.ts';
import { userRepository } from '../repositories/user.repository.ts';
import {
  ConcurrentPolicyConflictError,
  DuplicateMarkovRuleError,
  policyRepository
} from '../repositories/policy.repository.ts';
import { auditRepository } from '../repositories/audit.repository.ts';
import { sessionRepository } from '../repositories/session.repository.ts';
import { passwordRequestRepository } from '../repositories/password-request.repository.ts';
import { usernameRequestRepository } from '../repositories/username-request.repository.ts';
import { functionRepository } from '../repositories/function.repository.ts';
import { verificationService } from '../services/verification.service.ts';
import { authService } from '../services/auth.service.ts';
import { emailAuthService } from '../services/emailAuth.service.ts';
import { getLiveEmailProviderStatus, normalizeAndValidateEmail } from '../services/emailDelivery.service.ts';
import {
  disconnectGmailSender,
  getGmailSenderStatus,
  handleGmailOAuthCallback,
  startGmailOAuthConnect
} from '../services/gmailOAuth.service.ts';
import {
  buildGmailOAuthBindingClearCookie,
  buildGmailOAuthBindingSetCookie,
  GMAIL_CALLBACK_PATH,
  GMAIL_OAUTH_BINDING_COOKIE,
  parseCookieHeader,
  renderGmailOAuthPopupHtml,
  sanitizeOAuthAuthorizationCode,
  sanitizeTrustedAppOrigin,
  validateFinalGmailCallbackUrl
} from '../../src/utils/gmailOAuthCrypto.ts';
import { logger } from '../utils/logger.ts';
import { sanitizeRealtimeEventPayload } from './v1/realtime.routes.ts';
import { db } from '../db.ts';
import adminSecurityRouter, {
  expressAuditForwarder,
  expressD1Adapter,
  expressHeadersToWeb,
  getAdminAccessEnvFromProcess
} from './adminSecurity.routes.ts';
import { PublicApplicationWorker } from '../../src/security/publicAppWorker.ts';
import { AdminAuditService } from '../../src/security/adminAuditService.ts';
import {
  ADMIN_WORKER_MAX_BODY_BYTES,
  AdminWorkerClientError,
  sanitizeOutboundAdminHeaders,
  validateAdminWorkerPath
} from '../../src/services/adminWorkerClient.ts';
import {
  generateRecoveryCodes,
  getTotpRemainingSeconds
} from '../../src/utils/mfa.ts';
import { CONFIG } from '../config/env.ts';

function resolvePublicRequestOrigin(req: Request): string {
  const xfProto = typeof req.headers['x-forwarded-proto'] === 'string'
    ? req.headers['x-forwarded-proto'].split(',')[0].trim()
    : '';
  const xfHost = typeof req.headers['x-forwarded-host'] === 'string'
    ? req.headers['x-forwarded-host'].split(',')[0].trim()
    : '';
  const host = xfHost || req.get('host') || '';
  if (host) {
    const proto = xfProto || req.protocol || 'http';
    return `${proto}://${host}`.replace(/\/+$/, '');
  }
  const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
  if (originHeader) return originHeader.replace(/\/+$/, '');
  return (process.env.APP_URL || 'http://localhost:3000').replace(/\/+$/, '');
}

const VALID_ROLES = new Set([
  'Admin',
  'Developer',
  'Guest',
  'Super Administrator',
  'Security Administrator',
  'Security Analyst',
  'Auditor',
  'Viewer'
]);
const VALID_STATUSES = new Set(['APPROVED', 'PENDING_APPROVAL', 'REJECTED', 'SUSPENDED']);
const VALID_INCIDENT_SEVERITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const VALID_INCIDENT_STATUSES = new Set(['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE']);
const ADMIN_ROLES = new Set(['Admin', 'Super Administrator', 'Security Administrator']);
const OPS_VIEW_ROLES = new Set(['Admin', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor']);

const rootRouter = Router();

// 0. PublicApplicationWorker host-isolation guard when admin host isolation is active
rootRouter.use(async (req: Request, res: Response, next: NextFunction) => {
  try {
    const fullPath = `/api${req.path}`;
    const fullUrl = `${req.protocol}://${req.get('host') || 'localhost:3000'}${req.originalUrl}`;
    const isoCheck = await PublicApplicationWorker.checkPublicHostIsolation({
      headers: expressHeadersToWeb(req),
      url: fullUrl,
      db: expressD1Adapter,
      env: getAdminAccessEnvFromProcess(),
      pathname: fullPath,
      method: req.method,
      ipAddress: req.ip,
      forwardMainAudit: expressAuditForwarder
    });
    if (!isoCheck.allowed) {
      return res.status(isoCheck.status).json({
        success: false,
        errorCode: 'ADMIN_PERIMETER_HOST_MISMATCH',
        error: isoCheck.error
      });
    }
    next();
  } catch {
    next();
  }
});

// 1. Mount Admin Security Architecture, Authenticated Admin Proxy, API Version 1 & Direct Audit Alias
rootRouter.use('/admin', adminSecurityRouter);
rootRouter.all(
  '/admin-proxy/*',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  (req: Request, res: Response, next: NextFunction) => {
    try {
      const targetSuffix = String(req.params[0] || '');
      const fullAdminPath = validateAdminWorkerPath(`/api/admin/${targetSuffix}`, req.method);

      const contentLen = Number(req.header('content-length') || 0);
      if (Number.isFinite(contentLen) && contentLen > ADMIN_WORKER_MAX_BODY_BYTES) {
        return res.status(413).json({
          success: false,
          errorCode: 'ADMIN_PROXY_PAYLOAD_TOO_LARGE',
          error: 'Payload exceeds 256KB admin boundary limit.'
        });
      }

      // Strip spoofable client identity headers before forwarding into isolated admin plane
      const stripped = sanitizeOutboundAdminHeaders(
        {
          userId: req.user!.id,
          username: req.user!.username,
          role: req.user!.role,
          revocationEpoch: Number(req.session?.revocation_epoch ?? 1),
          adminSessionId: req.adminSessionId || req.header('X-Admin-Session-ID')?.trim() || null,
          ipAddress: req.ip,
          requestId: req.traceId || null
        },
        expressHeadersToWeb(req)
      );
      req.headers['x-internal-caller-id'] = stripped.get('X-Internal-Caller-Id') || req.user!.id;
      req.headers['x-internal-caller-username'] = stripped.get('X-Internal-Caller-Username') || req.user!.username;
      req.headers['x-internal-caller-role'] = stripped.get('X-Internal-Caller-Role') || req.user!.role;
      req.headers['x-internal-auth-epoch'] = stripped.get('X-Internal-Auth-Epoch') || '1';

      const qsIndex = req.originalUrl.indexOf('?');
      const qs = qsIndex >= 0 ? req.originalUrl.slice(qsIndex) : '';
      req.url = `${fullAdminPath.replace(/^\/api\/admin/, '')}${qs}`;
      return adminSecurityRouter(req, res, next);
    } catch (err: any) {
      if (err instanceof AdminWorkerClientError) {
        return res.status(err.status).json({
          success: false,
          errorCode: err.errorCode,
          error: err.message
        });
      }
      return res.status(503).json({
        success: false,
        errorCode: 'ADMIN_PROXY_FAIL_CLOSED',
        error: err?.message || 'Admin proxy dispatch blocked (fail-closed).'
      });
    }
  }
);
rootRouter.use('/v1', v1Router);
rootRouter.use('/audit', auditRoutes);
rootRouter.use('/ai', aiRoutes);

// 2. Health & Telemetry & NTP Time Synchronization
rootRouter.get('/health', healthController.getHealth);
rootRouter.get('/system/health', healthController.getHealth);
rootRouter.get('/system/d1-latency', healthController.getD1Latency);

// NTP-style real-time time synchronization endpoint for ZeroTrustLoginGateway
rootRouter.get(['/system/time', '/time'], (req: Request, res: Response) => {
  const now = Date.now();
  const serverEpochSeconds = Math.floor(now / 1000);
  const timeStep30s = Math.floor(serverEpochSeconds / 30);
  const secondsRemainingInWindow = 30 - (serverEpochSeconds % 30);

  return res.json({
    success: true,
    serverTimeIso: new Date(now).toISOString(),
    serverEpochMs: now,
    serverEpochSeconds,
    timeStep30s,
    secondsRemainingInWindow,
    stepSeconds: 30
  });
});

// Real-Time SSE Stream & Incident Management (Root Mounts)
rootRouter.get('/realtime/stream', (req, res) => {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  const latestRows = auditRepository.getEvents(1, 0);
  let seq = Number(latestRows[0]?.id) || 1;
  res.write(`id: ${seq}\ndata: ${JSON.stringify({ type: 'CONNECTED', serverTime: new Date().toISOString(), latestAuditId: latestRows[0]?.id || 0 })}\n\n`);
  const unsub = auditRepository.subscribe((ev) => {
    try {
      seq += 1;
      res.write(`id: ${seq}\ndata: ${JSON.stringify(sanitizeRealtimeEventPayload(ev))}\n\n`);
    } catch { /* ignore */ }
  });
  req.on('close', unsub);
});

rootRouter.get('/incidents', authenticateMiddleware, (req: Request, res: Response) => {
  res.json({ success: true, incidents: auditRepository.getIncidents() });
});

rootRouter.post(
  '/incidents',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Admin'),
  (req: Request, res: Response) => {
    const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    if (!title) {
      return res.status(400).json({ error: 'Incident title is required.' });
    }
    const severity = (req.body?.severity || 'MEDIUM').toString().toUpperCase();
    const status = (req.body?.status || 'OPEN').toString().toUpperCase();
    if (!VALID_INCIDENT_SEVERITIES.has(severity)) {
      return res.status(400).json({ error: `Invalid incident severity '${severity}'.` });
    }
    if (!VALID_INCIDENT_STATUSES.has(status)) {
      return res.status(400).json({ error: `Invalid incident status '${status}'.` });
    }

    const inc = auditRepository.createIncident({
      title,
      severity: severity as any,
      status: status as any,
      root_cause: typeof req.body?.root_cause === 'string' ? req.body.root_cause : undefined,
      mitigation_steps: typeof req.body?.mitigation_steps === 'string' ? req.body.mitigation_steps : undefined,
      assigned_to: typeof req.body?.assigned_to === 'string' && req.body.assigned_to.trim()
        ? req.body.assigned_to.trim()
        : (req.user?.username || 'secops_admin')
    });
    return res.json({ success: true, incident: inc });
  }
);

rootRouter.patch(
  '/incidents/:id',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Admin'),
  (req: Request, res: Response) => {
    const updates: Record<string, any> = {};
    if (typeof req.body?.title === 'string' && req.body.title.trim()) {
      updates.title = req.body.title.trim();
    }
    if (req.body?.severity !== undefined) {
      const severity = String(req.body.severity).toUpperCase();
      if (!VALID_INCIDENT_SEVERITIES.has(severity)) {
        return res.status(400).json({ error: `Invalid incident severity '${severity}'.` });
      }
      updates.severity = severity;
    }
    if (req.body?.status !== undefined) {
      const status = String(req.body.status).toUpperCase();
      if (!VALID_INCIDENT_STATUSES.has(status)) {
        return res.status(400).json({ error: `Invalid incident status '${status}'.` });
      }
      updates.status = status;
    }
    if (typeof req.body?.root_cause === 'string') updates.root_cause = req.body.root_cause;
    if (typeof req.body?.mitigation_steps === 'string') updates.mitigation_steps = req.body.mitigation_steps;
    if (typeof req.body?.assigned_to === 'string') updates.assigned_to = req.body.assigned_to;

    const inc = auditRepository.updateIncident(req.params.id, updates);
    if (!inc) return res.status(404).json({ error: 'Incident not found' });
    return res.json({ success: true, incident: inc });
  }
);

// 3. System Overview & Security Reporting (Protected: Authenticated SecOps/Admin/Analyst/Auditor only)
rootRouter.get(
  '/system/overview',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Admin'),
  analyticsController.getOverview
);

rootRouter.get(
  '/system/security-report',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Admin'),
  (req: Request, res: Response) => {
  try {
    const users = userRepository.findAllSanitized();
    const rules = policyRepository.getRules();
    const policy = policyRepository.getPolicy();
    const logs = auditRepository.getEvents(100);
    const format = (req.query.format as string || '').toLowerCase();
    const download = req.query.download === 'true' || req.query.download === '1' || Boolean(format);

    const totalLogs = logs.length;
    const blockedLogs = logs.filter(l => l.status === 'BLOCKED');
    const allowedLogs = logs.filter(l => l.status === 'ALLOWED');
    const totalBlocked = blockedLogs.length;
    const totalAllowed = allowedLogs.length;
    const blockRate = totalLogs > 0 ? Math.round((totalBlocked / totalLogs) * 100) : 0;
    const meanThreat = totalLogs > 0 ? Math.round(logs.reduce((s, l) => s + l.calculated_risk, 0) / totalLogs) : 15;
    const criticalBlocks = logs.filter(l => l.calculated_risk >= policy.maxRiskThreshold && l.status === 'BLOCKED');

    const defconLevel = policy.globalLockdown ? 1 :
      blockRate > 40 || criticalBlocks.length >= 4 ? 1 :
      blockRate > 20 || criticalBlocks.length >= 2 ? 2 :
      blockRate > 5 || meanThreat > 35 ? 3 :
      criticalBlocks.length > 0 ? 4 : 5;

    const reportId = `SEC-REP-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

    const reportData = {
      reportMetadata: {
        reportId,
        generatedAt: new Date().toISOString(),
        framework: 'Serverless Security Verification Framework - Zero Trust Enterprise',
        version: 'v2.4.0-Production',
        classification: 'CONFIDENTIAL // COMPLIANCE AUDIT RECORD',
        complianceStandards: ['ISO/IEC 27001:2022', 'SOC 2 Type II', 'NIST SP 800-207 Zero Trust Architecture']
      },
      executiveSummary: {
        overallHealth: defconLevel === 1 ? 'CRITICAL_DEFCON_1' : defconLevel <= 3 ? 'ELEVATED' : 'NOMINAL',
        defconLevel,
        complianceStatus: criticalBlocks.length > 3 ? 'HIGH_RISK_BREACHES_DETECTED' : criticalBlocks.length > 0 ? 'CONDITIONAL_APPROVAL' : 'COMPLIANT_ZERO_TRUST',
        activePolicyCutoff: `${policy.maxRiskThreshold}%`,
        sequencePenalty: `+${policy.sequenceViolationPenalty}%`,
        strictSequenceEnforced: policy.enforceStrictSequence,
        perimeterLockdownActive: policy.globalLockdown
      },
      systemHealthTelemetry: {
        edgeStatus: 'ONLINE_ACTIVE',
        edgeCluster: 'Cloudflare Global Edge PoP (ap-south-1)',
        databaseEngine: 'Cloudflare D1 Relational SQLite (ACID)',
        activeRulesCount: rules.length,
        activePrincipalsCount: users.length,
        policyConfig: policy
      },
      riskMetrics: {
        meanThreatLevel: meanThreat,
        highestObservedRisk: totalLogs > 0 ? Math.max(...logs.map(l => l.calculated_risk)) : 0,
        criticalIncidentsCount: criticalBlocks.length,
        totalRiskEvaluations: totalLogs
      },
      principalsRoster: users.map(u => ({
        username: u.username,
        role: u.role,
        baseRiskScore: u.base_risk_score,
        totalRequests: logs.filter(l => l.username === u.username).length,
        blocked: logs.filter(l => l.username === u.username && l.status === 'BLOCKED').length
      })),
      recentIncidents: logs.slice(0, 15)
    };

    if (format === 'csv') {
      const csvLines = [
        '### ZERO-TRUST COMPLIANCE AUDIT REPORT ###',
        `Report ID,${reportId}`,
        `Generated At,${new Date().toISOString()}`,
        `DEFCON Status,DEFCON ${defconLevel}`,
        `Compliance Verdict,${reportData.executiveSummary.complianceStatus}`,
        `Total Audit Evaluations,${totalLogs}`,
        `Blocked Invocations,${totalBlocked}`,
        `Allowed Invocations,${totalAllowed}`,
        `Block Rate,${blockRate}%`,
        `Mean Threat Level,${meanThreat}%`,
        '',
        '### PRINCIPALS ROSTER ###',
        'Username,Role,Base Risk (%),Total Requests,Blocked Requests'
      ];
      reportData.principalsRoster.forEach(p => {
        const safeUser = String(p.username).replace(/"/g, '""');
        const safeRole = String(p.role).replace(/"/g, '""');
        csvLines.push(`"${safeUser}","${safeRole}",${p.baseRiskScore},${p.totalRequests},${p.blocked}`);
      });

      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      if (download) {
        res.setHeader('Content-Disposition', `attachment; filename="security_compliance_audit_report_${new Date().toISOString().slice(0, 10)}.csv"`);
      }
      return res.send(csvLines.join('\r\n'));
    }

    if (download && format === 'json') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="security_compliance_audit_report_${new Date().toISOString().slice(0, 10)}.json"`);
      return res.send(JSON.stringify(reportData, null, 2));
    }

    return res.json({ success: true, report: reportData });
  } catch {
    return res.status(500).json({ error: 'Failed to generate security report' });
  }
});

// 4. Policy Configuration Routes
rootRouter.get('/system/policy-config', (req, res) => {
  res.json(policyRepository.getPolicy());
});

rootRouter.post('/system/policy-config', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  try {
    const updated = policyRepository.updatePolicy(req.body || {});
    const caller = req.user?.username || 'secops_admin';
    auditRepository.record({
      username: caller,
      requested_function: '/api/system/policy-config',
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `[POLICY MUTATION] Security policy updated by ${caller}. Max risk: ${updated.maxRiskThreshold}%, Sequence penalty: ${updated.sequenceViolationPenalty}%`,
      verification_latency_ms: 0.9,
      event_type: 'POLICY_UPDATED'
    });
    return res.json({ success: true, policyConfig: updated });
  } catch (err: any) {
    if (err instanceof ConcurrentPolicyConflictError) {
      return res.status(409).json({
        success: false,
        errorCode: err.errorCode,
        error: err.message,
        policyConfig: err.currentState
      });
    }
    return res.status(500).json({ success: false, error: err?.message || 'Failed to update security policy.' });
  }
});

// 5. Auth Status & Clearance Check
rootRouter.get('/auth/status', (req: Request, res: Response) => {
  const username = (req.query.username as string || '').trim();
  if (!username) {
    return res.status(400).json({ error: 'Username query parameter required' });
  }
  const user = userRepository.findByUsername(username);
  if (!user) {
    return res.status(404).json({ error: `Identity [${username}] not registered in database`, found: false });
  }

  return res.json({
    success: true,
    found: true,
    status: user.status,
    approved: user.status === 'APPROVED',
    user: userRepository.sanitizePublicStatus(user),
    role: user.role,
    userRisk: user.base_risk_score
  });
});

// 6. User Management Routes (Protected: Admin clearance required)
rootRouter.post('/system/users', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), async (req, res) => {
  const { username, password, role, base_risk_score, department, status, email, authEmail, authenticationEmail, requestJustification } = req.body;
  const cleanUsername = typeof username === 'string' ? username.trim() : '';
  if (!cleanUsername) {
    return res.status(400).json({ error: 'Username is required.' });
  }
  if (!password || typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Password is required and must be at least 8 characters long.' });
  }
  if (userRepository.findByUsername(cleanUsername)) {
    return res.status(409).json({ error: `Identity '${cleanUsername}' already exists.` });
  }

  const normalizedRole = role || 'Developer';
  if (!VALID_ROLES.has(normalizedRole)) {
    return res.status(400).json({ error: `Invalid role '${normalizedRole}'.` });
  }
  const normalizedStatus = status || 'APPROVED';
  if (!VALID_STATUSES.has(normalizedStatus)) {
    return res.status(400).json({ error: `Invalid status '${normalizedStatus}'.` });
  }
  let validatedRisk: number | undefined;
  if (base_risk_score !== undefined) {
    const parsedRisk = Number(base_risk_score);
    if (!Number.isFinite(parsedRisk) || parsedRisk < 0 || parsedRisk > 100) {
      return res.status(400).json({ error: 'base_risk_score must be between 0 and 100.' });
    }
    validatedRisk = parsedRisk;
  }

  const rawRequestedAuthEmail =
    typeof authEmail === 'string'
      ? authEmail.trim()
      : typeof authenticationEmail === 'string'
      ? authenticationEmail.trim()
      : typeof email === 'string' && email.trim() && !email.trim().toLowerCase().endsWith('@corp.internal')
      ? email.trim()
      : '';

  let normalizedAuthEmail: string | null = null;
  if (rawRequestedAuthEmail) {
    const emailCheck = normalizeAndValidateEmail(rawRequestedAuthEmail);
    if (!emailCheck.valid || !emailCheck.normalized) {
      return res.status(400).json({ error: emailCheck.error || 'Invalid Authentication Email address.' });
    }
    normalizedAuthEmail = emailCheck.normalized;

    const avail = emailAuthService.checkEmailAvailability(normalizedAuthEmail, '__new_user__');
    if (!avail.available) {
      return res.status(avail.status || 409).json({ error: avail.error });
    }
  }

  const user = userRepository.create({
    username: cleanUsername,
    password: password.trim(),
    role: normalizedRole,
    base_risk_score: validatedRisk,
    department,
    status: normalizedStatus,
    email: typeof email === 'string' && email.trim() ? email.trim().toLowerCase() : undefined,
    request_justification: requestJustification,
    approved_by: req.user!.username
  });

  let emailAssociation: any = null;
  if (normalizedAuthEmail) {
    const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host') || 'localhost:3000';
    const appOrigin = (originHeader || `${proto}://${host}`).replace(/\/+$/, '');
    const transientGmailAccessToken =
      typeof req.headers['x-gmail-access-token'] === 'string' && req.headers['x-gmail-access-token'].trim().length >= 16
        ? req.headers['x-gmail-access-token'].trim()
        : undefined;

    const assocOut = await emailAuthService.submitEmailAssociationRequest({
      userId: user.id,
      username: user.username,
      rawEmail: normalizedAuthEmail,
      requestType: 'INITIAL',
      appOrigin,
      transientGmailAccessToken
    });
    emailAssociation = {
      requested: true,
      requestId: assocOut.request?.id,
      requestedEmail: normalizedAuthEmail,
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
    user: userRepository.sanitize(user),
    ...(emailAssociation ? { emailAssociation } : {}),
    message: normalizedAuthEmail
      ? `Identity [${user.username}] saved into database. Ownership verification requested for [${normalizedAuthEmail}] (pending user verification and Admin email approval).`
      : `Identity [${user.username}] saved into database.`
  });
});

rootRouter.post('/system/users/batch-seed', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const enterpriseSamples: Array<{ username: string; role: 'Developer' | 'Guest'; base_risk_score: number; department: string }> = [
    { username: 'elena_secops', role: 'Developer', base_risk_score: 10, department: 'Edge Platform Engineering' },
    { username: 'marcus_sre', role: 'Developer', base_risk_score: 15, department: 'Cloud Reliability SRE' },
    { username: 'priya_audit', role: 'Guest', base_risk_score: 20, department: 'Compliance & Risk' },
    { username: 'raj_clouddev', role: 'Developer', base_risk_score: 25, department: 'Serverless Runtime' }
  ];

  const createdUsers: string[] = [];
  for (const sample of enterpriseSamples) {
    if (!userRepository.findByUsername(sample.username)) {
      const strongGeneratedPassword = crypto.randomBytes(16).toString('hex');
      userRepository.create({
        username: sample.username,
        password: strongGeneratedPassword,
        role: sample.role,
        base_risk_score: sample.base_risk_score,
        department: sample.department,
        status: 'APPROVED',
        approved_by: req.user!.username
      });
      createdUsers.push(sample.username);
    }
  }

  return res.json({
    success: true,
    createdCount: createdUsers.length,
    createdUsers,
    message: createdUsers.length > 0
      ? `Provisioned ${createdUsers.length} enterprise identity profiles with unique cryptographic credentials.`
      : 'All enterprise identity profiles are already present in the database.'
  });
});

rootRouter.post('/system/users/approve', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), userController.approveUser);
rootRouter.post('/system/users/reject', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), userController.rejectUser);

rootRouter.delete('/system/users/:username', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const { username } = req.params;
  if (username.toLowerCase() === 'secops_admin') {
    return res.status(400).json({ error: 'Cannot delete primary root SecOps admin.' });
  }
  const ok = userRepository.delete(username);
  if (!ok) return res.status(404).json({ error: `User '${username}' not found` });
  return res.json({ success: true, message: `User '${username}' removed from database.` });
});

rootRouter.patch('/system/users/:username', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const { username } = req.params;
  const user = userRepository.findByUsername(username);
  if (!user) return res.status(404).json({ error: `User '${username}' not found` });

  const allowedUpdates: Record<string, any> = {};
  if (req.body?.role !== undefined) {
    if (!VALID_ROLES.has(req.body.role)) {
      return res.status(400).json({ error: `Invalid role '${req.body.role}'.` });
    }
    allowedUpdates.role = req.body.role;
  }
  if (req.body?.base_risk_score !== undefined) {
    const parsedRisk = Number(req.body.base_risk_score);
    if (!Number.isFinite(parsedRisk) || parsedRisk < 0 || parsedRisk > 100) {
      return res.status(400).json({ error: 'base_risk_score must be between 0 and 100.' });
    }
    allowedUpdates.base_risk_score = parsedRisk;
  }
  if (req.body?.status !== undefined) {
    if (!VALID_STATUSES.has(req.body.status)) {
      return res.status(400).json({ error: `Invalid status '${req.body.status}'.` });
    }
    allowedUpdates.status = req.body.status;
  }
  if (typeof req.body?.department === 'string' && req.body.department.trim()) {
    allowedUpdates.department = req.body.department.trim();
  }

  const updated = userRepository.update(user.id, allowedUpdates);
  if (allowedUpdates.status === 'SUSPENDED' || allowedUpdates.status === 'REJECTED') {
    sessionRepository.revoke({
      userId: user.id,
      username: user.username,
      revokedBy: req.user?.username || 'secops_admin',
      reason: `Account status changed to ${allowedUpdates.status}`
    });
    auditRepository.record({
      username: req.user?.username || 'secops_admin',
      requested_function: `/api/system/users/${user.username}`,
      calculated_risk: allowedUpdates.status === 'SUSPENDED' ? 60 : 40,
      status: 'ALLOWED',
      reason: `[USER STATUS ${allowedUpdates.status}] Principal [${user.username}] set to ${allowedUpdates.status} and active sessions revoked.`,
      verification_latency_ms: 0.6,
      event_type: allowedUpdates.status === 'SUSPENDED' ? 'USER_SUSPENDED' : 'USER_REJECTED'
    });
  }
  return res.json({ success: true, user: updated ? userRepository.sanitize(updated) : null });
});

// Single-use recovery bypass codes generation for user profile (7 codes, 24h TTL, self or Admin only)
rootRouter.post('/system/users/:username/recovery-codes', authenticateMiddleware, (req: Request, res: Response) => {
  const { username } = req.params;
  const user = userRepository.findByUsername(username);
  if (!user) {
    return res.status(404).json({ error: `User '${username}' not found in database.` });
  }

  const caller = req.user!;
  const isSelf = caller.username.toLowerCase() === user.username.toLowerCase();
  if (!isSelf && !ADMIN_ROLES.has(caller.role)) {
    return res.status(403).json({ error: 'Forbidden: Only the principal owner or an Administrator may regenerate recovery codes.' });
  }

  const ttlMs = 24 * 60 * 60 * 1000;
  const expiresAtIso = new Date(Date.now() + ttlMs).toISOString();
  const { plaintextCodes, hashedCodes } = generateRecoveryCodes(7);
  userRepository.update(user.id, {
    mfa_backup_codes: hashedCodes,
    mfa_backup_codes_expires_at: expiresAtIso,
    mfa_enabled: true
  });

  auditRepository.record({
    username: caller.username,
    requested_function: `/api/system/users/${user.username}/recovery-codes`,
    calculated_risk: 10,
    status: 'ALLOWED',
    reason: `[RECOVERY CODES GENERATED] Created 7 single-use bypass codes (24h expiry: ${expiresAtIso}) for ${user.username} by ${caller.username}. SHA-256 hashes stored in D1.`,
    verification_latency_ms: 1.1,
    event_type: 'RECOVERY_CODES_GENERATED'
  });

  auditRepository.broadcast({
    type: 'RECOVERY_CODES_UPDATED',
    data: { username: user.username, remainingCodes: plaintextCodes.length, expiresAt: expiresAtIso },
    timestamp: new Date().toISOString()
  });

  return res.json({
    success: true,
    username: user.username,
    plaintextCodes,
    codesCount: plaintextCodes.length,
    expiresAt: expiresAtIso,
    expiresInHours: 24,
    expiresInSeconds: 86400,
    message: `Generated ${plaintextCodes.length} single-use bypass recovery codes (valid for 24 hours) for ${user.username}.`
  });
});

rootRouter.get(
  '/system/recovery-codes/overview',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  (_req: Request, res: Response) => {
    const records = emailAuthService.getRecoveryCodesOverview();
    return res.json({ success: true, principals: records, records });
  }
);

// Admin-triggered MFA enrollment reset (allows user to re-pair a new Authenticator on next login)
rootRouter.post('/system/users/:username/mfa-reset', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req: Request, res: Response) => {
  const updated = authService.resetMfaEnrollment(req.params.username, req.user!.username);
  if (!updated) {
    return res.status(404).json({ error: `User '${req.params.username}' not found in database.` });
  }
  return res.json({
    success: true,
    user: userRepository.sanitize(updated),
    message: `MFA pairing reset for [${updated.username}]. They will receive a fresh Authenticator QR setup on their next sign-in.`
  });
});

// 6.5. Password Change Request Management Routes (Zero-Trust: Admin approval required to commit to DB)
rootRouter.post(['/password-requests/submit', '/auth/password-requests/submit'], (req: Request, res: Response) => {
  const { username, newPassword, justification } = req.body;
  if (!username || !username.trim()) {
    return res.status(400).json({ error: 'Username is required.' });
  }
  if (!newPassword || newPassword.length < 8) {
    return res.status(400).json({ error: 'New password must be at least 8 characters long.' });
  }

  try {
    const request = passwordRequestRepository.create({
      username: username.trim(),
      newPasswordPlaintext: newPassword,
      justification
    });

    return res.json({
      success: true,
      request,
      message: `Password change request for [${username.trim()}] submitted successfully. Awaiting SecOps Administrator approval before it is applied to the database.`
    });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to submit password change request.' });
  }
});

rootRouter.get('/password-requests', authenticateMiddleware, (req: Request, res: Response) => {
  const status = (req.query.status as string) || 'ALL';
  const requests = passwordRequestRepository.list(status);
  const caller = req.user!;
  const scoped = OPS_VIEW_ROLES.has(caller.role)
    ? requests
    : requests.filter((r: any) => String(r.username || '').toLowerCase() === caller.username.toLowerCase());
  return res.json({ success: true, requests: scoped });
});

rootRouter.post('/password-requests/:id/approve', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req: Request, res: Response) => {
  const { id } = req.params;
  const adminUsername = req.user!.username;

  try {
    const result = passwordRequestRepository.approve(id, adminUsername);
    return res.json({ success: true, ...result });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to approve password change request.' });
  }
});

rootRouter.post('/password-requests/:id/reject', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req: Request, res: Response) => {
  const { id } = req.params;
  const { reason } = req.body;
  const adminUsername = req.user!.username;

  try {
    const result = passwordRequestRepository.reject(id, adminUsername, reason);
    return res.json({ success: true, ...result });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to reject password change request.' });
  }
});

// 6.6. Username Change Request Management Routes (Zero-Trust: Admin approval required to commit to DB)
rootRouter.post(['/username-requests/submit', '/auth/username-requests/submit'], (req: Request, res: Response) => {
  const { currentUsername, requestedUsername, justification } = req.body;
  if (!currentUsername || !currentUsername.trim()) {
    return res.status(400).json({ error: 'Current username is required.' });
  }
  if (!requestedUsername || !requestedUsername.trim()) {
    return res.status(400).json({ error: 'Requested new username is required.' });
  }

  try {
    const request = usernameRequestRepository.create({
      currentUsername: currentUsername.trim(),
      requestedUsername: requestedUsername.trim(),
      justification
    });

    return res.json({
      success: true,
      request,
      message: `Username change request for [${currentUsername.trim()}] to [${requestedUsername.trim()}] submitted successfully. Awaiting SecOps Administrator approval before it is applied to the database.`
    });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to submit username change request.' });
  }
});

rootRouter.get('/username-requests', authenticateMiddleware, (req: Request, res: Response) => {
  const status = (req.query.status as string) || 'ALL';
  const requests = usernameRequestRepository.list(status);
  const caller = req.user!;
  const scoped = OPS_VIEW_ROLES.has(caller.role)
    ? requests
    : requests.filter((r: any) => String(r.current_username || '').toLowerCase() === caller.username.toLowerCase());
  return res.json({ success: true, requests: scoped });
});

rootRouter.post('/username-requests/:id/approve', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req: Request, res: Response) => {
  const { id } = req.params;
  const adminUsername = req.user!.username;

  try {
    const result = usernameRequestRepository.approve(id, adminUsername);
    return res.json({ success: true, ...result });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to approve username change request.' });
  }
});

rootRouter.post('/username-requests/:id/reject', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req: Request, res: Response) => {
  const { id } = req.params;
  const { reason } = req.body;
  const adminUsername = req.user!.username;

  try {
    const result = usernameRequestRepository.reject(id, adminUsername, reason);
    return res.json({ success: true, ...result });
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || 'Failed to reject username change request.' });
  }
});

// Safe MFA enrollment & clock-window status (never exposes raw Base32 secret or active TOTP tokens)
rootRouter.get('/system/users/:username/credentials', authenticateMiddleware, (req: Request, res: Response) => {
  const { username } = req.params;
  const user = userRepository.findByUsername(username);
  if (!user) {
    return res.status(404).json({ error: `User '${username}' not found in database.` });
  }

  const caller = req.user!;
  const isSelf = caller.username.toLowerCase() === user.username.toLowerCase();
  if (!isSelf && !ADMIN_ROLES.has(caller.role)) {
    return res.status(403).json({ error: 'Forbidden: Only the principal owner or an Administrator may inspect MFA enrollment status.' });
  }

  const remaining = getTotpRemainingSeconds();

  return res.json({
    success: true,
    username: user.username,
    role: user.role,
    mfa_enabled: Boolean(user.mfa_enabled),
    mfaConfigured: Boolean(user.mfa_secret && user.mfa_secret.trim().length > 0),
    totp_enrolled: Boolean(user.totp_enrolled || (typeof user.last_totp_step === 'number' && user.last_totp_step > 0)),
    auth_email_verified: Boolean(user.auth_email_verified),
    auth_email_approved: Boolean(user.auth_email_approved),
    issuer: 'ServerlessSecOps',
    timeStep30s: remaining.timeStep,
    secondsRemaining: remaining.secondsRemaining,
    backupCodesCount: Array.isArray(user.mfa_backup_codes) ? user.mfa_backup_codes.length : 0,
    serverTimeIso: new Date().toISOString()
  });
});

// 6.7. Administrator Email Configuration & User Email Association Approval Routes (Server-Verified RBAC)
rootRouter.get(
  '/system/email-config/admin',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const out = await emailAuthService.getAdminEmailConfigLive();
    const origin = resolvePublicRequestOrigin(req);
    const providerStatus = await getLiveEmailProviderStatus(origin);
    return res.json({ success: true, ...out, providerStatus });
  }
);

rootRouter.get(
  '/system/email-config/gmail/status',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const origin = resolvePublicRequestOrigin(req);
    const gmailSender = getGmailSenderStatus(origin);
    const providerStatus = await getLiveEmailProviderStatus(origin);
    return res.json({ success: true, gmailSender, providerStatus });
  }
);

rootRouter.post(
  '/system/email-config/gmail/connect',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  (req: Request, res: Response) => {
    const rawOrigin = resolvePublicRequestOrigin(req);
    const trustedOrigin =
      sanitizeTrustedAppOrigin(rawOrigin, [process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
      'http://localhost:3000';
    const rawOpenerHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
    const trustedOpenerOrigin =
      sanitizeTrustedAppOrigin(rawOpenerHeader, [trustedOrigin, process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
      trustedOrigin;
    const out = startGmailOAuthConnect({
      adminUser: req.user!,
      adminSessionId: req.adminSessionId || req.session?.id,
      appOrigin: trustedOrigin,
      openerOrigin: trustedOpenerOrigin,
      ipAddress: req.ip
    });
    if (!out.success) {
      return res.status(out.status).json(out);
    }
    const { browserBindingToken, ...publicOut } = out;
    if (browserBindingToken) {
      const xfProto = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'].toLowerCase() : '';
      const isHttps = trustedOrigin.startsWith('https://') || xfProto.includes('https') || req.secure;
      res.setHeader(
        'Set-Cookie',
        buildGmailOAuthBindingSetCookie({
          token: browserBindingToken,
          isHttps,
          maxAgeSeconds: 600
        })
      );
    }
    return res.json(publicOut);
  }
);

rootRouter.post(
  '/system/email-config/gmail/disconnect',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const out = await disconnectGmailSender({
      adminUser: req.user!,
      ipAddress: req.ip
    });
    const providerStatus = await getLiveEmailProviderStatus(resolvePublicRequestOrigin(req));
    return res.status(out.status).json({ ...out, providerStatus });
  }
);

rootRouter.get(
  /^\/oauth\/gmail\/callback(?:\/|\s|%20|copy|copied)*$/i,
  async (req: Request, res: Response) => {
    const resolvedOrigin = resolvePublicRequestOrigin(req);
    const reconstructedCallbackUrl = `${resolvedOrigin}${GMAIL_CALLBACK_PATH}`;
    const callbackUrlValidation = validateFinalGmailCallbackUrl(reconstructedCallbackUrl);
    const xfProto = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'].toLowerCase() : '';
    const isHttps = resolvedOrigin.startsWith('https://') || xfProto.includes('https') || req.secure;

    if (!callbackUrlValidation.valid) {
      res.status(400);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Set-Cookie', buildGmailOAuthBindingClearCookie(isHttps));
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(
        renderGmailOAuthPopupHtml({
          success: false,
          connectionState: 'FAILED',
          errorCode: 'GMAIL_CALLBACK_URL_INVALID',
          message: callbackUrlValidation.reason || `Invalid callback URL format; expected ${GMAIL_CALLBACK_PATH}.`,
          allowedOrigins: [process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN, resolvedOrigin]
        })
      );
    }

    const rawCode = typeof req.query?.code === 'string' ? req.query.code : undefined;
    const codeCheck = rawCode !== undefined ? sanitizeOAuthAuthorizationCode(rawCode) : null;
    const rawState = typeof req.query?.state === 'string' ? req.query.state.replace(/[\r\n\t\0]/g, '').trim() : undefined;
    const error = typeof req.query?.error === 'string' ? req.query.error.trim() : undefined;
    const errorDescription =
      typeof req.query?.error_description === 'string' ? req.query.error_description.trim() : undefined;
    const browserBindingCookie = parseCookieHeader(req.headers.cookie, GMAIL_OAUTH_BINDING_COOKIE);

    const result = await handleGmailOAuthCallback({
      code: codeCheck && codeCheck.valid ? codeCheck.code : rawCode,
      state: rawState,
      error,
      errorDescription,
      browserBindingCookie,
      ipAddress: req.ip
    });

    res.status(result.status);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', buildGmailOAuthBindingClearCookie(isHttps));
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.send(
      renderGmailOAuthPopupHtml({
        success: result.success,
        connectionState: result.connectionState,
        senderEmail: result.senderEmail,
        errorCode: result.errorCode,
        message: result.message,
        openerOrigin: result.openerOrigin,
        allowedOrigins: [process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN, resolvedOrigin]
      })
    );
  }
);

rootRouter.post(
  '/system/email-config/admin',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
    const resolvedOrigin = resolvePublicRequestOrigin(req);
    const appOrigin =
      sanitizeTrustedAppOrigin(originHeader, [resolvedOrigin, process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
      resolvedOrigin;
    const transientGmailAccessToken =
      typeof req.headers['x-gmail-access-token'] === 'string' && req.headers['x-gmail-access-token'].trim().length >= 16
        ? req.headers['x-gmail-access-token'].trim()
        : undefined;

    const rawEmail =
      typeof req.body?.email === 'string'
        ? req.body.email.trim()
        : typeof req.body?.configuredEmail === 'string'
        ? req.body.configuredEmail.trim()
        : undefined;

    const out = await emailAuthService.requestAdminEmailVerificationOrChange({
      adminUser: req.user!,
      rawEmail,
      appOrigin,
      transientGmailAccessToken
    });

    if (!out.success) {
      return res.status(out.status || 400).json({
        success: false,
        ...(out.errorCode ? { errorCode: out.errorCode } : {}),
        ...(out.retryAfterSeconds ? { retryAfterSeconds: out.retryAfterSeconds } : {}),
        error: out.error,
        config: out.config,
        providerStatus: out.providerStatus,
        verificationEmailSent: Boolean(out.verificationEmailSent),
        deliveryError: out.deliveryError
      });
    }

    await AdminAuditService.record(
      expressD1Adapter,
      {
        actorUsername: req.user!.username,
        category: 'ADMIN_EMAIL',
        action: 'ADMIN_EMAIL_VERIFICATION_OR_CHANGE_REQUESTED',
        outcome: out.verificationEmailSent ? 'ALLOW' : 'DENY',
        ipAddress: req.ip,
        details: {
          configuredEmail: out.config?.configuredEmail,
          verificationEmailSent: Boolean(out.verificationEmailSent),
          provider: out.provider
        }
      },
      expressAuditForwarder
    );

    return res.json({
      success: true,
      config: out.config,
      providerStatus: out.providerStatus,
      verificationEmailSent: out.verificationEmailSent,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      message: `Ownership verification email dispatched to ${out.config?.configuredEmail}. Verify via the link to activate Administrator Email MFA.`
    });
  }
);

rootRouter.post(
  '/system/email-config/admin/direct-activate',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const rawEmail =
      typeof req.body?.email === 'string'
        ? req.body.email.trim()
        : typeof req.body?.configuredEmail === 'string'
        ? req.body.configuredEmail.trim()
        : undefined;
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : undefined;
    const adminSessionId = req.adminSessionId || req.session?.id;
    const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
    const resolvedOrigin = resolvePublicRequestOrigin(req);
    const appOrigin =
      sanitizeTrustedAppOrigin(originHeader, [resolvedOrigin, process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
      resolvedOrigin;
    const transientGmailAccessToken = req.header('X-Gmail-Access-Token')?.trim() || undefined;

    const out = await emailAuthService.directActivateAdminEmail({
      adminUser: req.user!,
      rawEmail,
      currentPassword,
      adminSessionId,
      appOrigin,
      transientGmailAccessToken,
      ipAddress: req.ip
    });
    if (!out.success) {
      return res.status(out.status || 400).json({
        success: false,
        ...(out.errorCode ? { errorCode: out.errorCode } : {}),
        ...(out.retryAfterSeconds ? { retryAfterSeconds: out.retryAfterSeconds } : {}),
        error: out.error,
        config: out.config,
        providerStatus: out.providerStatus,
        verificationEmailSent: Boolean(out.verificationEmailSent)
      });
    }
    await AdminAuditService.record(
      expressD1Adapter,
      {
        actorUsername: req.user!.username,
        category: 'ADMIN_EMAIL',
        action: 'ADMIN_EMAIL_DIRECT_LINK_DISPATCHED',
        outcome: 'ALLOW',
        ipAddress: req.ip,
        details: { configuredEmail: out.config?.configuredEmail, expiresInSeconds: out.expiresInSeconds || 600 }
      },
      expressAuditForwarder
    );
    return res.json({
      success: true,
      config: out.config,
      providerStatus: out.providerStatus,
      verificationEmailSent: true,
      provider: out.provider,
      providerMessageId: out.providerMessageId,
      expiresInSeconds: out.expiresInSeconds || 600,
      message: `Single-use 10-minute verification link dispatched to [${out.config?.configuredEmail}]. Open that link to activate Administrator Email MFA.`
    });
  }
);

rootRouter.get('/system/email-config/admin/verify', (req: Request, res: Response, next: any) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const queryToken = typeof req.query?.token === 'string' ? req.query.token.trim() : '';
  if (queryToken) {
    const out = emailAuthService.verifyOwnershipToken(queryToken);
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, errorCode: 'ADMIN_EMAIL_VERIFY_FAILED', error: out.error });
    }
    return res.json({
      success: true,
      requestType: out.requestType,
      username: out.username,
      maskedEmail: out.maskedEmail,
      requiresAdminApproval: out.requiresAdminApproval,
      message: `Administrator email ownership verified for ${out.maskedEmail}.`
    });
  }
  return authenticateMiddleware(req, res, () => {
    requireRole('Super Administrator', 'Security Administrator', 'Admin')(req, res, async () => {
      const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
      const resolvedOrigin = resolvePublicRequestOrigin(req);
      const appOrigin =
        sanitizeTrustedAppOrigin(originHeader, [resolvedOrigin, process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
        resolvedOrigin;
      const adminCfg = emailAuthService.getAdminEmailConfig();
      const providerStatus = await getLiveEmailProviderStatus(appOrigin);
      return res.json({
        success: true,
        ...adminCfg,
        providerStatus
      });
    });
  });
});

rootRouter.post('/system/email-config/admin/verify', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const bodyToken = typeof req.body?.token === 'string' ? req.body.token.trim() : typeof req.query?.token === 'string' ? req.query.token.trim() : '';
  if (bodyToken) {
    const out = emailAuthService.verifyOwnershipToken(bodyToken);
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, errorCode: 'ADMIN_EMAIL_VERIFY_FAILED', error: out.error });
    }
    return res.json({
      success: true,
      requestType: out.requestType,
      username: out.username,
      maskedEmail: out.maskedEmail,
      requiresAdminApproval: out.requiresAdminApproval,
      message: `Administrator email ownership verified for ${out.maskedEmail}.`
    });
  }

  return authenticateMiddleware(req, res, () => {
    requireRole('Super Administrator', 'Security Administrator', 'Admin')(req, res, async () => {
      const rawEmail =
        typeof req.body?.email === 'string'
          ? req.body.email.trim()
          : typeof req.body?.configuredEmail === 'string'
          ? req.body.configuredEmail.trim()
          : undefined;
      const originHeader = typeof req.headers['origin'] === 'string' ? req.headers['origin'].trim() : '';
      const resolvedOrigin = resolvePublicRequestOrigin(req);
      const appOrigin =
        sanitizeTrustedAppOrigin(originHeader, [resolvedOrigin, process.env.APP_URL, process.env.ZERO_TRUST_ORIGIN]) ||
        resolvedOrigin;
      const transientGmailAccessToken = req.header('X-Gmail-Access-Token')?.trim() || undefined;

      const out = await emailAuthService.requestAdminEmailVerificationOrChange({
        adminUser: req.user!,
        rawEmail,
        appOrigin,
        transientGmailAccessToken
      });
      if (!out.success) {
        return res.status(out.status || 400).json({
          success: false,
          ...(out.errorCode ? { errorCode: out.errorCode } : {}),
          ...(out.retryAfterSeconds ? { retryAfterSeconds: out.retryAfterSeconds } : {}),
          error: out.error,
          config: out.config,
          providerStatus: out.providerStatus,
          verificationEmailSent: Boolean(out.verificationEmailSent),
          provider: out.provider,
          deliveryError: out.deliveryError
        });
      }
      return res.json({
        success: true,
        config: out.config,
        providerStatus: out.providerStatus,
        verificationEmailSent: out.verificationEmailSent,
        provider: out.provider,
        providerMessageId: out.providerMessageId,
        message: `Ownership verification email dispatched to ${out.config?.configuredEmail}.`
      });
    });
  });
});

rootRouter.all('/system/email-config/admin/verify', (req: Request, res: Response) => {
  return res.status(405).json({
    success: false,
    errorCode: 'METHOD_NOT_ALLOWED',
    error: `Method ${req.method} is not allowed on /api/system/email-config/admin/verify. Use GET or POST.`
  });
});

rootRouter.all('/system/email-config/admin/direct-activate', (req: Request, res: Response) => {
  return res.status(405).json({
    success: false,
    errorCode: 'METHOD_NOT_ALLOWED',
    error: `Method ${req.method} is not allowed on /api/system/email-config/admin/direct-activate. Use POST.`
  });
});

rootRouter.all('/system/email-config/admin', (req: Request, res: Response) => {
  return res.status(405).json({
    success: false,
    errorCode: 'METHOD_NOT_ALLOWED',
    error: `Method ${req.method} is not allowed on /api/system/email-config/admin. Use GET or POST.`
  });
});

rootRouter.post(
  '/system/users/:username/renew-email-permission',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  (req: Request, res: Response) => {
    const durationDays = req.body?.durationDays !== undefined ? Number(req.body.durationDays) : 21;
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const out = emailAuthService.renewUserMonthlyEmailPermission({
      targetUsername: req.params.username,
      adminUser: req.user!,
      durationDays,
      reason,
      ipAddress: req.ip
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    return res.json({
      success: true,
      user: out.user,
      expiresAt: out.expiresAt,
      message: `Renewed 21-day personal email MFA permission for [${out.user?.username}] until ${out.expiresAt}.`
    });
  }
);

const VALID_EMAIL_QUEUE_STATUS_FILTERS = new Set(['ALL', 'PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']);

rootRouter.get(
  '/system/email-requests',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const rawStatus = typeof req.query?.status === 'string' ? req.query.status.trim().toUpperCase() : 'ALL';
    const status = rawStatus || 'ALL';
    if (!VALID_EMAIL_QUEUE_STATUS_FILTERS.has(status)) {
      return res.status(400).json({
        success: false,
        errorCode: 'INVALID_STATUS_FILTER',
        error: `Unsupported email queue status filter '${status}'.`
      });
    }
    const requests = emailAuthService.listEmailAssociationRequests({ status });
    const debugMeta = {
      route: '/api/system/email-requests',
      statusFilter: status,
      count: requests.length,
      contentType: 'application/json; charset=utf-8'
    };
    console.debug('[DEBUG] Refresh Email Queue JSON response:', debugMeta);
    logger.info('EMAIL_QUEUE_REFRESH', 'Returned email association queue as strict JSON.', {
      correlationId: req.traceId,
      metadata: debugMeta
    });
    return res.status(200).json({ success: true, requests });
  }
);

rootRouter.all('/system/email-requests', (req: Request, res: Response) => {
  return res.status(405).json({
    success: false,
    errorCode: 'METHOD_NOT_ALLOWED',
    error: `Method ${req.method} is not allowed on /api/system/email-requests. Use GET.`
  });
});

rootRouter.post(
  '/system/email-requests/:id/approve',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const out = emailAuthService.reviewEmailAssociationRequest({
      requestId: req.params.id,
      action: 'APPROVE',
      adminUser: req.user!,
      reason,
      ipAddress: req.ip
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    const transientGmailAccessToken =
      typeof req.headers['x-gmail-access-token'] === 'string' && req.headers['x-gmail-access-token'].trim().length >= 16
        ? req.headers['x-gmail-access-token'].trim()
        : undefined;
    const notify = await emailAuthService
      .notifyEmailReviewDecision({
        request: out.request,
        action: 'APPROVE',
        adminUsername: req.user!.username,
        reason,
        transientGmailAccessToken
      })
      .catch(() => ({ sent: false }));
    return res.json({
      success: true,
      request: out.request,
      notificationEmailSent: Boolean(notify.sent),
      notificationProvider: (notify as any).provider,
      notificationMessageId: (notify as any).providerMessageId,
      message: `Approved authentication email [${out.request?.requested_email}] for [${out.request?.username}].`
    });
  }
);

rootRouter.post(
  '/system/email-requests/:id/reject',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Admin'),
  async (req: Request, res: Response) => {
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const out = emailAuthService.reviewEmailAssociationRequest({
      requestId: req.params.id,
      action: 'REJECT',
      adminUser: req.user!,
      reason,
      ipAddress: req.ip
    });
    if (!out.success) {
      return res.status(out.status || 400).json({ success: false, error: out.error });
    }
    const transientGmailAccessToken =
      typeof req.headers['x-gmail-access-token'] === 'string' && req.headers['x-gmail-access-token'].trim().length >= 16
        ? req.headers['x-gmail-access-token'].trim()
        : undefined;
    const notify = await emailAuthService
      .notifyEmailReviewDecision({
        request: out.request,
        action: 'REJECT',
        adminUsername: req.user!.username,
        reason,
        transientGmailAccessToken
      })
      .catch(() => ({ sent: false }));
    return res.json({
      success: true,
      request: out.request,
      notificationEmailSent: Boolean(notify.sent),
      notificationProvider: (notify as any).provider,
      notificationMessageId: (notify as any).providerMessageId,
      message: `Rejected authentication email request [${out.request?.id}] for [${out.request?.username}]. Existing account factors preserved.`
    });
  }
);

rootRouter.get('/system/email-delivery-logs', authenticateMiddleware, (req: Request, res: Response) => {
  const limit = Math.min(200, Math.max(1, parseInt(String(req.query?.limit || '50'), 10) || 50));
  const records = emailAuthService.getEmailDeliveryLogs(req.user!, limit);
  return res.json({ success: true, records });
});

// 7. Session Revocation Routes
rootRouter.post(['/auth/revoke-session', '/system/sessions/revoke'], authenticateMiddleware, authController.revokeSession);

// 8. System Reset & Clear (Strict Admin RBAC + Production Fail-Closed + Explicit Confirmation)
function assertDestructiveDevActionAllowed(req: Request, res: Response, actionPath: string): boolean {
  if (CONFIG.IS_PROD || process.env.ENVIRONMENT === 'production') {
    auditRepository.record({
      username: req.user?.username || 'unknown',
      requested_function: actionPath,
      calculated_risk: 95,
      status: 'BLOCKED',
      reason: `[PRODUCTION SAFE-GUARD] Blocked destructive operation ${actionPath} in production runtime.`,
      verification_latency_ms: 0.5,
      event_type: 'SECURITY_POLICY_VIOLATION'
    });
    res.status(403).json({
      success: false,
      errorCode: 'DESTRUCTIVE_RESET_BLOCKED_IN_PRODUCTION',
      error: 'Destructive database reset and audit ledger clearing are disabled in production environments.'
    });
    return false;
  }

  const confirmed = req.body?.confirm === true || req.header('X-Confirm-Destructive-Action') === 'CONFIRM';
  if (!confirmed) {
    auditRepository.record({
      username: req.user?.username || 'unknown',
      requested_function: actionPath,
      calculated_risk: 60,
      status: 'BLOCKED',
      reason: `[CONFIRMATION REQUIRED] Blocked unconfirmed destructive operation ${actionPath}.`,
      verification_latency_ms: 0.4,
      event_type: 'SECURITY_POLICY_VIOLATION'
    });
    res.status(400).json({
      success: false,
      errorCode: 'DESTRUCTIVE_CONFIRMATION_REQUIRED',
      error: 'Explicit confirmation ({ confirm: true } or X-Confirm-Destructive-Action: CONFIRM) is required.'
    });
    return false;
  }

  return true;
}

rootRouter.post('/system/reset', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  if (!assertDestructiveDevActionAllowed(req, res, '/api/system/reset')) return;
  const actor = req.user!.username;
  userRepository.reset();
  policyRepository.reset();
  auditRepository.clear();
  sessionRepository.reset();
  db.reset();
  auditRepository.record({
    username: actor,
    requested_function: '/api/system/reset',
    calculated_risk: 25,
    status: 'ALLOWED',
    reason: `[SYSTEM RESET] Non-production baseline reset executed by Administrator [${actor}].`,
    verification_latency_ms: 1.0,
    event_type: 'SYSTEM_RESET_EXECUTED'
  });
  res.json({ success: true, message: 'Database reset to factory test seed baseline.', policyConfig: policyRepository.getPolicy() });
});

rootRouter.post('/system/clearLogs', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  if (!assertDestructiveDevActionAllowed(req, res, '/api/system/clearLogs')) return;
  const actor = req.user!.username;
  auditRepository.clear();
  db.clearLogs();
  auditRepository.record({
    username: actor,
    requested_function: '/api/system/clearLogs',
    calculated_risk: 25,
    status: 'ALLOWED',
    reason: `[AUDIT LEDGER CLEARED] Non-production log clear executed by Administrator [${actor}].`,
    verification_latency_ms: 0.8,
    event_type: 'AUDIT_LEDGER_CLEARED'
  });
  res.json({ success: true, message: 'Security audit logs cleared.' });
});

// 9. Rule Management
rootRouter.get('/system/rules', authenticateMiddleware, (req, res) => {
  res.json({ success: true, rules: policyRepository.getRules() });
});

rootRouter.post('/system/rules', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const current_function = typeof req.body?.current_function === 'string' ? req.body.current_function.trim() : '';
  const allowed_next_function = typeof req.body?.allowed_next_function === 'string' ? req.body.allowed_next_function.trim() : '';
  if (!current_function || !allowed_next_function) {
    return res.status(400).json({ error: 'Missing current_function or allowed_next_function' });
  }
  const fnPattern = /^[a-zA-Z][a-zA-Z0-9_-]{1,63}$/;
  if (!fnPattern.test(current_function) || !fnPattern.test(allowed_next_function)) {
    return res.status(400).json({
      error: 'Function names must match identifier pattern (2-64 alphanumeric, _ or - characters, starting with a letter).'
    });
  }
  if (current_function.toLowerCase() === allowed_next_function.toLowerCase()) {
    return res.status(400).json({ error: 'current_function and allowed_next_function cannot be identical.' });
  }
  if (req.body?.active !== undefined && typeof req.body.active !== 'boolean') {
    return res.status(400).json({ error: 'active must be a boolean value.' });
  }
  const active = typeof req.body?.active === 'boolean' ? req.body.active : true;
  try {
    const rule = policyRepository.addRule(current_function, allowed_next_function, active);
    const caller = req.user?.username || 'secops_admin';
    auditRepository.record({
      username: caller,
      requested_function: '/api/system/rules',
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `[RULE CREATED] Markov rule #${rule.id} (${rule.current_function} -> ${rule.allowed_next_function}) created with active=${rule.active ? 'ACTIVE' : 'PENDING_VERIFICATION'} by ${caller}.`,
      verification_latency_ms: 0.7,
      event_type: 'POLICY_UPDATED'
    });
    return res.json({ success: true, rule });
  } catch (err: any) {
    if (err instanceof DuplicateMarkovRuleError || /UNIQUE constraint/i.test(err?.message || '')) {
      return res.status(409).json({
        success: false,
        errorCode: 'DUPLICATE_RULE',
        error: err?.message || `Transition rule "${current_function} -> ${allowed_next_function}" already exists.`,
        ...(err?.existingRule ? { rule: err.existingRule } : {})
      });
    }
    return res.status(500).json({ success: false, error: err?.message || 'Failed to add Markov rule.' });
  }
});

rootRouter.patch('/system/rules/:id', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Valid numeric rule id is required.' });
  }
  if (req.body?.active !== undefined && typeof req.body.active !== 'boolean') {
    return res.status(400).json({ error: 'active must be a boolean value.' });
  }
  if (req.body?.expectedActive !== undefined && typeof req.body.expectedActive !== 'boolean') {
    return res.status(400).json({ error: 'expectedActive must be a boolean value when provided.' });
  }
  const active = typeof req.body?.active === 'boolean' ? req.body.active : undefined;
  const expectedActive = typeof req.body?.expectedActive === 'boolean' ? req.body.expectedActive : undefined;
  try {
    const rule = policyRepository.setRuleActive(id, active, expectedActive);
    if (!rule) {
      return res.status(404).json({ error: 'Rule not found.' });
    }
    const caller = req.user?.username || 'secops_admin';
    auditRepository.record({
      username: caller,
      requested_function: `/api/system/rules/${id}`,
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `[RULE STATUS MUTATION] Markov rule #${id} (${rule.current_function} -> ${rule.allowed_next_function}) set to ${rule.active ? 'ACTIVE' : 'PENDING_VERIFICATION'} by ${caller}.`,
      verification_latency_ms: 0.6,
      event_type: 'POLICY_UPDATED'
    });
    return res.json({ success: true, rule });
  } catch (err: any) {
    if (err instanceof ConcurrentPolicyConflictError) {
      return res.status(409).json({
        success: false,
        errorCode: err.errorCode,
        error: err.message,
        rule: err.currentState
      });
    }
    return res.status(500).json({ success: false, error: err?.message || 'Failed to update rule status.' });
  }
});

rootRouter.delete('/system/rules/:id', authenticateMiddleware, requireRole('Super Administrator', 'Security Administrator', 'Admin'), (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Valid numeric rule id is required.' });
  }
  const out = policyRepository.deleteRuleWithInfo(id);
  if (!out.deleted || !out.rule) {
    return res.status(404).json({ error: 'Rule not found.' });
  }
  const caller = req.user?.username || 'secops_admin';
  auditRepository.record({
    username: caller,
    requested_function: `/api/system/rules/${id}`,
    calculated_risk: 0,
    status: 'ALLOWED',
    reason: `[RULE DELETED] Markov rule #${id} (${out.rule.current_function} -> ${out.rule.allowed_next_function}) removed by ${caller}.`,
    verification_latency_ms: 0.6,
    event_type: 'POLICY_UPDATED'
  });
  return res.json({ success: true, rule: out.rule });
});

// 10. AI Threat Sentinel Routes
rootRouter.post('/security/ai-threat-scan', authenticateMiddleware, threatController.scanPayload);
rootRouter.get('/security/ai-threats', authenticateMiddleware, threatController.getAlerts);

// 11. Security Viva Drills (Authenticated)
rootRouter.post('/security/fail-closed-drill', authenticateMiddleware, async (req: Request, res: Response) => {
  const timerStart = performance.now();
  const caller = req.user!;
  const canSpecifyOther = ADMIN_ROLES.has(caller.role) || caller.role === 'Security Analyst';
  const targetUser = (canSpecifyOther && typeof req.body?.username === 'string' && req.body.username.trim())
    ? req.body.username.trim()
    : caller.username;
  const simulatedErrorType = req.body.errorType || 'KMS_SECRET_DECRYPTION_TIMEOUT';
  const latencyMs = Number((performance.now() - timerStart).toFixed(3));

  res.setHeader('X-Verification-Latency-MS', latencyMs.toString());
  res.setHeader('Server-Timing', `security-verify;dur=${latencyMs};desc="Fail-Closed Exception Drill"`);

  const failClosedReason = `[FAIL-CLOSED EXCEPTION] Simulated critical security pipeline failure: ${simulatedErrorType}. Handled with fail-closed guarantee: assigned 100% CRITICAL risk score and returned 403 Forbidden.`;
  auditRepository.record({
    username: targetUser,
    requested_function: '/api/test/fail-closed-drill',
    calculated_risk: 100,
    status: 'BLOCKED',
    reason: failClosedReason,
    verification_latency_ms: latencyMs,
    event_type: 'SECURITY_EXCEPTION_FAIL_CLOSED'
  });

  return res.status(403).json({
    success: false,
    drill: 'FAIL_CLOSED_EXCEPTION_HANDLING',
    error: 'Security Verification Pipeline Exception [FAIL_CLOSED]: Request blocked by Zero-Trust fail-closed security architecture.',
    metrics: {
      riskScore: 100,
      status: 'BLOCKED',
      threatReason: failClosedReason,
      verification_latency_ms: latencyMs,
      eventType: 'SECURITY_EXCEPTION_FAIL_CLOSED',
      failClosed: true
    }
  });
});

rootRouter.post('/security/rate-limit-drill', authenticateMiddleware, async (req: Request, res: Response) => {
  const timerStart = performance.now();
  const caller = req.user!;
  const canSpecifyOther = ADMIN_ROLES.has(caller.role) || caller.role === 'Security Analyst';
  const targetUser = (canSpecifyOther && typeof req.body?.username === 'string' && req.body.username.trim())
    ? req.body.username.trim()
    : caller.username;

  // Seed 11 rapid requests in audit ledger
  for (let i = 0; i < 11; i++) {
    auditRepository.record({
      username: targetUser,
      requested_function: '/api/getDashboardMetrics',
      calculated_risk: 25,
      status: 'ALLOWED',
      reason: `Burst test packet #${i + 1}`,
      verification_latency_ms: 0.35,
      event_type: i >= 10 ? 'ABNORMAL_REQUEST_RATE' : 'STANDARD_VERIFICATION'
    });
  }

  const recentCount = auditRepository.getRecentUserRequestCount(targetUser, 60000);
  const latencyMs = Number((performance.now() - timerStart).toFixed(3));
  res.setHeader('X-Verification-Latency-MS', latencyMs.toString());

  const ratePenalty = recentCount > 10 ? 20 : 0;
  const user = userRepository.findByUsername(targetUser) || { base_risk_score: 20 };
  const calculatedRisk = Math.min(user.base_risk_score + ratePenalty, 100);

  const rateReason = `[RATE MONITOR] ABNORMAL_REQUEST_RATE: Frequency exceeded threshold (${recentCount} req/60s > 10 req/min). Applied +20 risk penalty.`;
  auditRepository.record({
    username: targetUser,
    requested_function: '/api/getDashboardMetrics',
    calculated_risk: calculatedRisk,
    status: calculatedRisk >= policyRepository.getPolicy().maxRiskThreshold ? 'BLOCKED' : 'ALLOWED',
    reason: rateReason,
    verification_latency_ms: latencyMs,
    event_type: 'ABNORMAL_REQUEST_RATE'
  });

  return res.json({
    success: true,
    drill: 'DYNAMIC_RATE_LIMITING_CHECK',
    user: targetUser,
    recentRequestsCount: recentCount,
    threshold: 10,
    rateLimitExceeded: true,
    ratePenaltyAdded: 20,
    baseRisk: user.base_risk_score,
    totalCalculatedRisk: calculatedRisk,
    eventType: 'ABNORMAL_REQUEST_RATE',
    verification_latency_ms: latencyMs,
    message: `Dynamic rate limit triggered: ${recentCount} requests detected within 60s window. +20 risk score applied.`
  });
});

// 12. Registration & Authentication Routes
rootRouter.post('/register', authController.register);
rootRouter.post('/login', loginRateLimitMiddleware, authController.login);
rootRouter.post('/auth/mfa/verify', authController.verifyMfa);
rootRouter.post('/auth/mfa/email/send', authController.sendEmailMfaOtp);
rootRouter.post('/auth/mfa/enroll-challenge', authController.enrollChallenge);
rootRouter.post('/auth/mfa/dispatch-payload', authController.prepareGmailDispatch);
rootRouter.post('/auth/mfa/gmail-dispatch-audit', authController.gmailDispatchAudit);
rootRouter.post('/auth/mfa/setup', authenticateMiddleware, authController.setupMfa);
rootRouter.post('/auth/mfa/totp/enroll-start', authenticateMiddleware, authController.startTotpEnrollment);
rootRouter.post('/auth/mfa/totp/confirm', authenticateMiddleware, authController.confirmTotpEnrollment);
rootRouter.post('/auth/mfa/totp/import', authenticateMiddleware, authController.importTotpSecret);
rootRouter.post('/auth/mfa/totp/remove', authenticateMiddleware, authController.removeTotpFactor);
rootRouter.post('/auth/mfa/recovery/regenerate', authenticateMiddleware, authController.regenerateRecoveryCodes);
rootRouter.post('/auth/mfa/recovery/notify-admin', authenticateMiddleware, authController.notifyAdminRecovery);
rootRouter.all('/auth/mfa/recovery/notify-admin', (req: Request, res: Response) => {
  return res.status(405).json({
    success: false,
    errorCode: 'METHOD_NOT_ALLOWED',
    error: `Method ${req.method} is not allowed on /api/auth/mfa/recovery/notify-admin. Use POST.`
  });
});
rootRouter.post('/auth/email/verify-ownership', authController.verifyEmailOwnership);
rootRouter.get('/auth/email/verify-ownership', authController.verifyEmailOwnership);
rootRouter.get('/auth/email/status', authenticateMiddleware, authController.getMyEmailStatus);
rootRouter.post('/auth/email/change-request', authenticateMiddleware, authController.requestEmailChange);
rootRouter.post('/auth/email/request-monthly-renewal', authenticateMiddleware, authController.requestMonthlyEmailRenewal);
rootRouter.post('/auth/email/resend-verification', authenticateMiddleware, authController.resendEmailVerification);
rootRouter.get('/auth/email/provider-status', authController.getEmailProviderStatus);
rootRouter.post('/auth/email/connectivity-test', authenticateMiddleware, authController.runSmtpConnectivityTest);

rootRouter.post('/auth/mfa/send-sms', (req: Request, res: Response) => {
  return res.status(501).json({
    success: false,
    error: 'SMS carrier gateway is not configured in this deployment. Please use RFC 6238 Authenticator TOTP or single-use recovery codes.'
  });
});

const REGISTERED_OPERATIONAL_ROUTES = new Set([
  'getdashboardmetrics',
  'viewsecuritylogs',
  'viewauditevents',
  'deployworkercode',
  'updatesystempolicy',
  'rotateencryptionkeys',
  'purgecoldstoragebackups',
  'simulate-exception'
]);

function isRegisteredOperationalRoute(routeParam: string | undefined, req: Request): boolean {
  const clean = typeof routeParam === 'string' ? routeParam.trim().toLowerCase() : '';
  if (!clean) return false;
  if (req.headers['x-simulate-fault'] === 'true') return true;
  if (REGISTERED_OPERATIONAL_ROUTES.has(clean)) return true;
  if (functionRepository.findBySlug(clean)) return true;
  try {
    const row = db
      .prepare('SELECT id FROM functions WHERE LOWER(slug) = LOWER(?) AND is_active = 1 LIMIT 1')
      .bind(clean)
      .first<any>();
    return Boolean(row);
  } catch {
    return false;
  }
}

// 13. Operational Serverless Function Endpoints Intercepted by Verification Pipeline
rootRouter.all(
  '/:route',
  (req: Request, _res: Response, next: NextFunction) => {
    if (!isRegisteredOperationalRoute(req.params.route, req)) {
      return next('route');
    }
    return next();
  },
  authenticateMiddleware,
  async (req: Request, res: Response) => {
  const timerStart = req.startTime || performance.now();
  const route = req.params.route;
  const path = `/api/${route}`;
  const user = req.user!;

  // Fail-closed drill check
  if (route === 'simulate-exception' || req.headers['x-simulate-fault'] === 'true') {
    throw new Error('Simulated hardware security module (HSM) decryption timeout in verification pipeline');
  }

  const rawToken = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7).trim()
    : undefined;
  const sessionEpoch = req.session?.revocation_epoch;
  const adminSessionId = req.adminSessionId || req.header('X-Admin-Session-ID')?.trim();

  const preEpochCheck = verificationService.verifySessionEpochContext({
    token: rawToken,
    sessionEpoch,
    adminSessionId
  });
  if (!preEpochCheck.valid) {
    return res.status(401).json({
      success: false,
      revoked: true,
      errorCode: preEpochCheck.errorCode || 'ADMIN_SESSION_REVOKED',
      error: preEpochCheck.error || 'Session revoked or superseded by global panic epoch.',
      currentEpoch: preEpochCheck.currentEpoch
    });
  }

  const verdict = verificationService.evaluateInvocation({
    user,
    targetFunction: path,
    payloadStr: JSON.stringify(req.body || {}),
    token: rawToken,
    requestId: (req as any).requestId || (req.headers['x-request-id'] as string | undefined),
    ipAddress: req.ip,
    timerStart
  });

  const postEpochCheck = verificationService.verifySessionEpochContext({
    token: rawToken,
    sessionEpoch,
    adminSessionId
  });
  if (!postEpochCheck.valid) {
    return res.status(401).json({
      success: false,
      revoked: true,
      errorCode: postEpochCheck.errorCode || 'ADMIN_SESSION_REVOKED',
      error: postEpochCheck.error || 'Session invalidated immediately prior to operational execution.',
      currentEpoch: postEpochCheck.currentEpoch
    });
  }

  const latencyMs = verdict.verificationLatencyMs;
  res.setHeader('X-Verification-Latency-MS', latencyMs.toString());
  res.setHeader('X-Verification-Decision', verdict.decision);
  res.setHeader('Server-Timing', `verify;dur=${latencyMs};desc="Security Verification Pipeline"`);

  if (verdict.decision !== 'ALLOW') {
    return res.status(403).json({
      error: `Access Suspended: Risk Metric (${verdict.compositeRisk}%) Exceeds Safe Boundary.`,
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'BLOCKED',
        threatReason: verdict.reason,
        baseRisk: verdict.baseRisk,
        penalty: verdict.sequencePenalty,
        ratePenalty: verdict.ratePenalty,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  // Dispatch specific functional responses
  if (path === '/api/getDashboardMetrics') {
    return res.json({
      message: 'Metrics loaded successfully from edge cluster.',
      data: {
        status: 'Active Secure',
        integrity: '100%',
        serverTime: new Date().toISOString(),
        activeNodes: 4,
        protectionLevel: 'High Grade Interceptor',
        verificationLatencyMs: latencyMs
      },
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/viewAuditEvents') {
    const events = OPS_VIEW_ROLES.has(user.role)
      ? auditRepository.getEvents(50)
      : (db
          .prepare('SELECT * FROM audit_events WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT 50')
          .bind(user.username)
          .all().results as any[]);
    return res.json({
      message: 'High-assurance audit_events entries retrieved with high-resolution latency verification metrics.',
      auditEvents: events,
      systemLogs: events,
      scopedToCaller: !OPS_VIEW_ROLES.has(user.role),
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/viewSecurityLogs') {
    const events = OPS_VIEW_ROLES.has(user.role)
      ? auditRepository.getEvents(50)
      : (db
          .prepare('SELECT * FROM audit_events WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT 50')
          .bind(user.username)
          .all().results as any[]);
    return res.json({
      message: 'Cryptographic ledger entries retrieved.',
      systemLogs: events,
      auditEvents: events,
      scopedToCaller: !OPS_VIEW_ROLES.has(user.role),
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/deployWorkerCode') {
    return res.json({
      message: 'Serverless Worker Bundle deployed successfully to Global Edge.',
      data: {
        bundleId: `wrangler_build_${Date.now().toString(36)}`,
        targetZone: 'ap-south-1 (Cloudflare Global Edge Cluster)',
        coldStartMs: 3.8,
        activeReplicas: 16,
        status: 'DEPLOYED_STABLE',
        verificationLatencyMs: latencyMs
      },
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/rotateEncryptionKeys') {
    return res.json({
      message: 'Edge KMS Master Encryption Keys rotated successfully.',
      data: {
        previousKeyId: 'kms-edge-2024-v1',
        newKeyId: `kms-edge-2026-v2-${Date.now().toString(36)}`,
        algorithm: 'AES-256-GCM / HMAC-SHA256',
        status: 'ROTATED',
        verificationLatencyMs: latencyMs
      },
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/updateSystemPolicy') {
    return res.json({
      message: 'Enterprise Zero-Trust Policy rules updated and propagated.',
      data: {
        policyVersion: 'v2.4.0-STABLE',
        enforcementMode: 'ACTIVE_BLOCKING',
        verificationLatencyMs: latencyMs
      },
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  if (path === '/api/purgeColdStorageBackups') {
    return res.json({
      message: 'Stale cold storage backups purged.',
      data: {
        purgedSnapshotId: 'snap-archive-9912',
        reclaimedBytes: '4.8 GB',
        verificationLatencyMs: latencyMs
      },
      metrics: {
        riskScore: verdict.compositeRisk,
        status: 'ALLOWED',
        threatReason: verdict.reason,
        verification_latency_ms: latencyMs,
        eventType: verdict.eventType
      }
    });
  }

  return res.json({
    message: 'Requested operational function executed safely without errors.',
    executedPath: path,
    metrics: {
      riskScore: verdict.compositeRisk,
      status: 'ALLOWED',
      threatReason: verdict.reason,
      verification_latency_ms: latencyMs,
      eventType: verdict.eventType
    }
  });
});

// Terminal JSON 404 handler for any unmatched multi-segment /api/* path (never fall through to SPA HTML)
rootRouter.use((req: Request, res: Response) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(404).json({
    success: false,
    errorCode: 'API_ROUTE_NOT_FOUND',
    error: `API endpoint not found: ${req.method} ${req.originalUrl}`
  });
});

export default rootRouter;
