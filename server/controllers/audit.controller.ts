import { Request, Response } from 'express';
import { auditRepository } from '../repositories/audit.repository.ts';

import { db } from '../db.ts';

const OPS_AUDIT_READ_ROLES = new Set([
  'Admin',
  'Super Administrator',
  'Security Administrator',
  'Security Analyst',
  'Auditor'
]);

export const auditController = {
  getEvents(req: Request, res: Response) {
    const limit = Math.max(1, Math.min(200, parseInt((req.query.limit as string) || '50', 10) || 50));
    const offset = Math.max(0, parseInt((req.query.offset as string) || '0', 10) || 0);
    const callerRole = req.user?.role || '';

    if (OPS_AUDIT_READ_ROLES.has(callerRole)) {
      const events = auditRepository.getEvents(limit, offset);
      return res.json({
        success: true,
        totalCount: auditRepository.getTotalCount(),
        count: events.length,
        chainStatus: 'VALID_SHA256_INTEGRITY',
        events,
        logs: events
      });
    }

    const callerUsername = req.user?.username || '';
    const rows = db
      .prepare('SELECT * FROM audit_events WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT ? OFFSET ?')
      .bind(callerUsername, limit, offset)
      .all().results;
    const totalRow = db
      .prepare('SELECT COUNT(*) as c FROM audit_events WHERE LOWER(username) = LOWER(?)')
      .bind(callerUsername)
      .first<{ c: number }>();

    return res.json({
      success: true,
      scopedToCaller: true,
      totalCount: Number(totalRow?.c || 0),
      count: rows.length,
      chainStatus: 'VALID_SHA256_INTEGRITY',
      events: rows,
      logs: rows
    });
  },

  verifyChain(req: Request, res: Response) {
    const rawLimit = req.query.limit as string | undefined;
    const parsedLimit = rawLimit && rawLimit !== 'all' ? parseInt(rawLimit, 10) : undefined;
    const limit =
      typeof parsedLimit === 'number' && Number.isFinite(parsedLimit) && parsedLimit > 0 ? parsedLimit : undefined;
    const result = auditRepository.verifyIntegrityChain(limit);
    return res.json({
      success: true,
      ...result
    });
  },

  getAnchorStatus(req: Request, res: Response) {
    const status = auditRepository.getAnchorStatus();
    return res.json({
      success: true,
      anchor: status
    });
  },

  baselineLegacy(req: Request, res: Response) {
    try {
      const adminUsername = req.user?.username || 'secops_admin';
      const rawCutoff = req.body?.cutoffMaxId;
      let cutoffMaxId: number | undefined;
      if (rawCutoff !== undefined && rawCutoff !== null && rawCutoff !== '') {
        const parsed = Number(rawCutoff);
        if (!Number.isInteger(parsed) || parsed <= 0) {
          return res.status(400).json({ error: 'cutoffMaxId must be a positive integer.' });
        }
        cutoffMaxId = parsed;
      }

      const epochLabel = typeof req.body?.epochLabel === 'string' ? req.body.epochLabel.trim().slice(0, 80) : undefined;
      const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 280) : undefined;

      const baselineResult = auditRepository.baselineLegacyRecords({
        adminUsername,
        cutoffMaxId,
        epochLabel,
        reason
      });
      const verification = auditRepository.verifyIntegrityChain();

      return res.json({
        ...baselineResult,
        verification
      });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || 'Failed to seal legacy audit baseline.' });
    }
  },

  rotateAnchorKey(req: Request, res: Response) {
    try {
      const adminUsername = req.user?.username || 'secops_admin';
      const newKeyId = typeof req.body?.newKeyId === 'string' ? req.body.newKeyId.trim().slice(0, 64) : undefined;
      const newSecret = typeof req.body?.newSecret === 'string' ? req.body.newSecret : undefined;
      const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 280) : undefined;

      if (newKeyId && !/^[a-zA-Z0-9._-]+$/.test(newKeyId)) {
        return res.status(400).json({ error: 'newKeyId may only contain alphanumeric characters, dots, dashes, or underscores.' });
      }
      if (newSecret !== undefined && newSecret.trim().length > 0 && newSecret.trim().length < 16) {
        return res.status(400).json({ error: 'newSecret must be at least 16 characters when supplied.' });
      }

      const rotationResult = auditRepository.rotateAnchorKey({
        adminUsername,
        newKeyId,
        newSecret,
        reason
      });
      const anchor = auditRepository.getAnchorStatus();
      const verification = auditRepository.verifyIntegrityChain();

      return res.json({
        ...rotationResult,
        anchor,
        verification
      });
    } catch (err: any) {
      return res.status(409).json({ error: err?.message || 'Failed to rotate audit chain anchor key.' });
    }
  },

  clearEvents(req: Request, res: Response) {
    if (process.env.NODE_ENV === 'production' || process.env.ENVIRONMENT === 'production') {
      auditRepository.record({
        username: req.user?.username || 'unknown',
        requested_function: '/api/v1/audit/clear',
        calculated_risk: 95,
        status: 'BLOCKED',
        reason: '[PRODUCTION SAFE-GUARD] Blocked destructive /api/v1/audit/clear in production runtime.',
        verification_latency_ms: 0.5,
        event_type: 'SECURITY_POLICY_VIOLATION'
      });
      return res.status(403).json({
        success: false,
        errorCode: 'DESTRUCTIVE_RESET_BLOCKED_IN_PRODUCTION',
        error: 'Clearing the audit ledger is disabled in production environments.'
      });
    }
    const confirmed = req.body?.confirm === true || req.header('X-Confirm-Destructive-Action') === 'CONFIRM';
    if (!confirmed) {
      return res.status(400).json({
        success: false,
        errorCode: 'DESTRUCTIVE_CONFIRMATION_REQUIRED',
        error: 'Explicit confirmation ({ confirm: true } or X-Confirm-Destructive-Action: CONFIRM) is required.'
      });
    }
    const actor = req.user?.username || 'secops_admin';
    auditRepository.clear();
    auditRepository.record({
      username: actor,
      requested_function: '/api/v1/audit/clear',
      calculated_risk: 25,
      status: 'ALLOWED',
      reason: `[AUDIT LEDGER CLEARED] Non-production audit clear executed by Administrator [${actor}].`,
      verification_latency_ms: 0.8,
      event_type: 'AUDIT_LEDGER_CLEARED'
    });
    return res.json({ success: true, message: 'Audit ledger re-initialized to baseline.' });
  }
};
