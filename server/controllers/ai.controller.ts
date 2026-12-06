import { Request, Response } from 'express';
import { auditRepository } from '../repositories/audit.repository.ts';
import { policyRepository } from '../repositories/policy.repository.ts';
import { userRepository } from '../repositories/user.repository.ts';
import { verificationService } from '../services/verification.service.ts';
import { aiSecurityService, AiConfigError, AiUpstreamError } from '../services/aiSecurity.service.ts';
import { redactSensitiveAuthText } from '../../src/utils/gmailOAuthCrypto.ts';

const MAX_AI_PAYLOAD_LENGTH = 16000;

function summarizeEndpointTelemetry(logs: ReturnType<typeof auditRepository.getEvents>) {
  const byEndpoint = new Map<string, { blockedHits: number; totalHits: number; riskSum: number }>();
  for (const log of logs) {
    const fn = log.requested_function || '/api/unknown';
    const cur = byEndpoint.get(fn) || { blockedHits: 0, totalHits: 0, riskSum: 0 };
    cur.totalHits++;
    if (log.status === 'BLOCKED') cur.blockedHits++;
    cur.riskSum += Number(log.calculated_risk || 0);
    byEndpoint.set(fn, cur);
  }
  return Array.from(byEndpoint.entries())
    .map(([endpoint, v]) => ({
      endpoint,
      blockedHits: v.blockedHits,
      totalHits: v.totalHits,
      avgRisk: v.totalHits > 0 ? Math.round(v.riskSum / v.totalHits) : 0
    }))
    .sort((a, b) => b.blockedHits - a.blockedHits || b.avgRisk - a.avgRisk)
    .slice(0, 8);
}

function sendAiError(res: Response, err: any) {
  if (err instanceof AiConfigError) {
    return res.status(503).json({
      success: false,
      errorCode: err.code,
      configured: false,
      error: redactSensitiveAuthText(err.message)
    });
  }
  if (err instanceof AiUpstreamError) {
    return res.status(err.statusCode).json({
      success: false,
      errorCode: err.code,
      error: redactSensitiveAuthText(err.message)
    });
  }
  return res.status(500).json({
    success: false,
    errorCode: 'AI_INTERNAL_ERROR',
    error: redactSensitiveAuthText(err?.message || 'Unexpected AI security service failure')
  });
}

export const aiController = {
  getStatus(req: Request, res: Response) {
    const status = aiSecurityService.getStatus();
    return res.json({
      success: true,
      ...status
    });
  },

  async inspectPayload(req: Request, res: Response) {
    const { payload, sourceUser } = req.body || {};
    if (typeof payload !== 'string' || !payload.trim()) {
      return res.status(400).json({ error: 'Payload must be a non-empty string.' });
    }
    if (payload.length > MAX_AI_PAYLOAD_LENGTH) {
      return res.status(400).json({ error: `Payload exceeds ${MAX_AI_PAYLOAD_LENGTH} character inspection limit.` });
    }

    const caller = req.user!;
    const effectiveUser =
      typeof sourceUser === 'string' && sourceUser.trim() && (caller.role === 'Admin' || caller.role === 'Super Administrator' || caller.role === 'Security Administrator')
        ? sourceUser.trim()
        : caller.username;

    const baseline = verificationService.scanThreatVectors(payload);

    try {
      const start = performance.now();
      const analysis = await aiSecurityService.inspectPayload({
        payload,
        sourceUser: effectiveUser,
        deterministicBaseline: {
          threatDetected: baseline.threatDetected,
          threatCategory: baseline.threatCategory,
          severity: baseline.severity,
          riskScore: baseline.penaltyScore,
          matchedIndicators: baseline.matchedIndicators
        }
      });
      const latencyMs = Number((performance.now() - start).toFixed(3));

      auditRepository.record({
        username: caller.username,
        requested_function: '/api/v1/ai/inspect-payload',
        calculated_risk: analysis.threatDetected ? analysis.riskScore : 15,
        status: analysis.threatDetected && analysis.riskScore >= 75 ? 'BLOCKED' : 'ALLOWED',
        reason: `[GEMINI AI INSPECT] Category=${analysis.threatCategory} Severity=${analysis.severity} Confidence=${analysis.confidencePct}%`,
        verification_latency_ms: latencyMs,
        event_type: analysis.threatDetected ? `AI_${analysis.threatCategory}` : 'AI_INSPECT_CLEAR'
      });

      return res.json({
        success: true,
        analysis,
        deterministicBaseline: baseline
      });
    } catch (err: any) {
      return sendAiError(res, err);
    }
  },

  async triageStream(req: Request, res: Response) {
    const focusPrompt = typeof req.body?.focusPrompt === 'string' ? req.body.focusPrompt : undefined;
    if (focusPrompt && focusPrompt.length > 1500) {
      return res.status(400).json({ error: 'focusPrompt exceeds 1500 characters.' });
    }

    // Check API key before switching response headers to SSE so missing key cleanly returns 503 JSON
    const status = aiSecurityService.getStatus();
    if (!status.configured) {
      return res.status(503).json({
        success: false,
        errorCode: 'GEMINI_API_KEY_MISSING',
        configured: false,
        error: status.message
      });
    }

    const recentLogs = auditRepository.getEvents(120);
    const daily7DaySeries = auditRepository.getDailyActivitySeries(7);
    const policy = policyRepository.getPolicy();
    const incidents = auditRepository.getIncidents();
    const chainCheck = auditRepository.verifyIntegrityChain(100);

    const recentBlockedSamples = recentLogs
      .filter((l) => l.status === 'BLOCKED')
      .slice(0, 12)
      .map((l) => ({
        timestamp: l.timestamp,
        username: l.username,
        endpoint: l.requested_function,
        risk: l.calculated_risk,
        eventType: l.event_type || 'BLOCKED',
        reason: l.reason.slice(0, 180)
      }));

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const writeEvent = (event: string, data: Record<string, any>) => {
      res.write(`event: ${event}\n`);
      res.write(`data: ${JSON.stringify(data)}\n\n`);
    };

    try {
      writeEvent('meta', {
        model: status.model,
        startedAt: new Date().toISOString(),
        evaluatedEvents: recentLogs.length
      });

      await aiSecurityService.streamThreatTriage(
        {
          focusPrompt,
          telemetrySummary: {
            totalRecentEvents: recentLogs.length,
            blockedRecentEvents: recentLogs.filter((l) => l.status === 'BLOCKED').length,
            topAttackedEndpoints: summarizeEndpointTelemetry(recentLogs),
            recentBlockedSamples,
            daily7DaySeries,
            openIncidentsCount: incidents.filter((i) => i.status === 'OPEN' || i.status === 'INVESTIGATING').length,
            policy,
            chainIntact: chainCheck.chainIntact
          }
        },
        (textDelta) => {
          writeEvent('chunk', { text: textDelta });
        }
      );

      auditRepository.record({
        username: req.user!.username,
        requested_function: '/api/v1/ai/triage-stream',
        calculated_risk: 10,
        status: 'ALLOWED',
        reason: `[GEMINI AI TRIAGE] Real-time SSE triage executed over ${recentLogs.length} audit events.`,
        verification_latency_ms: 1.0,
        event_type: 'AI_TRIAGE_STREAM'
      });

      writeEvent('done', { completedAt: new Date().toISOString() });
      res.end();
    } catch (err: any) {
      writeEvent('error', {
        error: redactSensitiveAuthText(err?.message || 'Gemini triage stream failed'),
        errorCode: err?.code || 'GEMINI_UPSTREAM_ERROR'
      });
      res.end();
    }
  },

  async advisePolicies(req: Request, res: Response) {
    const recentLogs = auditRepository.getEvents(200);
    const rules = policyRepository.getRules();
    const policy = policyRepository.getPolicy();
    const daily7DaySeries = auditRepository.getDailyActivitySeries(7);

    const sequenceViolationsCount = recentLogs.filter((l) =>
      String(l.event_type || '').includes('SEQUENCE') || l.reason.toLowerCase().includes('sequence')
    ).length;
    const rbacViolationsCount = recentLogs.filter((l) =>
      String(l.event_type || '').includes('RBAC') || l.reason.toLowerCase().includes('rbac')
    ).length;
    const rateLimitViolationsCount = recentLogs.filter((l) =>
      String(l.event_type || '').includes('RATE') || l.reason.toLowerCase().includes('rate')
    ).length;

    try {
      const recommendation = await aiSecurityService.advisePolicies({
        policy,
        rules: rules.map((r) => ({ current_function: r.current_function, allowed_next_function: r.allowed_next_function })),
        telemetrySummary: {
          totalEvents: recentLogs.length,
          blockedEvents: recentLogs.filter((l) => l.status === 'BLOCKED').length,
          topAttackedEndpoints: summarizeEndpointTelemetry(recentLogs),
          daily7DaySeries,
          sequenceViolationsCount,
          rbacViolationsCount,
          rateLimitViolationsCount
        }
      });

      auditRepository.record({
        username: req.user!.username,
        requested_function: '/api/v1/ai/policy-advisor',
        calculated_risk: 12,
        status: 'ALLOWED',
        reason: `[GEMINI POLICY ADVISOR] Posture=${recommendation.postureRating}, SuggestedCutoff=${recommendation.recommendedMaxRiskThreshold}%`,
        verification_latency_ms: 1.0,
        event_type: 'AI_POLICY_ADVISOR'
      });

      return res.json({
        success: true,
        recommendation
      });
    } catch (err: any) {
      return sendAiError(res, err);
    }
  },

  async executiveBrief(req: Request, res: Response) {
    const users = userRepository.findAllSanitized();
    const recentLogs = auditRepository.getEvents(200);
    const policy = policyRepository.getPolicy();
    const daily7DaySeries = auditRepository.getDailyActivitySeries(7);
    const chain = auditRepository.verifyIntegrityChain(200);

    const latencies = recentLogs
      .map((l) => l.verification_latency_ms)
      .filter((n): n is number => typeof n === 'number' && n > 0);
    const avgLatencyMs = latencies.length > 0
      ? Number((latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(3))
      : 0;

    try {
      const brief = await aiSecurityService.generateExecutiveBrief({
        telemetrySummary: {
          totalUsers: users.length,
          totalEvents: recentLogs.length,
          blockedEvents: recentLogs.filter((l) => l.status === 'BLOCKED').length,
          avgLatencyMs,
          topAttackedEndpoints: summarizeEndpointTelemetry(recentLogs),
          daily7DaySeries,
          verificationStatus: chain.verificationStatus || 'UNKNOWN',
          chainIntact: chain.chainIntact,
          anchorVerified: Boolean(chain.anchorVerified),
          policy
        }
      });

      auditRepository.record({
        username: req.user!.username,
        requested_function: '/api/v1/ai/executive-brief',
        calculated_risk: 10,
        status: 'ALLOWED',
        reason: `[GEMINI CISO BRIEF] Generated executive posture brief (${brief.defconAssessment}).`,
        verification_latency_ms: 1.0,
        event_type: 'AI_EXECUTIVE_BRIEF'
      });

      return res.json({
        success: true,
        brief
      });
    } catch (err: any) {
      return sendAiError(res, err);
    }
  }
};
