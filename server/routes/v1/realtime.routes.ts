import { Router, Request, Response } from 'express';
import { auditRepository } from '../../repositories/audit.repository.ts';

const SENSITIVE_SSE_KEYS = new Set([
  'email',
  'auth_email',
  'requested_email',
  'target_email',
  'recipient_email',
  'token',
  'access_token',
  'refresh_token',
  'encrypted_refresh_token',
  'encrypted_access_token',
  'mfa_secret',
  'pending_secret',
  'password',
  'password_hash',
  'password_salt',
  'otp'
]);

export function sanitizeRealtimeEventPayload(value: any, depth = 0): any {
  if (value === null || value === undefined) return value;
  if (depth > 4) return undefined;
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => sanitizeRealtimeEventPayload(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_SSE_KEYS.has(k.toLowerCase())) continue;
      out[k] = sanitizeRealtimeEventPayload(v, depth + 1);
    }
    return out;
  }
  return value;
}

const router = Router();

router.get('/stream', (req: Request, res: Response) => {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });

  const latestRows = auditRepository.getEvents(1, 0);
  const latestAuditId = latestRows[0]?.id || 0;
  let seq = Number(latestAuditId) || 1;

  const initialPayload = JSON.stringify({
    type: 'CONNECTED',
    serverTime: new Date().toISOString(),
    connectionMode: 'SERVER_SENT_EVENTS',
    activeIncidents: auditRepository.getIncidents().length,
    totalAuditRecords: auditRepository.getTotalCount(),
    latestAuditId
  });
  res.write(`id: ${seq}\ndata: ${initialPayload}\n\n`);

  let heartbeat: ReturnType<typeof setInterval>;
  let unsubscribe = () => {};

  const cleanup = () => {
    clearInterval(heartbeat);
    unsubscribe();
  };

  unsubscribe = auditRepository.subscribe((event) => {
    try {
      seq += 1;
      const sanitized = sanitizeRealtimeEventPayload(event);
      res.write(`id: ${seq}\ndata: ${JSON.stringify(sanitized)}\n\n`);
    } catch {
      cleanup();
    }
  });

  heartbeat = setInterval(() => {
    try {
      res.write(`: heartbeat ${new Date().toISOString()}\n\n`);
    } catch {
      cleanup();
    }
  }, 15000);

  req.on('close', cleanup);
});

export default router;
