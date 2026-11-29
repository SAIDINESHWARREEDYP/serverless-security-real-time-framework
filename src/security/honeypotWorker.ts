import { SecurityDbAdapter, randomHexWeb } from './types.ts';
import { AdminAuditService, MainAuditForwarder } from './adminAuditService.ts';

export const HONEYPOT_DECOY_PATHS: ReadonlyArray<string> = [
  '/.env',
  '/.env.local',
  '/.env.production',
  '/.git/config',
  '/wp-admin',
  '/wp-admin/install.php',
  '/wp-login.php',
  '/phpmyadmin',
  '/pma',
  '/admin/debug/dump',
  '/api/internal/root-keys',
  '/actuator/env',
  '/server-status',
  '/backup.sql'
];

export interface HoneypotEventRecord {
  id: string;
  timestamp: string;
  path: string;
  method: string;
  sourceIp: string;
  userAgent: string | null;
  riskScore: number;
  hitCount: number;
  blockedUntil: string | null;
  actionTaken: string;
}

export type HoneypotSseNotifier = (event: {
  type: 'HONEYPOT_TRIGGERED';
  data: HoneypotEventRecord;
  timestamp: string;
}) => void;

export const HoneypotWorker = {
  isDecoyPath(pathname: string): boolean {
    const clean = (pathname || '').split('?')[0].trim().toLowerCase();
    return HONEYPOT_DECOY_PATHS.some((decoy) => clean === decoy || clean.startsWith(`${decoy}/`));
  },

  async isIpBlocked(db: SecurityDbAdapter, sourceIp: string): Promise<{ blocked: boolean; blockedUntil?: string }> {
    const cleanIp = (sourceIp || 'unknown').trim();
    if (!cleanIp || cleanIp === 'unknown') return { blocked: false };
    try {
      const nowIso = new Date().toISOString();
      const row = await db
        .prepare(
          `SELECT blocked_until FROM honeypot_events
           WHERE source_ip = ? AND blocked_until IS NOT NULL AND blocked_until > ?
           ORDER BY timestamp DESC LIMIT 1`
        )
        .bind(cleanIp, nowIso)
        .first<any>();
      if (row?.blocked_until) {
        return { blocked: true, blockedUntil: row.blocked_until };
      }
      return { blocked: false };
    } catch {
      return { blocked: false };
    }
  },

  async handleDecoyHit(params: {
    db: SecurityDbAdapter;
    path: string;
    method: string;
    sourceIp: string;
    userAgent?: string | null;
    headersSummary?: Record<string, string>;
    forwardMainAudit?: MainAuditForwarder;
    notifySse?: HoneypotSseNotifier;
  }): Promise<{
    status: number;
    body: Record<string, any>;
    event: HoneypotEventRecord;
  }> {
    const cleanPath = (params.path || '/').split('?')[0].toLowerCase();
    const cleanIp = (params.sourceIp || '127.0.0.1').trim();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const fifteenMinAgoIso = new Date(nowMs - 15 * 60 * 1000).toISOString();

    let priorHits = 0;
    try {
      const countRow = await params.db
        .prepare('SELECT COUNT(*) as c FROM honeypot_events WHERE source_ip = ? AND timestamp >= ?')
        .bind(cleanIp, fifteenMinAgoIso)
        .first<any>();
      priorHits = Number(countRow?.c || 0);
    } catch {
      priorHits = 0;
    }

    const hitCount = priorHits + 1;
    const isCriticalDecoy =
      cleanPath.includes('/api/internal/root-keys') ||
      cleanPath.includes('/admin/debug/dump') ||
      cleanPath.includes('/.env') ||
      cleanPath.includes('/.git/config');

    const shouldBlockIp = hitCount >= 2 || isCriticalDecoy;
    const blockedUntil = shouldBlockIp ? new Date(nowMs + 15 * 60 * 1000).toISOString() : null;
    const riskScore = shouldBlockIp ? 100 : 95;
    const actionTaken = shouldBlockIp ? 'HONEYPOT_IP_BLOCKED_15M' : 'DECOY_404_MONITORED';
    const id = `hp_${nowMs.toString(36)}_${randomHexWeb(4)}`;

    try {
      await params.db
        .prepare(
          `INSERT INTO honeypot_events (
            id, timestamp, path, method, source_ip, user_agent, risk_score,
            hit_count, blocked_until, action_taken, headers_summary
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          id,
          nowIso,
          cleanPath,
          params.method.toUpperCase(),
          cleanIp,
          (params.userAgent || '').slice(0, 200) || null,
          riskScore,
          hitCount,
          blockedUntil,
          actionTaken,
          JSON.stringify(params.headersSummary || {}).slice(0, 400)
        )
        .run();
    } catch {
      // ignore if test runs without migration
    }

    const event: HoneypotEventRecord = {
      id,
      timestamp: nowIso,
      path: cleanPath,
      method: params.method.toUpperCase(),
      sourceIp: cleanIp,
      userAgent: params.userAgent || null,
      riskScore,
      hitCount,
      blockedUntil,
      actionTaken
    };

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: `scanner:${cleanIp}`,
        category: 'HONEYPOT',
        action: `DECOY_PROBE_${cleanPath}`,
        outcome: 'TRAPPED',
        ipAddress: cleanIp,
        details: {
          path: cleanPath,
          method: params.method.toUpperCase(),
          hitCount,
          blockedUntil,
          actionTaken,
          userAgent: params.userAgent || 'unknown'
        }
      },
      params.forwardMainAudit
    );

    if (params.notifySse) {
      params.notifySse({
        type: 'HONEYPOT_TRIGGERED',
        data: event,
        timestamp: nowIso
      });
    }

    // Controlled deceptive response: never leak stack traces, real env, or real keys
    if (shouldBlockIp) {
      return {
        status: 403,
        body: {
          error: 'Forbidden',
          code: 'EDGE_ACCESS_RESTRICTED'
        },
        event
      };
    }

    return {
      status: 404,
      body: {
        error: 'Not Found',
        path: cleanPath
      },
      event
    };
  },

  async listEvents(db: SecurityDbAdapter, limit = 50): Promise<HoneypotEventRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, limit));
    try {
      const res = await db
        .prepare('SELECT * FROM honeypot_events ORDER BY timestamp DESC LIMIT ?')
        .bind(safeLimit)
        .all<any>();
      return (res?.results || []).map((r: any) => ({
        id: r.id,
        timestamp: r.timestamp,
        path: r.path,
        method: r.method,
        sourceIp: r.source_ip,
        userAgent: r.user_agent || null,
        riskScore: Number(r.risk_score || 95),
        hitCount: Number(r.hit_count || 1),
        blockedUntil: r.blocked_until || null,
        actionTaken: r.action_taken
      }));
    } catch {
      return [];
    }
  }
};
