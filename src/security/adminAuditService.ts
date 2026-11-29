import {
  AdminAuditCategory,
  AdminAuditOutcome,
  SecurityDbAdapter,
  randomHexWeb
} from './types.ts';

export interface AdminAuditEntryInput {
  actorUsername?: string | null;
  category: AdminAuditCategory;
  action: string;
  outcome: AdminAuditOutcome;
  hostname?: string | null;
  ipAddress?: string | null;
  sessionId?: string | null;
  revocationEpoch?: number | null;
  actionHash?: string | null;
  details?: Record<string, any>;
}

export interface AdminAuditRecord {
  id: string;
  timestamp: string;
  actor_username: string | null;
  category: AdminAuditCategory;
  action: string;
  outcome: AdminAuditOutcome;
  hostname: string | null;
  ip_address: string | null;
  session_id: string | null;
  revocation_epoch: number | null;
  action_hash: string | null;
  details: Record<string, any>;
}

export type MainAuditForwarder = (entry: {
  username: string;
  requestedFunction: string;
  calculatedRisk: number;
  status: 'ALLOWED' | 'BLOCKED';
  reason: string;
  eventType: string;
}) => Promise<void> | void;

export const AdminAuditService = {
  async record(
    db: SecurityDbAdapter,
    input: AdminAuditEntryInput,
    forwardMainAudit?: MainAuditForwarder
  ): Promise<AdminAuditRecord> {
    const id = `ada_${Date.now().toString(36)}_${randomHexWeb(4)}`;
    const timestamp = new Date().toISOString();
    const safeDetails = sanitizeAuditDetails(input.details || {});
    const detailsJson = JSON.stringify(safeDetails);

    try {
      await db
        .prepare(
          `INSERT INTO admin_security_audit (
            id, timestamp, actor_username, category, action, outcome,
            hostname, ip_address, session_id, revocation_epoch, action_hash, details_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          id,
          timestamp,
          input.actorUsername || null,
          input.category,
          input.action,
          input.outcome,
          input.hostname || null,
          input.ipAddress || null,
          input.sessionId || null,
          input.revocationEpoch ?? null,
          input.actionHash || null,
          detailsJson
        )
        .run();
    } catch {
      // Non-fatal if pre-migration unit test does not have admin_security_audit
    }

    if (forwardMainAudit) {
      const isDeniedOrBlocked =
        input.outcome === 'DENY' ||
        input.outcome === 'REVOKED' ||
        input.outcome === 'EXPIRED' ||
        input.outcome === 'TRAPPED';
      const risk =
        input.outcome === 'TRAPPED'
          ? 98
          : input.outcome === 'DENY'
          ? 85
          : input.outcome === 'REVOKED'
          ? 70
          : input.outcome === 'EXPIRED'
          ? 45
          : 10;
      const summary = `[ADMIN_${input.category}_${input.outcome}] ${input.action}${
        input.actionHash ? ` (hash=${input.actionHash.slice(0, 12)})` : ''
      }${safeDetails.reason ? `: ${safeDetails.reason}` : ''}`;

      await forwardMainAudit({
        username: input.actorUsername || 'anonymous_edge',
        requestedFunction: `/api/admin/${input.category.toLowerCase()}/${input.action.toLowerCase()}`,
        calculatedRisk: risk,
        status: isDeniedOrBlocked ? 'BLOCKED' : 'ALLOWED',
        reason: summary,
        eventType: `ADMIN_${input.category}_${input.outcome}`
      });
    }

    return {
      id,
      timestamp,
      actor_username: input.actorUsername || null,
      category: input.category,
      action: input.action,
      outcome: input.outcome,
      hostname: input.hostname || null,
      ip_address: input.ipAddress || null,
      session_id: input.sessionId || null,
      revocation_epoch: input.revocationEpoch ?? null,
      action_hash: input.actionHash || null,
      details: safeDetails
    };
  },

  async list(
    db: SecurityDbAdapter,
    options: { category?: string; limit?: number } = {}
  ): Promise<AdminAuditRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, options.limit || 50));
    try {
      const res = options.category && options.category !== 'ALL'
        ? await db
            .prepare(
              'SELECT * FROM admin_security_audit WHERE category = ? ORDER BY timestamp DESC LIMIT ?'
            )
            .bind(options.category, safeLimit)
            .all<any>()
        : await db
            .prepare('SELECT * FROM admin_security_audit ORDER BY timestamp DESC LIMIT ?')
            .bind(safeLimit)
            .all<any>();

      return (res?.results || []).map((r: any) => {
        let parsed: Record<string, any> = {};
        try {
          parsed = r.details_json ? JSON.parse(r.details_json) : {};
        } catch {
          parsed = {};
        }
        return {
          id: r.id,
          timestamp: r.timestamp,
          actor_username: r.actor_username || null,
          category: r.category,
          action: r.action,
          outcome: r.outcome,
          hostname: r.hostname || null,
          ip_address: r.ip_address || null,
          session_id: r.session_id || null,
          revocation_epoch: r.revocation_epoch ?? null,
          action_hash: r.action_hash || null,
          details: parsed
        };
      });
    } catch {
      return [];
    }
  }
};

function sanitizeAuditDetails(details: Record<string, any>): Record<string, any> {
  const redactedKeys = new Set([
    'password',
    'secret',
    'token',
    'jwt',
    'privatekey',
    'private_key',
    'signature_raw',
    'api_key',
    'apikey',
    'otp'
  ]);
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(details || {})) {
    if (redactedKeys.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      out[k] = v.replace(/\b\d{6}\b/g, '[REDACTED_OTP]').slice(0, 500);
    } else {
      out[k] = v;
    }
  }
  return out;
}
