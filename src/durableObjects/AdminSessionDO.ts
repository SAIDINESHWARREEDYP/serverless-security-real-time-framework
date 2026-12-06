import {
  AdminDoSessionRecord,
  SecurityDbAdapter,
  randomHexWeb
} from '../security/types.ts';
import { AdminAuditService, MainAuditForwarder } from '../security/adminAuditService.ts';
import { AdminAccessWorker } from '../security/adminAccessWorker.ts';

export const ADMIN_SESSION_DO_NAME = 'global-admin-sessions';
export const DEFAULT_ADMIN_SESSION_TTL_SECONDS = 900; // 15 minutes strict ceiling
export const DEFAULT_ADMIN_IDLE_TIMEOUT_SECONDS = 300; // 5 minutes inactivity ceiling
export const FRESH_AUTH_MAX_AGE_SECONDS = 300;

export interface AdminSessionValidationResult {
  valid: boolean;
  status: number;
  errorCode?: string;
  error?: string;
  session?: AdminDoSessionRecord;
  currentEpoch: number;
}

/**
 * In-process WebSocket registry for local dev / Worker single-isolate live state.
 * Durable Object instance maintains its own authoritative WebSocket set via DurableObjectState.
 */
const localAdminWebSockets = new Map<string, { sessionId: string; socket: { send: (msg: string) => void; close: (code?: number, reason?: string) => void } }>();

export const AdminSessionManager = {
  registerLocalSocket(
    connectionId: string,
    sessionId: string,
    socket: { send: (msg: string) => void; close: (code?: number, reason?: string) => void }
  ) {
    localAdminWebSockets.set(connectionId, { sessionId, socket });
  },

  unregisterLocalSocket(connectionId: string) {
    localAdminWebSockets.delete(connectionId);
  },

  broadcastAndCloseLocalSockets(reason: string, epoch: number, targetSessionId?: string) {
    let closedCount = 0;
    const payload = JSON.stringify({
      type: 'ADMIN_SESSION_TERMINATED',
      epoch,
      reason,
      timestamp: new Date().toISOString()
    });
    for (const [connId, entry] of localAdminWebSockets.entries()) {
      if (targetSessionId && entry.sessionId !== targetSessionId) continue;
      try {
        entry.socket.send(payload);
      } catch {
        // ignore send errors on closing socket
      }
      try {
        entry.socket.close(4001, reason.slice(0, 100));
      } catch {
        // ignore close errors
      }
      localAdminWebSockets.delete(connId);
      closedCount++;
    }
    return closedCount;
  },

  async createSession(params: {
    db: SecurityDbAdapter;
    userId: string;
    username: string;
    role: string;
    hostname?: string | null;
    accessSub?: string | null;
    accessEmail?: string | null;
    amr?: string[];
    mtlsFingerprint?: string | null;
    ipAddress?: string | null;
    ttlSeconds?: number;
    idleSeconds?: number;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<AdminDoSessionRecord> {
    const config = await AdminAccessWorker.ensureConfig(params.db);
    const ttlSeconds = Math.max(
      60,
      Math.min(DEFAULT_ADMIN_SESSION_TTL_SECONDS, params.ttlSeconds ?? config.sessionTtlSeconds ?? DEFAULT_ADMIN_SESSION_TTL_SECONDS)
    );
    const idleSeconds = Math.max(
      30,
      Math.min(ttlSeconds, params.idleSeconds ?? config.idleTimeoutSeconds ?? DEFAULT_ADMIN_IDLE_TIMEOUT_SECONDS)
    );

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
    const idleExpiresAt = new Date(nowMs + idleSeconds * 1000).toISOString();
    const sessionId = `ads_${nowMs.toString(36)}_${randomHexWeb(8)}`;
    const amr = Array.isArray(params.amr) && params.amr.length > 0 ? params.amr : ['pwd', 'mfa'];

    await params.db
      .prepare(
        `INSERT INTO admin_do_sessions (
          id, user_id, username, role, hostname, access_sub, access_email, amr_json,
          mtls_fingerprint, revocation_epoch, created_at, last_activity_at,
          idle_expires_at, expires_at, fresh_auth_at, revoked
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`
      )
      .bind(
        sessionId,
        params.userId,
        params.username,
        params.role,
        params.hostname || config.adminHostname,
        params.accessSub || null,
        params.accessEmail || null,
        JSON.stringify(amr),
        params.mtlsFingerprint || null,
        config.panicRevocationEpoch,
        nowIso,
        nowIso,
        idleExpiresAt,
        expiresAt,
        nowIso
      )
      .run();

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.username,
        category: 'SESSION',
        action: 'ADMIN_SESSION_CREATED',
        outcome: 'ALLOW',
        hostname: params.hostname || config.adminHostname,
        ipAddress: params.ipAddress,
        sessionId,
        revocationEpoch: config.panicRevocationEpoch,
        details: {
          ttlSeconds,
          idleSeconds,
          expiresAt,
          amr
        }
      },
      params.forwardMainAudit
    );

    return {
      id: sessionId,
      userId: params.userId,
      username: params.username,
      role: params.role,
      hostname: params.hostname || config.adminHostname,
      accessSub: params.accessSub || null,
      accessEmail: params.accessEmail || null,
      amr,
      mtlsFingerprint: params.mtlsFingerprint || null,
      revocationEpoch: config.panicRevocationEpoch,
      createdAt: nowIso,
      lastActivityAt: nowIso,
      idleExpiresAt,
      expiresAt,
      freshAuthAt: nowIso,
      revoked: false,
      revokedAt: null,
      revokedBy: null,
      revokedReason: null
    };
  },

  async verifyAndTouchSession(params: {
    db: SecurityDbAdapter;
    sessionId: string;
    requireFreshAuth?: boolean;
    freshAuthMaxAgeSeconds?: number;
    ipAddress?: string | null;
    nowMs?: number;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<AdminSessionValidationResult> {
    const config = await AdminAccessWorker.ensureConfig(params.db);
    const row = await params.db
      .prepare('SELECT * FROM admin_do_sessions WHERE id = ? LIMIT 1')
      .bind(params.sessionId)
      .first<any>();

    if (!row) {
      return {
        valid: false,
        status: 401,
        errorCode: 'ADMIN_SESSION_NOT_FOUND',
        error: 'Admin Durable Session not found or never issued.',
        currentEpoch: config.panicRevocationEpoch
      };
    }

    const session = mapSessionRow(row);
    const nowMs = params.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();

    if (session.revoked) {
      return {
        valid: false,
        status: 401,
        errorCode: 'ADMIN_SESSION_REVOKED',
        error: session.revokedReason || 'Admin session has been revoked.',
        currentEpoch: config.panicRevocationEpoch
      };
    }

    if (session.revocationEpoch !== config.panicRevocationEpoch) {
      await params.db
        .prepare(
          "UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_reason = 'Superseded by global panic revocation epoch' WHERE id = ?"
        )
        .bind(nowIso, session.id)
        .run();

      await AdminAuditService.record(
        params.db,
        {
          actorUsername: session.username,
          category: 'SESSION',
          action: 'ADMIN_SESSION_EPOCH_REVOKED',
          outcome: 'REVOKED',
          hostname: session.hostname,
          ipAddress: params.ipAddress,
          sessionId: session.id,
          revocationEpoch: config.panicRevocationEpoch,
          details: {
            sessionEpoch: session.revocationEpoch,
            currentEpoch: config.panicRevocationEpoch
          }
        },
        params.forwardMainAudit
      );

      return {
        valid: false,
        status: 401,
        errorCode: 'ADMIN_SESSION_EPOCH_INVALIDATED',
        error: 'Admin session invalidated by Panic Revocation Epoch bump. Re-authentication required.',
        currentEpoch: config.panicRevocationEpoch
      };
    }

    if (Date.parse(session.expiresAt) <= nowMs) {
      await params.db
        .prepare("UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_reason = '15-minute absolute session TTL expired' WHERE id = ?")
        .bind(nowIso, session.id)
        .run();

      await AdminAuditService.record(
        params.db,
        {
          actorUsername: session.username,
          category: 'SESSION',
          action: 'ADMIN_SESSION_ABSOLUTE_EXPIRED',
          outcome: 'EXPIRED',
          hostname: session.hostname,
          ipAddress: params.ipAddress,
          sessionId: session.id,
          revocationEpoch: config.panicRevocationEpoch,
          details: { expiresAt: session.expiresAt }
        },
        params.forwardMainAudit
      );

      return {
        valid: false,
        status: 401,
        errorCode: 'ADMIN_SESSION_EXPIRED',
        error: '15-minute Admin session lifetime expired. Re-authenticate.',
        currentEpoch: config.panicRevocationEpoch
      };
    }

    if (Date.parse(session.idleExpiresAt) <= nowMs) {
      await params.db
        .prepare("UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_reason = 'Admin session idle timeout exceeded' WHERE id = ?")
        .bind(nowIso, session.id)
        .run();

      await AdminAuditService.record(
        params.db,
        {
          actorUsername: session.username,
          category: 'SESSION',
          action: 'ADMIN_SESSION_IDLE_EXPIRED',
          outcome: 'EXPIRED',
          hostname: session.hostname,
          ipAddress: params.ipAddress,
          sessionId: session.id,
          revocationEpoch: config.panicRevocationEpoch,
          details: { idleExpiresAt: session.idleExpiresAt }
        },
        params.forwardMainAudit
      );

      return {
        valid: false,
        status: 401,
        errorCode: 'ADMIN_SESSION_IDLE_EXPIRED',
        error: 'Admin session timed out due to inactivity. Re-authenticate.',
        currentEpoch: config.panicRevocationEpoch
      };
    }

    if (params.requireFreshAuth) {
      const maxAgeMs = (params.freshAuthMaxAgeSeconds ?? FRESH_AUTH_MAX_AGE_SECONDS) * 1000;
      if (nowMs - Date.parse(session.freshAuthAt) > maxAgeMs) {
        return {
          valid: false,
          status: 403,
          errorCode: 'ADMIN_FRESH_AUTH_REQUIRED',
          error: 'High-risk operation requires a fresh admin authentication within the last 5 minutes.',
          currentEpoch: config.panicRevocationEpoch
        };
      }
    }

    // Touch last_activity_at and slide idle_expires_at (never exceeding absolute 15-min expires_at)
    const idleSec = Math.max(30, config.idleTimeoutSeconds || DEFAULT_ADMIN_IDLE_TIMEOUT_SECONDS);
    const nextIdleMs = Math.min(Date.parse(session.expiresAt), nowMs + idleSec * 1000);
    const nextIdleIso = new Date(nextIdleMs).toISOString();
    await params.db
      .prepare('UPDATE admin_do_sessions SET last_activity_at = ?, idle_expires_at = ? WHERE id = ?')
      .bind(nowIso, nextIdleIso, session.id)
      .run();

    session.lastActivityAt = nowIso;
    session.idleExpiresAt = nextIdleIso;

    return {
      valid: true,
      status: 200,
      session,
      currentEpoch: config.panicRevocationEpoch
    };
  },

  async revokeSession(params: {
    db: SecurityDbAdapter;
    sessionId: string;
    actorUsername: string;
    reason?: string;
    ipAddress?: string | null;
    forwardMainAudit?: MainAuditForwarder;
  }) {
    const config = await AdminAccessWorker.ensureConfig(params.db);
    const nowIso = new Date().toISOString();
    const reason = params.reason?.trim() || 'Revoked by administrator';

    await params.db
      .prepare('UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE id = ?')
      .bind(nowIso, params.actorUsername, reason, params.sessionId)
      .run();

    const closedSockets = this.broadcastAndCloseLocalSockets(reason, config.panicRevocationEpoch, params.sessionId);

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'SESSION',
        action: 'ADMIN_SESSION_REVOKED',
        outcome: 'REVOKED',
        ipAddress: params.ipAddress,
        sessionId: params.sessionId,
        revocationEpoch: config.panicRevocationEpoch,
        details: { reason, closedSockets }
      },
      params.forwardMainAudit
    );

    return { success: true, sessionId: params.sessionId, closedSockets };
  },

  async panicRevokeAll(params: {
    db: SecurityDbAdapter;
    actorUsername: string;
    reason?: string;
    ipAddress?: string | null;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{
    success: boolean;
    newEpoch: number;
    revokedAdminSessions: number;
    closedWebSockets: number;
  }> {
    const config = await AdminAccessWorker.ensureConfig(params.db);
    const nowIso = new Date().toISOString();
    const reason = params.reason?.trim() || 'Emergency Panic Revocation triggered by Administrator';
    const newEpoch = config.panicRevocationEpoch + 1;

    await params.db
      .prepare('UPDATE admin_perimeter_config SET panic_revocation_epoch = ?, updated_at = ?, updated_by = ? WHERE id = ?')
      .bind(newEpoch, nowIso, params.actorUsername, 'primary')
      .run();

    const res = await params.db
      .prepare('UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE revoked = 0')
      .bind(nowIso, params.actorUsername, reason)
      .run();

    // Also revoke legacy admin active_sessions & sessions to enforce immediate global lock
    try {
      await params.db
        .prepare(
          `UPDATE active_sessions SET revoked = 1, revoked_at = ?, revoked_by = ?, revocation_reason = ?
           WHERE revoked = 0 AND (revocation_epoch < ? OR role IN ('Admin', 'Super Administrator', 'Security Administrator'))`
        )
        .bind(nowIso, params.actorUsername, reason, newEpoch)
        .run();
      await params.db
        .prepare(
          `UPDATE sessions SET status = 'revoked', revoked_at = ?, revoked_by = ?
           WHERE status = 'active' AND (revocation_epoch < ? OR user_id IN (SELECT id FROM users WHERE role IN ('Admin', 'Super Administrator', 'Security Administrator')))`
        )
        .bind(nowIso, params.actorUsername, newEpoch)
        .run();
    } catch {
      // Non-fatal if standalone DO schema test doesn't have legacy active_sessions table
    }

    const closedWebSockets = this.broadcastAndCloseLocalSockets(reason, newEpoch);

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'SESSION',
        action: 'PANIC_GLOBAL_REVOCATION',
        outcome: 'REVOKED',
        ipAddress: params.ipAddress,
        revocationEpoch: newEpoch,
        details: {
          previousEpoch: config.panicRevocationEpoch,
          newEpoch,
          reason,
          revokedAdminSessions: Number(res?.changes || 0),
          closedWebSockets
        }
      },
      params.forwardMainAudit
    );

    return {
      success: true,
      newEpoch,
      revokedAdminSessions: Number(res?.changes || 0),
      closedWebSockets
    };
  },

  async listSessions(db: SecurityDbAdapter, limit = 50): Promise<AdminDoSessionRecord[]> {
    const safeLimit = Math.max(1, Math.min(100, limit));
    try {
      const res = await db
        .prepare('SELECT * FROM admin_do_sessions ORDER BY created_at DESC LIMIT ?')
        .bind(safeLimit)
        .all<any>();
      return (res?.results || []).map(mapSessionRow);
    } catch {
      return [];
    }
  },

  async getCurrentEpoch(db: SecurityDbAdapter): Promise<number> {
    const config = await AdminAccessWorker.ensureConfig(db);
    return Math.max(1, Number(config.panicRevocationEpoch || 1));
  }
};

function mapSessionRow(row: any): AdminDoSessionRecord {
  let amr: string[] = [];
  try {
    const parsed = JSON.parse(row?.amr_json || '[]');
    if (Array.isArray(parsed)) amr = parsed;
  } catch {
    amr = [];
  }
  return {
    id: row.id,
    userId: row.user_id,
    username: row.username,
    role: row.role,
    hostname: row.hostname || null,
    accessSub: row.access_sub || null,
    accessEmail: row.access_email || null,
    amr,
    mtlsFingerprint: row.mtls_fingerprint || null,
    revocationEpoch: Number(row.revocation_epoch || 1),
    createdAt: row.created_at,
    lastActivityAt: row.last_activity_at,
    idleExpiresAt: row.idle_expires_at,
    expiresAt: row.expires_at,
    freshAuthAt: row.fresh_auth_at,
    revoked: Boolean(row.revoked),
    revokedAt: row.revoked_at || null,
    revokedBy: row.revoked_by || null,
    revokedReason: row.revoked_reason || null
  };
}

/**
 * Cloudflare Durable Object implementation for AdminSessionDO.
 * Maintains authoritative session state, 15-minute absolute TTL, idle timeout,
 * global revocation epoch, and live WebSocket connection termination on Panic Button.
 */
export class AdminSessionDO {
  private state: any;
  private sockets = new Set<{ sessionId?: string; socket: any }>();
  private initializedEpoch = 1;

  constructor(state: any) {
    this.state = state;
    if (typeof this.state?.blockConcurrencyWhile === 'function') {
      this.state.blockConcurrencyWhile(async () => {
        const stored = await this.state.storage.get('global_revocation_epoch');
        const normalized = typeof stored === 'number' && Number.isFinite(stored) && stored >= 1 ? Math.floor(stored) : 1;
        this.initializedEpoch = normalized;
        if (stored !== normalized) {
          await this.state.storage.put('global_revocation_epoch', normalized);
        }
        await this.scheduleNextCleanupAlarm();
      });
    }
  }

  private async getAuthoritativeEpoch(): Promise<number> {
    const stored = await this.state.storage.get('global_revocation_epoch');
    const normalized =
      typeof stored === 'number' && Number.isFinite(stored) && stored >= 1
        ? Math.floor(stored)
        : this.initializedEpoch || 1;
    if (stored !== normalized) {
      await this.state.storage.put('global_revocation_epoch', normalized);
    }
    this.initializedEpoch = normalized;
    return normalized;
  }

  private async scheduleNextCleanupAlarm(): Promise<void> {
    if (typeof this.state?.storage?.setAlarm !== 'function' || typeof this.state?.storage?.list !== 'function') {
      return;
    }
    try {
      const entries: Map<string, any> = await this.state.storage.list({ prefix: 'sess:' });
      let earliestMs: number | null = null;
      const nowMs = Date.now();
      for (const record of entries.values()) {
        if (!record) continue;
        const candidate = Math.min(
          Number(record.expiresAtMs || Infinity),
          Number(record.idleExpiresAtMs || Infinity)
        );
        if (Number.isFinite(candidate)) {
          earliestMs = earliestMs === null ? candidate : Math.min(earliestMs, candidate);
        }
      }
      if (earliestMs !== null) {
        const nextTrigger = Math.max(nowMs + 1000, earliestMs);
        await this.state.storage.setAlarm(nextTrigger);
      }
    } catch {
      // Ignore if test mock omits storage.list / setAlarm
    }
  }

  async alarm(): Promise<void> {
    if (typeof this.state?.storage?.list !== 'function') return;
    const nowMs = Date.now();
    const epoch = await this.getAuthoritativeEpoch();
    const entries: Map<string, any> = await this.state.storage.list({ prefix: 'sess:' });
    const keysToDelete: string[] = [];
    let earliestRemaining: number | null = null;

    for (const [key, record] of entries.entries()) {
      if (
        !record ||
        record.revoked ||
        Number(record.revocationEpoch || 0) !== epoch ||
        Number(record.expiresAtMs || 0) <= nowMs ||
        Number(record.idleExpiresAtMs || 0) <= nowMs
      ) {
        keysToDelete.push(key);
      } else {
        const candidate = Math.min(Number(record.expiresAtMs), Number(record.idleExpiresAtMs));
        earliestRemaining = earliestRemaining === null ? candidate : Math.min(earliestRemaining, candidate);
      }
    }

    if (keysToDelete.length > 0 && typeof this.state.storage.delete === 'function') {
      await Promise.all(keysToDelete.map((k) => this.state.storage.delete(k)));
    }
    if (earliestRemaining !== null && typeof this.state.storage.setAlarm === 'function') {
      await this.state.storage.setAlarm(Math.max(nowMs + 1000, earliestRemaining));
    }
  }

  async fetch(requestOrUrl: Request | string, init?: RequestInit): Promise<Response> {
    const request = requestOrUrl instanceof Request ? requestOrUrl : new Request(requestOrUrl, init);
    const url = new URL(request.url);
    const pathname = url.pathname;

    // Live WebSocket upgrade inside Durable Object
    if (request.headers.get('Upgrade')?.toLowerCase() === 'websocket' || pathname === '/ws') {
      const PairCtor = (globalThis as any).WebSocketPair;
      if (!PairCtor) {
        return new Response('WebSocketPair unavailable in this runtime', { status: 426 });
      }
      const pair = new PairCtor();
      const client = pair[0];
      const server = pair[1];
      server.accept();
      const sessionIdParam = url.searchParams.get('sessionId') || request.headers.get('X-Admin-Session-ID') || undefined;
      const entry = { sessionId: sessionIdParam, socket: server };
      this.sockets.add(entry);
      const epoch = await this.getAuthoritativeEpoch();
      server.send(JSON.stringify({ type: 'ADMIN_DO_CONNECTED', epoch, timestamp: new Date().toISOString() }));
      server.addEventListener('close', () => {
        this.sockets.delete(entry);
      });
      try {
        return new Response(null, { status: 101, webSocket: client } as any);
      } catch {
        return { status: 101, webSocket: client } as unknown as Response;
      }
    }

    if (pathname === '/epoch' && request.method === 'GET') {
      const epoch = await this.getAuthoritativeEpoch();
      return Response.json({ success: true, epoch });
    }

    if (pathname === '/session/create' && request.method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const epoch = await this.getAuthoritativeEpoch();
      const ttlSec = Math.max(60, Math.min(900, Number(body.ttlSeconds || 900)));
      const idleSec = Math.max(30, Math.min(ttlSec, Number(body.idleSeconds || 300)));
      const nowMs = Date.now();
      const sessionId = body.sessionId || `ads_${nowMs.toString(36)}_${randomHexWeb(8)}`;
      const record = {
        id: sessionId,
        userId: String(body.userId || ''),
        username: String(body.username || ''),
        role: String(body.role || 'Admin'),
        revocationEpoch: epoch,
        createdAtMs: nowMs,
        freshAuthAtMs: Number(body.freshAuthAtMs || nowMs),
        lastActivityMs: nowMs,
        idleExpiresAtMs: nowMs + idleSec * 1000,
        expiresAtMs: nowMs + ttlSec * 1000,
        idleSeconds: idleSec,
        revoked: false
      };
      await this.state.storage.put(`sess:${sessionId}`, record);
      await this.scheduleNextCleanupAlarm();
      return Response.json({ success: true, session: record, epoch });
    }

    if (pathname === '/session/verify' && request.method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const epoch = await this.getAuthoritativeEpoch();
      const sessionId = String(body.sessionId || '').trim();
      if (!sessionId) {
        return Response.json({ valid: false, epoch, reason: 'MISSING_SESSION_ID' }, { status: 400 });
      }
      const record: any = await this.state.storage.get(`sess:${sessionId}`);
      const nowMs = Number(body.nowMs || Date.now());

      if (!record || record.revoked || Number(record.revocationEpoch || 0) !== epoch || record.expiresAtMs <= nowMs || record.idleExpiresAtMs <= nowMs) {
        return Response.json(
          {
            valid: false,
            epoch,
            revoked: true,
            reason: !record
              ? 'NOT_FOUND'
              : record.revoked
              ? 'REVOKED'
              : Number(record.revocationEpoch || 0) !== epoch
              ? 'EPOCH_BUMPED'
              : 'EXPIRED'
          },
          { status: 401 }
        );
      }
      if (body.requireFreshAuth) {
        const maxAgeMs = Math.min(FRESH_AUTH_MAX_AGE_SECONDS, Number(body.freshAuthMaxAgeSeconds || FRESH_AUTH_MAX_AGE_SECONDS)) * 1000;
        const freshAt = Number(record.freshAuthAtMs || record.createdAtMs || 0);
        if (nowMs - freshAt > maxAgeMs) {
          return Response.json({ valid: false, epoch, reason: 'FRESH_AUTH_REQUIRED' }, { status: 403 });
        }
      }
      record.lastActivityMs = nowMs;
      record.idleExpiresAtMs = Math.min(record.expiresAtMs, nowMs + (record.idleSeconds || 300) * 1000);
      await this.state.storage.put(`sess:${sessionId}`, record);
      await this.scheduleNextCleanupAlarm();
      return Response.json({ valid: true, session: record, epoch });
    }

    if (pathname === '/session/revoke' && request.method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const sessionId = String(body.sessionId || '').trim();
      const epoch = await this.getAuthoritativeEpoch();
      if (!sessionId) {
        return Response.json({ success: false, error: 'sessionId is required' }, { status: 400 });
      }
      const record: any = await this.state.storage.get(`sess:${sessionId}`);
      if (record) {
        record.revoked = true;
        record.revokedAtMs = Date.now();
        await this.state.storage.put(`sess:${sessionId}`, record);
      }
      const closeMsg = JSON.stringify({
        type: 'ADMIN_SESSION_TERMINATED',
        sessionId,
        epoch,
        timestamp: new Date().toISOString()
      });
      let closed = 0;
      for (const entry of Array.from(this.sockets)) {
        if (entry.sessionId && entry.sessionId !== sessionId) continue;
        try {
          entry.socket.send(closeMsg);
          entry.socket.close(4001, 'Admin Session Revoked');
          closed++;
          this.sockets.delete(entry);
        } catch {
          this.sockets.delete(entry);
        }
      }
      return Response.json({ success: true, sessionId, epoch, closedWebSockets: closed });
    }

    if (pathname === '/panic' && request.method === 'POST') {
      const prev = await this.getAuthoritativeEpoch();
      const nextEpoch = prev + 1;
      await this.state.storage.put('global_revocation_epoch', nextEpoch);
      this.initializedEpoch = nextEpoch;
      if (typeof this.state?.storage?.list === 'function') {
        try {
          const entries: Map<string, any> = await this.state.storage.list({ prefix: 'sess:' });
          const nowMs = Date.now();
          for (const [key, rec] of entries.entries()) {
            if (rec && !rec.revoked) {
              await this.state.storage.put(key, { ...rec, revoked: true, revokedAtMs: nowMs });
            }
          }
        } catch {
          // ignore
        }
      }
      const closeMsg = JSON.stringify({ type: 'ADMIN_PANIC_REVOKE', epoch: nextEpoch, timestamp: new Date().toISOString() });
      let closed = 0;
      for (const entry of this.sockets) {
        try {
          entry.socket.send(closeMsg);
          entry.socket.close(4001, 'Global Panic Revocation');
          closed++;
        } catch {
          // ignore
        }
      }
      this.sockets.clear();
      return Response.json({ success: true, newEpoch: nextEpoch, closedWebSockets: closed });
    }

    return Response.json({ error: 'Not Found' }, { status: 404 });
  }
}
