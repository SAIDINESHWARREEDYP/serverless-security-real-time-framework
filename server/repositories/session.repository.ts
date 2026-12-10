import crypto from 'crypto';
import type { SessionRecord, UserRoleType } from '../types/index.ts';
import { db } from '../db.ts';

export class SessionPersistenceError extends Error {
  constructor(message = 'Session persistence failed.') {
    super(message);
    this.name = 'SessionPersistenceError';
  }
}

class SessionRepository {
  public reset() {
    try {
      db.prepare('DELETE FROM active_sessions;').run();
      db.prepare('DELETE FROM sessions;').run();
    } catch {
      // ignore
    }
  }

  public getCurrentGlobalEpoch(): number {
    try {
      const cfg = db
        .prepare("SELECT panic_revocation_epoch FROM admin_perimeter_config WHERE id = 'primary' LIMIT 1")
        .first<{ panic_revocation_epoch?: number }>();
      const parsed = Number(cfg?.panic_revocation_epoch || 1);
      return Number.isFinite(parsed) && parsed >= 1 ? Math.floor(parsed) : 1;
    } catch {
      return 1;
    }
  }

  public createSession(data: {
    userId: string;
    username: string;
    role: UserRoleType;
    token: string;
    expiresInSeconds: number;
    ipAddress?: string;
    userAgent?: string;
  }): SessionRecord {
    const id = `sess_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;
    const nowIso = new Date().toISOString();
    const expiresAt = new Date(Date.now() + data.expiresInSeconds * 1000).toISOString();
    const revocationEpoch = this.getCurrentGlobalEpoch();

    try {
      db.transaction(() => {
        // 1. Insert into sessions table (Normalized D1 Schema)
        const sRes = db
          .prepare(
            `INSERT OR REPLACE INTO sessions (
              id, user_id, session_token, status, revocation_epoch, ip_address, user_agent, created_at, expires_at
            ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)`
          )
          .bind(
            id,
            data.userId,
            data.token,
            revocationEpoch,
            data.ipAddress || '127.0.0.1',
            data.userAgent || 'Enterprise Security Client',
            nowIso,
            expiresAt
          )
          .run();

        if (!sRes.success || (sRes.changes || 0) < 1) {
          throw new Error('sessions insert failed');
        }

        // 2. Insert into active_sessions table (Edge Session Revocation Registry)
        const aRes = db
          .prepare(
            `INSERT OR REPLACE INTO active_sessions (
              id, token, username, role, revocation_epoch, created_at, expires_at, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`
          )
          .bind(
            id,
            data.token,
            data.username,
            data.role,
            revocationEpoch,
            nowIso,
            expiresAt
          )
          .run();

        if (!aRes.success || (aRes.changes || 0) < 1) {
          throw new Error('active_sessions insert failed');
        }
      });
    } catch (e: any) {
      console.error('[SessionRepository] Atomic session persistence failed:', e?.message || 'unknown error');
      throw new SessionPersistenceError('Unable to persist authenticated session.');
    }

    return {
      id,
      user_id: data.userId,
      username: data.username,
      role: data.role,
      session_token: data.token,
      status: 'active',
      revocation_epoch: revocationEpoch,
      ip_address: data.ipAddress,
      user_agent: data.userAgent,
      created_at: nowIso,
      expires_at: expiresAt
    };
  }

  public findByToken(token: string): SessionRecord | null {
    if (!token) return null;

    // First check sessions table
    const sRow: any = db.prepare(
      'SELECT * FROM sessions WHERE session_token = ? LIMIT 1'
    ).bind(token).first();

    // Also check active_sessions table
    const aRow: any = db.prepare(
      'SELECT * FROM active_sessions WHERE token = ? LIMIT 1'
    ).bind(token).first();

    if (!sRow && !aRow) return null;

    const expiresAt = sRow?.expires_at || aRow?.expires_at;
    let status: 'active' | 'revoked' | 'expired' = 'active';

    if (aRow?.revoked === 1 || sRow?.status === 'revoked') {
      status = 'revoked';
    } else if (expiresAt && new Date(expiresAt).getTime() < Date.now()) {
      status = 'expired';
    }

    return {
      id: sRow?.id || aRow?.id || `sess_${Date.now()}`,
      user_id: sRow?.user_id || aRow?.username || 'unknown',
      username: aRow?.username || sRow?.user_id || 'unknown',
      role: (aRow?.role as UserRoleType) || 'Developer',
      session_token: token,
      status,
      revocation_epoch: Number(aRow?.revocation_epoch ?? sRow?.revocation_epoch ?? 1),
      ip_address: sRow?.ip_address,
      user_agent: sRow?.user_agent,
      created_at: sRow?.created_at || aRow?.created_at || new Date().toISOString(),
      expires_at: expiresAt || new Date(Date.now() + 3600000).toISOString(),
      revoked_at: sRow?.revoked_at || aRow?.revoked_at,
      revoked_by: sRow?.revoked_by || aRow?.revoked_by,
      revocation_reason: sRow?.revocation_reason || aRow?.revocation_reason
    };
  }

  public findActiveByUsername(username: string): SessionRecord[] {
    const rows = db.prepare(
      'SELECT * FROM active_sessions WHERE LOWER(username) = LOWER(?) AND revoked = 0'
    ).bind(username).all<any>();

    const now = Date.now();
    const result: SessionRecord[] = [];

    for (const r of rows.results || []) {
      if (new Date(r.expires_at).getTime() < now) {
        continue;
      }
      result.push({
        id: r.id,
        user_id: r.username,
        username: r.username,
        role: r.role as UserRoleType,
        session_token: r.token,
        status: 'active',
        created_at: r.created_at,
        expires_at: r.expires_at
      });
    }

    return result;
  }

  public revoke(target: {
    token?: string;
    username?: string;
    userId?: string;
    revokedBy: string;
    reason?: string;
  }): { revokedCount: number; affectedUsers: string[] } {
    let count = 0;
    const affected = new Set<string>();
    const nowIso = new Date().toISOString();
    const reason = target.reason || 'Terminated by administrator';
    const revokedBy = target.revokedBy || 'SYSTEM';

    if (target.token) {
      // Find affected username
      const session = this.findByToken(target.token);
      if (session) {
        affected.add(session.username);
      }

      // Update active_sessions
      const res1 = db.prepare(
        'UPDATE active_sessions SET revoked = 1, revoked_at = ?, revoked_by = ?, revocation_reason = ? WHERE token = ? AND revoked = 0'
      ).bind(nowIso, revokedBy, reason, target.token).run();

      // Update sessions
      const res2 = db.prepare(
        "UPDATE sessions SET status = 'revoked', revoked_at = ?, revoked_by = ?, revocation_reason = ? WHERE session_token = ? AND status = 'active'"
      ).bind(nowIso, revokedBy, reason, target.token).run();

      count += Math.max(res1.changes || 0, res2.changes || 0, 1);
    }

    if (target.username) {
      affected.add(target.username);

      const res1 = db.prepare(
        'UPDATE active_sessions SET revoked = 1, revoked_at = ?, revoked_by = ?, revocation_reason = ? WHERE LOWER(username) = LOWER(?) AND revoked = 0'
      ).bind(nowIso, revokedBy, reason, target.username).run();

      const res2 = target.userId
        ? db.prepare(
            "UPDATE sessions SET status = 'revoked', revoked_at = ?, revoked_by = ?, revocation_reason = ? WHERE (user_id = ? OR LOWER(user_id) = LOWER(?)) AND status = 'active'"
          ).bind(nowIso, revokedBy, reason, target.userId, target.username).run()
        : db.prepare(
            "UPDATE sessions SET status = 'revoked', revoked_at = ?, revoked_by = ?, revocation_reason = ? WHERE LOWER(user_id) = LOWER(?) AND status = 'active'"
          ).bind(nowIso, revokedBy, reason, target.username).run();

      count += Math.max(res1.changes || 0, res2.changes || 0, 1);
    }

    return {
      revokedCount: Math.max(count, 1),
      affectedUsers: Array.from(affected)
    };
  }

  public isRevoked(token: string, username?: string): boolean {
    return db.isSessionRevoked(token, username);
  }

  public getAllSessions(): SessionRecord[] {
    const raw = db.getSessions();
    return raw.map((r) => ({
      id: r.id,
      user_id: r.username,
      username: r.username,
      role: r.role as UserRoleType,
      session_token: r.token,
      status: r.revoked ? 'revoked' : new Date(r.expiresAt).getTime() < Date.now() ? 'expired' : 'active',
      created_at: r.createdAt,
      expires_at: r.expiresAt,
      revoked_at: r.revokedAt,
      revoked_by: r.revokedBy,
      revocation_reason: r.revocationReason
    }));
  }
}

export const sessionRepository = new SessionRepository();
