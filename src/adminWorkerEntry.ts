/**
 * Isolated Cloudflare Admin Worker Entry Point (Target of ADMIN_WORKER Service Binding).
 * Enforces verified internal caller context + AdminAccessWorker perimeter rules (Access JWT, mTLS, Host Isolation),
 * authoritative AdminSessionDO epoch checks, BreakGlassWorkflow, AdminAuditService, and Honeypot telemetry.
 */

import { AdminAccessWorker } from './security/adminAccessWorker.ts';
import { ADMIN_SESSION_DO_NAME, AdminSessionManager } from './durableObjects/AdminSessionDO.ts';
import { BreakGlassWorkflow } from './security/breakGlassWorkflow.ts';
import { AdminAuditService } from './security/adminAuditService.ts';
import { HoneypotWorker } from './security/honeypotWorker.ts';

export interface AdminWorkerEnv {
  DB: any;
  ADMIN_SESSION_DO?: any;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  CF_ACCESS_JWKS_JSON?: string;
  CF_ACCESS_TEST_SECRET?: string;
  ADMIN_HOSTNAME?: string;
  ENVIRONMENT?: string;
}

const ADMIN_ROLES = new Set(['Admin', 'Super Administrator', 'Security Administrator']);

function jsonRes(body: any, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    }
  });
}

export default {
  async fetch(request: Request, env: AdminWorkerEnv): Promise<Response> {
    if (!env.DB) {
      return jsonRes({ success: false, errorCode: 'ADMIN_DB_UNAVAILABLE', error: 'D1 binding missing (fail-closed).' }, 503);
    }

    try {

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    const callerId = request.headers.get('X-Internal-Caller-Id')?.trim();
    const callerUsername = request.headers.get('X-Internal-Caller-Username')?.trim();
    const callerRole = request.headers.get('X-Internal-Caller-Role')?.trim();
    const callerEpoch = Number(request.headers.get('X-Internal-Auth-Epoch') || '0');
    const sourceIp = request.headers.get('X-Internal-Caller-Ip')?.trim() || '127.0.0.1';

    if (!callerId || !callerUsername || !callerRole || !ADMIN_ROLES.has(callerRole)) {
      return jsonRes({
        success: false,
        errorCode: 'ADMIN_WORKER_UNAUTHORIZED_CALLER',
        error: 'Verified Admin caller context required.'
      }, 403);
    }

    // Validate caller revocation epoch against authoritative config + DO
    const config = await AdminAccessWorker.ensureConfig(env.DB, env);
    let authoritativeEpoch = config.panicRevocationEpoch;
    if (env.ADMIN_SESSION_DO && typeof env.ADMIN_SESSION_DO.idFromName === 'function') {
      try {
        const stub = env.ADMIN_SESSION_DO.get(env.ADMIN_SESSION_DO.idFromName(ADMIN_SESSION_DO_NAME));
        const epochRes = await stub.fetch(new Request('https://admin-do.internal/epoch'));
        if (epochRes.ok) {
          const epochData: any = await epochRes.json().catch(() => ({}));
          if (typeof epochData?.epoch === 'number') {
            authoritativeEpoch = Math.max(authoritativeEpoch, epochData.epoch);
          }
        }
      } catch {
        return jsonRes({
          success: false,
          errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
          error: 'Authoritative AdminSessionDO unavailable (fail-closed).'
        }, 503);
      }
    }

    if (!Number.isInteger(callerEpoch) || callerEpoch !== authoritativeEpoch) {
      return jsonRes({
        success: false,
        revoked: true,
        errorCode: 'ADMIN_SESSION_EPOCH_INVALIDATED',
        error: `Caller session revocation epoch (${callerEpoch}) does not match authoritative epoch (${authoritativeEpoch}).`
      }, 401);
    }

    const perimeter = await AdminAccessWorker.validatePerimeter({
      headers: request.headers,
      url: request.url,
      db: env.DB,
      env,
      actorUsername: callerUsername,
      ipAddress: sourceIp
    });
    if (!perimeter.allowed) {
      return jsonRes({
        success: false,
        errorCode: perimeter.errorCode,
        error: perimeter.error
      }, perimeter.status);
    }

    if (path === '/api/admin/perimeter/config' && method === 'GET') {
      return jsonRes({
        success: true,
        config,
        requestHostname: perimeter.hostname,
        accessIdentity: perimeter.accessClaims || null,
        mtlsVerified: Boolean(perimeter.mtlsFingerprint),
        epoch: authoritativeEpoch
      });
    }

    if (path === '/api/admin/perimeter/config' && method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const updated = await AdminAccessWorker.updateConfig(env.DB, callerUsername, body);
      return jsonRes({ success: true, config: updated });
    }

    if (path === '/api/admin/perimeter/validate' && method === 'POST') {
      return jsonRes({
        success: true,
        validated: true,
        hostname: perimeter.hostname,
        epoch: authoritativeEpoch
      });
    }

    if (path === '/api/admin/sessions/epoch' && method === 'GET') {
      return jsonRes({ success: true, epoch: authoritativeEpoch });
    }

    if (path === '/api/admin/sessions' && method === 'GET') {
      const sessions = await AdminSessionManager.listSessions(env.DB, 40);
      return jsonRes({
        success: true,
        panicRevocationEpoch: authoritativeEpoch,
        sessionTtlSeconds: config.sessionTtlSeconds,
        idleTimeoutSeconds: config.idleTimeoutSeconds,
        sessions
      });
    }

    if (path === '/api/admin/sessions' && method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const session = await AdminSessionManager.createSession({
        db: env.DB,
        userId: callerId,
        username: callerUsername,
        role: callerRole,
        hostname: perimeter.hostname,
        accessSub: perimeter.accessClaims?.sub || null,
        accessEmail: perimeter.accessClaims?.email || null,
        amr: perimeter.accessClaims?.amr || ['pwd', 'mfa'],
        mtlsFingerprint: perimeter.mtlsFingerprint || null,
        ipAddress: sourceIp,
        ttlSeconds: body?.ttlSeconds,
        idleSeconds: body?.idleSeconds
      });
      if (env.ADMIN_SESSION_DO && typeof env.ADMIN_SESSION_DO.idFromName === 'function') {
        try {
          const stub = env.ADMIN_SESSION_DO.get(env.ADMIN_SESSION_DO.idFromName(ADMIN_SESSION_DO_NAME));
          const doCreateRes = await stub.fetch(
            new Request('https://admin-do.internal/session/create', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                sessionId: session.id,
                userId: session.userId,
                username: session.username,
                role: session.role,
                ttlSeconds: body?.ttlSeconds,
                idleSeconds: body?.idleSeconds,
                freshAuthAtMs: Date.parse(session.freshAuthAt) || Date.now()
              })
            })
          );
          if (!doCreateRes.ok) {
            await env.DB
              .prepare("UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_reason = 'Rolled back: AdminSessionDO create failed' WHERE id = ?")
              .bind(new Date().toISOString(), session.id)
              .run()
              .catch(() => null);
            return jsonRes({
              success: false,
              errorCode: 'ADMIN_SESSION_DO_CREATE_FAILED',
              error: 'Failed to persist Admin Durable Session inside AdminSessionDO.'
            }, 503);
          }
        } catch {
          await env.DB
            .prepare("UPDATE admin_do_sessions SET revoked = 1, revoked_at = ?, revoked_reason = 'Rolled back: AdminSessionDO unreachable' WHERE id = ?")
            .bind(new Date().toISOString(), session.id)
            .run()
            .catch(() => null);
          return jsonRes({
            success: false,
            errorCode: 'ADMIN_SESSION_DO_CREATE_FAILED',
            error: 'Failed to persist Admin Durable Session inside AdminSessionDO.'
          }, 503);
        }
      }
      return jsonRes({ success: true, session });
    }

    if (path === '/api/admin/sessions/verify' && method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const sessionId = String(body?.sessionId || request.headers.get('X-Admin-Session-ID') || '').trim();
      if (!sessionId) {
        return jsonRes({ success: false, error: 'sessionId is required.' }, 400);
      }
      if (env.ADMIN_SESSION_DO && typeof env.ADMIN_SESSION_DO.idFromName === 'function') {
        try {
          const stub = env.ADMIN_SESSION_DO.get(env.ADMIN_SESSION_DO.idFromName(ADMIN_SESSION_DO_NAME));
          const doVerifyRes = await stub.fetch(
            new Request('https://admin-do.internal/session/verify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                sessionId,
                requireFreshAuth: Boolean(body?.requireFreshAuth),
                freshAuthMaxAgeSeconds: body?.freshAuthMaxAgeSeconds
              })
            })
          );
          const doVerifyData: any = await doVerifyRes.json().catch(() => ({}));
          if (!doVerifyRes.ok || !doVerifyData?.valid) {
            const reason = String(doVerifyData?.reason || '');
            const errorCode =
              reason === 'NOT_FOUND'
                ? 'ADMIN_SESSION_NOT_FOUND'
                : reason === 'EPOCH_BUMPED'
                ? 'ADMIN_SESSION_EPOCH_INVALIDATED'
                : reason === 'FRESH_AUTH_REQUIRED'
                ? 'ADMIN_STEP_UP_REQUIRED'
                : 'ADMIN_SESSION_REVOKED';
            const errorMsg =
              reason === 'NOT_FOUND'
                ? 'Admin Durable Session not found or never issued.'
                : reason === 'FRESH_AUTH_REQUIRED'
                ? 'Fresh step-up verification required within the last 5 minutes.'
                : 'Admin Durable Session revoked or expired.';
            return jsonRes(
              {
                success: false,
                revoked: reason !== 'FRESH_AUTH_REQUIRED',
                errorCode,
                error: errorMsg,
                currentEpoch: Number(doVerifyData?.epoch || authoritativeEpoch)
              },
              doVerifyRes.status >= 400 ? doVerifyRes.status : 401
            );
          }
        } catch {
          return jsonRes({
            success: false,
            errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
            error: 'Authoritative AdminSessionDO unavailable (fail-closed).'
          }, 503);
        }
      }
      const check = await AdminSessionManager.verifyAndTouchSession({
        db: env.DB,
        sessionId,
        requireFreshAuth: Boolean(body?.requireFreshAuth),
        ipAddress: sourceIp
      });
      if (!check.valid) {
        return jsonRes({ success: false, revoked: true, errorCode: check.errorCode, error: check.error, currentEpoch: check.currentEpoch }, check.status);
      }
      return jsonRes({ success: true, session: check.session, currentEpoch: check.currentEpoch });
    }

    const revokeMatch = path.match(/^\/api\/admin\/sessions\/([^/]+)\/revoke$/);
    if (revokeMatch && method === 'POST') {
      const targetId = decodeURIComponent(revokeMatch[1]);
      const body: any = await request.json().catch(() => ({}));
      const out = await AdminSessionManager.revokeSession({
        db: env.DB,
        sessionId: targetId,
        actorUsername: callerUsername,
        reason: body?.reason,
        ipAddress: sourceIp
      });
      if (env.ADMIN_SESSION_DO && typeof env.ADMIN_SESSION_DO.idFromName === 'function') {
        try {
          const stub = env.ADMIN_SESSION_DO.get(env.ADMIN_SESSION_DO.idFromName(ADMIN_SESSION_DO_NAME));
          const doRevRes = await stub.fetch(
            new Request('https://admin-do.internal/session/revoke', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ sessionId: targetId, reason: body?.reason })
            })
          );
          if (!doRevRes.ok) {
            return jsonRes({
              success: false,
              errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
              error: 'Authoritative AdminSessionDO unavailable during session revocation (fail-closed).'
            }, 503);
          }
        } catch {
          return jsonRes({
            success: false,
            errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
            error: 'Authoritative AdminSessionDO unavailable during session revocation (fail-closed).'
          }, 503);
        }
      }
      return jsonRes(out);
    }

    if (path === '/api/admin/sessions/panic' && method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const out = await AdminSessionManager.panicRevokeAll({
        db: env.DB,
        actorUsername: callerUsername,
        reason: body?.reason,
        ipAddress: sourceIp
      });
      if (env.ADMIN_SESSION_DO && typeof env.ADMIN_SESSION_DO.idFromName === 'function') {
        try {
          const stub = env.ADMIN_SESSION_DO.get(env.ADMIN_SESSION_DO.idFromName(ADMIN_SESSION_DO_NAME));
          const doPanicRes = await stub.fetch(
            new Request('https://admin-do.internal/panic', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ newEpoch: out.newEpoch })
            })
          );
          if (!doPanicRes.ok) {
            return jsonRes({
              success: false,
              errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
              error: 'Authoritative AdminSessionDO unavailable during panic revocation (fail-closed).'
            }, 503);
          }
        } catch {
          return jsonRes({
            success: false,
            errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
            error: 'Authoritative AdminSessionDO unavailable during panic revocation (fail-closed).'
          }, 503);
        }
      }
      return jsonRes(out);
    }

    if (path === '/api/admin/break-glass/devices' && method === 'GET') {
      const devices = await BreakGlassWorkflow.listDevices(env.DB);
      return jsonRes({ success: true, devices });
    }

    if (path === '/api/admin/break-glass/devices' && method === 'POST') {
      const body: any = await request.json().catch(() => ({}));
      const res = await BreakGlassWorkflow.registerSecondDevice({
        db: env.DB,
        userId: callerId,
        username: callerUsername,
        deviceLabel: String(body?.deviceLabel || ''),
        publicKeySpkiB64: String(body?.publicKeySpkiB64 || ''),
        ipAddress: sourceIp
      });
      return jsonRes({ success: res.success, device: res.device, error: res.error }, res.status);
    }

    if (path === '/api/admin/break-glass/requests' && method === 'GET') {
      const requests = await BreakGlassWorkflow.listRequests(env.DB, 30);
      return jsonRes({ success: true, requests });
    }

    if (path === '/api/admin/audit' && method === 'GET') {
      const category = url.searchParams.get('category') || 'ALL';
      const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit') || '50', 10) || 50));
      const records = await AdminAuditService.list(env.DB, { category, limit });
      return jsonRes({ success: true, records });
    }

    if (path === '/api/admin/honeypot/events' && method === 'GET') {
      const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit') || '50', 10) || 50));
      const events = await HoneypotWorker.listEvents(env.DB, limit);
      return jsonRes({ success: true, events });
    }

    return jsonRes({ success: false, error: 'Admin endpoint not found.' }, 404);
    } catch (err: any) {
      return jsonRes({
        success: false,
        errorCode: 'ADMIN_SESSION_DO_UNAVAILABLE',
        error: err?.message ? `Admin Worker failure (fail-closed): ${String(err.message).slice(0, 120)}` : 'Admin Worker unavailable (fail-closed).'
      }, 503);
    }
  }
};
