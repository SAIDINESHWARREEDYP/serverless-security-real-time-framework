import { SecurityDbAdapter } from './types.ts';
import { AdminAuditService, MainAuditForwarder } from './adminAuditService.ts';
import { AdminAccessWorker, AdminAccessEnv } from './adminAccessWorker.ts';

/**
 * PublicApplicationWorker isolation boundary:
 * Separates ordinary public/user APIs from AdminAccessWorker routes and enforces
 * least-privilege table access + optional Cloudflare Service Binding routing.
 */
export const ADMIN_PERIMETER_PATH_PREFIXES: ReadonlyArray<string> = [
  '/api/admin/',
  '/api/system/email-config',
  '/api/system/email-requests',
  '/api/system/users',
  '/api/system/reset',
  '/api/system/clearLogs',
  '/api/system/policy-config',
  '/api/system/rules'
];

export const PUBLIC_USER_ALLOWED_TABLES: ReadonlySet<string> = new Set([
  'users',
  'active_sessions',
  'sessions',
  'mfa_challenges',
  'totp_enrollment_challenges',
  'email_ownership_challenges',
  'email_mfa_challenges',
  'email_association_requests',
  'email_delivery_records',
  'audit_events',
  'policies',
  'function_rules',
  'incidents',
  'password_change_requests',
  'username_change_requests'
]);

export const ADMIN_ISOLATED_TABLES: ReadonlySet<string> = new Set([
  'admin_perimeter_config',
  'admin_do_sessions',
  'admin_trusted_devices',
  'break_glass_requests',
  'admin_security_audit',
  'honeypot_events',
  'gmail_oauth_states',
  'gmail_sender_credentials'
]);

export const PublicApplicationWorker = {
  isAdminPerimeterRoute(pathname: string, method = 'GET'): boolean {
    const clean = (pathname || '').split('?')[0];
    // GET /api/system/policy-config is read-only public policy telemetry; POST is admin-only
    if (clean === '/api/system/policy-config' && method.toUpperCase() === 'GET') {
      return false;
    }
    return ADMIN_PERIMETER_PATH_PREFIXES.some((prefix) => clean.startsWith(prefix));
  },

  /**
   * Least-privilege DB wrapper for ordinary public APIs:
   * Blocks queries touching Admin-isolated tables (`admin_do_sessions`, `admin_trusted_devices`,
   * `break_glass_requests`, `admin_security_audit`, `admin_perimeter_config`).
   */
  createLeastPrivilegeDbProxy(db: SecurityDbAdapter): SecurityDbAdapter {
    return {
      prepare(sql: string) {
        const lower = sql.toLowerCase();
        for (const restrictedTable of ADMIN_ISOLATED_TABLES) {
          if (lower.includes(restrictedTable)) {
            throw new Error(
              `ISOLATION_BOUNDARY_VIOLATION: PublicApplicationWorker is denied access to admin table '${restrictedTable}'.`
            );
          }
        }
        return db.prepare(sql);
      }
    };
  },

  async checkPublicHostIsolation(params: {
    headers: Headers;
    url: string;
    db: SecurityDbAdapter;
    env?: AdminAccessEnv;
    pathname: string;
    method: string;
    ipAddress?: string;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{ allowed: boolean; status: number; error?: string }> {
    if (!this.isAdminPerimeterRoute(params.pathname, params.method)) {
      return { allowed: true, status: 200 };
    }
    const config = await AdminAccessWorker.ensureConfig(params.db, params.env);
    if (!config.enforceHostIsolation) {
      return { allowed: true, status: 200 };
    }
    const check = await AdminAccessWorker.validatePerimeter({
      headers: params.headers,
      url: params.url,
      db: params.db,
      env: params.env,
      ipAddress: params.ipAddress,
      forwardMainAudit: params.forwardMainAudit
    });
    if (!check.allowed) {
      await AdminAuditService.record(
        params.db,
        {
          category: 'ISOLATION',
          action: 'PUBLIC_WORKER_ADMIN_ROUTE_BLOCKED',
          outcome: 'DENY',
          hostname: check.hostname,
          ipAddress: params.ipAddress,
          revocationEpoch: config.panicRevocationEpoch,
          details: { path: params.pathname, reason: check.error }
        },
        params.forwardMainAudit
      );
      return { allowed: false, status: check.status, error: check.error };
    }
    return { allowed: true, status: 200 };
  }
};
