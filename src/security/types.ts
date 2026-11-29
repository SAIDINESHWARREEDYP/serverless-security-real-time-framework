/**
 * Shared Pure-WebCrypto Security Architecture Types & D1-Compatible Database Adapter
 * Runs identically inside Cloudflare Workers (D1 + Durable Objects) and Express (SQLite WAL).
 */

export interface SecurityPreparedStatement {
  bind(...params: any[]): SecurityPreparedStatement;
  first<T = any>(colName?: string): Promise<T | null> | T | null;
  all<T = any>(): Promise<{ results: T[]; success?: boolean }> | { results: T[]; success?: boolean };
  run(): Promise<{ success?: boolean; changes?: number; meta?: any }> | { success?: boolean; changes?: number; meta?: any };
}

export interface SecurityDbAdapter {
  prepare(sql: string): SecurityPreparedStatement;
}

export type AdminAuditCategory =
  | 'PERIMETER'
  | 'SESSION'
  | 'BREAK_GLASS'
  | 'HONEYPOT'
  | 'ADMIN_EMAIL'
  | 'ISOLATION';

export type AdminAuditOutcome =
  | 'ALLOW'
  | 'DENY'
  | 'REVOKED'
  | 'EXPIRED'
  | 'APPROVED'
  | 'TRAPPED';

export interface AdminPerimeterConfigRecord {
  id: string;
  adminHostname: string;
  requireCloudflareAccess: boolean;
  accessTeamDomain: string | null;
  accessAud: string | null;
  requireMtls: boolean;
  allowedMtlsFingerprints: string[];
  enforceHostIsolation: boolean;
  requireBreakGlassForHighRisk: boolean;
  sessionTtlSeconds: number;
  idleTimeoutSeconds: number;
  panicRevocationEpoch: number;
  updatedAt: string;
  updatedBy: string | null;
}

export interface AdminDoSessionRecord {
  id: string;
  userId: string;
  username: string;
  role: string;
  hostname: string | null;
  accessSub: string | null;
  accessEmail: string | null;
  amr: string[];
  mtlsFingerprint: string | null;
  revocationEpoch: number;
  createdAt: string;
  lastActivityAt: string;
  idleExpiresAt: string;
  expiresAt: string;
  freshAuthAt: string;
  revoked: boolean;
  revokedAt: string | null;
  revokedBy: string | null;
  revokedReason: string | null;
}

export type HighRiskAdminAction =
  | 'ROTATE_MASTER_KEYS'
  | 'PURGE_COLD_STORAGE'
  | 'UPDATE_ADMIN_EMAIL'
  | 'GLOBAL_PANIC_REVOKE'
  | 'DELETE_USER'
  | 'DISABLE_PERIMETER_PROTECTION';

export const HIGH_RISK_ADMIN_ACTIONS: ReadonlySet<HighRiskAdminAction> = new Set([
  'ROTATE_MASTER_KEYS',
  'PURGE_COLD_STORAGE',
  'UPDATE_ADMIN_EMAIL',
  'GLOBAL_PANIC_REVOKE',
  'DELETE_USER',
  'DISABLE_PERIMETER_PROTECTION'
]);

export function randomHexWeb(bytesLength = 16): string {
  const bytes = new Uint8Array(bytesLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256HexWeb(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function constantTimeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function base64UrlDecodeBytes(b64u: string): Uint8Array {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64DecodeBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/').trim();
  const padded = normalized + '==='.slice((normalized.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}
