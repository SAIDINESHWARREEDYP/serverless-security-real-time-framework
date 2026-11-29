/**
 * Fail-Closed Service Binding Client for Isolated Admin Worker (ADMIN_WORKER).
 * Enforces strict method + path allowlisting, anti-traversal/smuggling defense,
 * header stripping (anti-spoofing), payload ceiling (256KB), and 8s fetch timeout.
 */

export interface AdminWorkerBinding {
  fetch(request: Request | string, init?: RequestInit): Promise<Response>;
}

export interface VerifiedAdminCallerContext {
  userId: string;
  username: string;
  role: string;
  revocationEpoch: number;
  adminSessionId?: string | null;
  ipAddress?: string | null;
  requestId?: string | null;
  verifiedAccessJwt?: string | null;
  verifiedMtlsFingerprint?: string | null;
}

export interface AdminWorkerForwardOptions {
  method: string;
  path: string;
  queryString?: string;
  bodyText?: string;
  contentType?: string;
  inboundHeaders?: Headers;
  caller: VerifiedAdminCallerContext;
  timeoutMs?: number;
}

export const ADMIN_WORKER_MAX_BODY_BYTES = 256 * 1024; // 256 KB strict limit
export const ADMIN_WORKER_TIMEOUT_MS = 8000;

interface AllowedRoutePattern {
  method: 'GET' | 'POST' | 'DELETE';
  regex: RegExp;
}

const ADMIN_ROUTE_ALLOWLIST: AllowedRoutePattern[] = [
  { method: 'GET', regex: /^\/api\/admin\/perimeter\/config$/ },
  { method: 'POST', regex: /^\/api\/admin\/perimeter\/config$/ },
  { method: 'POST', regex: /^\/api\/admin\/perimeter\/validate$/ },
  { method: 'GET', regex: /^\/api\/admin\/sessions$/ },
  { method: 'POST', regex: /^\/api\/admin\/sessions$/ },
  { method: 'GET', regex: /^\/api\/admin\/sessions\/epoch$/ },
  { method: 'POST', regex: /^\/api\/admin\/sessions\/verify$/ },
  { method: 'POST', regex: /^\/api\/admin\/sessions\/[a-zA-Z0-9_-]{4,80}\/revoke$/ },
  { method: 'POST', regex: /^\/api\/admin\/sessions\/panic$/ },
  { method: 'GET', regex: /^\/api\/admin\/break-glass\/devices$/ },
  { method: 'POST', regex: /^\/api\/admin\/break-glass\/devices$/ },
  { method: 'POST', regex: /^\/api\/admin\/break-glass\/devices\/[a-zA-Z0-9_-]{4,80}\/revoke$/ },
  { method: 'GET', regex: /^\/api\/admin\/break-glass\/requests$/ },
  { method: 'POST', regex: /^\/api\/admin\/break-glass\/request$/ },
  { method: 'POST', regex: /^\/api\/admin\/break-glass\/approve$/ },
  { method: 'POST', regex: /^\/api\/admin\/break-glass\/execute$/ },
  { method: 'GET', regex: /^\/api\/admin\/audit$/ },
  { method: 'GET', regex: /^\/api\/admin\/honeypot\/events$/ }
];

const SPOOFABLE_HEADER_PREFIXES = [
  'cf-access-',
  'cf-client-cert-',
  'x-admin-',
  'x-internal-',
  'x-forwarded-'
];

const SPOOFABLE_EXACT_HEADERS = new Set([
  'x-real-ip',
  'forwarded',
  'cf-connecting-ip',
  'cf-connecting-host',
  'true-client-ip',
  'x-original-url',
  'x-rewrite-url'
]);

const ALLOWED_ADMIN_ROLES = new Set([
  'Admin',
  'Super Administrator',
  'Security Administrator'
]);

export class AdminWorkerClientError extends Error {
  public readonly status: number;
  public readonly errorCode: string;

  constructor(status: number, errorCode: string, message: string) {
    super(message);
    this.name = 'AdminWorkerClientError';
    this.status = status;
    this.errorCode = errorCode;
  }
}

export function validateAdminWorkerPath(rawPath: string, method: string): string {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new AdminWorkerClientError(400, 'ADMIN_PROXY_INVALID_PATH', 'Admin path is required.');
  }

  const cleanMethod = String(method || '').trim().toUpperCase();
  if (!['GET', 'POST', 'DELETE'].includes(cleanMethod)) {
    throw new AdminWorkerClientError(405, 'ADMIN_PROXY_METHOD_NOT_ALLOWED', `Method '${cleanMethod}' is not allowlisted for ADMIN_WORKER.`);
  }

  // Reject any control bytes, whitespace, backslashes, scheme smuggling, fragment/query smuggling in path
  if (/[\x00-\x1f\x7f\s\\?#@]/.test(rawPath)) {
    throw new AdminWorkerClientError(400, 'ADMIN_PROXY_PATH_SMUGGLING_BLOCKED', 'Rejected malformed or smuggled characters in admin path.');
  }

  const lower = rawPath.toLowerCase();
  if (
    lower.includes('..') ||
    lower.includes('%2e') ||
    lower.includes('%2f') ||
    lower.includes('%5c') ||
    lower.includes('//') ||
    lower.includes('http:') ||
    lower.includes('https:')
  ) {
    throw new AdminWorkerClientError(400, 'ADMIN_PROXY_TRAVERSAL_BLOCKED', 'Path traversal or encoded separator sequences are strictly prohibited.');
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    throw new AdminWorkerClientError(400, 'ADMIN_PROXY_INVALID_ENCODING', 'Malformed URL encoding in admin path.');
  }

  if (decoded !== rawPath || decoded.includes('..') || decoded.includes('//') || decoded.includes('\\')) {
    throw new AdminWorkerClientError(400, 'ADMIN_PROXY_TRAVERSAL_BLOCKED', 'Normalized admin path traversal rejected.');
  }

  // Normalize /api/admin-proxy/* -> /api/admin/*
  const normalizedPath = rawPath.startsWith('/api/admin-proxy/')
    ? `/api/admin/${rawPath.slice('/api/admin-proxy/'.length)}`
    : rawPath;

  const isAllowlisted = ADMIN_ROUTE_ALLOWLIST.some(
    (entry) => entry.method === cleanMethod && entry.regex.test(normalizedPath)
  );
  if (!isAllowlisted) {
    throw new AdminWorkerClientError(
      403,
      'ADMIN_PROXY_ROUTE_NOT_ALLOWLISTED',
      `Route '${cleanMethod} ${normalizedPath}' is not on the ADMIN_WORKER allowlist.`
    );
  }

  return normalizedPath;
}

export function sanitizeOutboundAdminHeaders(
  caller: VerifiedAdminCallerContext,
  inboundHeaders?: Headers,
  contentType?: string
): Headers {
  const out = new Headers();

  if (inboundHeaders) {
    inboundHeaders.forEach((value, key) => {
      const k = key.toLowerCase();
      if (SPOOFABLE_EXACT_HEADERS.has(k)) return;
      if (SPOOFABLE_HEADER_PREFIXES.some((prefix) => k.startsWith(prefix))) return;
      if (k === 'host' || k === 'content-length' || k === 'connection') return;
      if (k === 'accept' || k === 'user-agent' || k === 'authorization') {
        out.set(key, value);
      }
    });
  }

  if (contentType) {
    out.set('Content-Type', contentType);
  }

  // Re-attach ONLY server-verified caller context (never raw client-supplied x-admin-*/cf-access-*)
  out.set('X-Internal-Caller-Id', caller.userId);
  out.set('X-Internal-Caller-Username', caller.username);
  out.set('X-Internal-Caller-Role', caller.role);
  out.set('X-Internal-Auth-Epoch', String(caller.revocationEpoch));
  if (caller.ipAddress) {
    out.set('X-Internal-Caller-Ip', caller.ipAddress);
  }
  if (caller.adminSessionId) {
    out.set('X-Admin-Session-ID', caller.adminSessionId);
  }
  if (caller.requestId) {
    out.set('X-Request-ID', caller.requestId);
  }
  if (caller.verifiedAccessJwt) {
    out.set('Cf-Access-Jwt-Assertion', caller.verifiedAccessJwt);
  }
  if (caller.verifiedMtlsFingerprint) {
    out.set('Cf-Client-Cert-Fingerprint', caller.verifiedMtlsFingerprint);
  }

  return out;
}

export class AdminWorkerClient {
  private readonly binding: AdminWorkerBinding | undefined | null;

  constructor(binding: AdminWorkerBinding | undefined | null) {
    this.binding = binding;
  }

  public async dispatch(opts: AdminWorkerForwardOptions): Promise<Response> {
    if (!this.binding || typeof this.binding.fetch !== 'function') {
      throw new AdminWorkerClientError(
        503,
        'ADMIN_WORKER_BINDING_UNAVAILABLE',
        'ADMIN_WORKER service binding is unavailable (fail-closed).'
      );
    }

    if (!opts.caller?.userId || !opts.caller?.username || !ALLOWED_ADMIN_ROLES.has(opts.caller.role)) {
      throw new AdminWorkerClientError(
        403,
        'ADMIN_WORKER_FORBIDDEN_CALLER',
        'Authenticated administrator role context is required to invoke ADMIN_WORKER.'
      );
    }

    if (!Number.isInteger(opts.caller.revocationEpoch) || opts.caller.revocationEpoch < 1) {
      throw new AdminWorkerClientError(
        401,
        'ADMIN_WORKER_INVALID_EPOCH',
        'Valid caller revocation epoch is required.'
      );
    }

    const cleanMethod = opts.method.trim().toUpperCase();
    const normalizedPath = validateAdminWorkerPath(opts.path, cleanMethod);

    if (opts.bodyText !== undefined) {
      const byteLen = new TextEncoder().encode(opts.bodyText).byteLength;
      if (byteLen > ADMIN_WORKER_MAX_BODY_BYTES) {
        throw new AdminWorkerClientError(
          413,
          'ADMIN_WORKER_PAYLOAD_TOO_LARGE',
          `Request payload exceeds ${ADMIN_WORKER_MAX_BODY_BYTES} byte limit.`
        );
      }
    }

    const safeQuery = opts.queryString && opts.queryString.startsWith('?')
      ? opts.queryString
      : opts.queryString
      ? `?${opts.queryString}`
      : '';

    const targetUrl = `https://admin-worker.internal${normalizedPath}${safeQuery}`;
    const headers = sanitizeOutboundAdminHeaders(opts.caller, opts.inboundHeaders, opts.contentType);

    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timeoutMs = Math.max(500, Math.min(ADMIN_WORKER_TIMEOUT_MS, opts.timeoutMs ?? ADMIN_WORKER_TIMEOUT_MS));
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

    try {
      const downstreamReq = new Request(targetUrl, {
        method: cleanMethod,
        headers,
        body: cleanMethod === 'GET' || cleanMethod === 'DELETE' ? undefined : opts.bodyText,
        ...(controller ? { signal: controller.signal } : {})
      });
      return await this.binding.fetch(downstreamReq);
    } catch (err: any) {
      if (err?.name === 'AbortError') {
        throw new AdminWorkerClientError(504, 'ADMIN_WORKER_TIMEOUT', 'ADMIN_WORKER service binding request timed out.');
      }
      throw new AdminWorkerClientError(
        502,
        'ADMIN_WORKER_DISPATCH_FAILED',
        err?.message || 'Failed dispatching request across ADMIN_WORKER service binding.'
      );
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

export function createAdminWorkerClient(binding: AdminWorkerBinding | undefined | null): AdminWorkerClient {
  return new AdminWorkerClient(binding);
}
