import {
  AdminPerimeterConfigRecord,
  SecurityDbAdapter,
  base64UrlDecodeBytes,
  constantTimeEqualStr
} from './types.ts';
import { AdminAuditService, MainAuditForwarder } from './adminAuditService.ts';

export interface AdminAccessEnv {
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  CF_ACCESS_JWKS_JSON?: string;
  CF_ACCESS_TEST_SECRET?: string;
  ADMIN_HOSTNAME?: string;
  ENVIRONMENT?: string;
}

export interface AdminAccessValidationResult {
  allowed: boolean;
  status: number;
  errorCode?: string;
  error?: string;
  hostname: string;
  accessClaims?: {
    sub: string;
    email?: string;
    iss: string;
    aud: string | string[];
    amr: string[];
    exp: number;
  };
  mtlsFingerprint?: string | null;
  config: AdminPerimeterConfigRecord;
}

const jwksCache = new Map<string, { fetchedAt: number; keys: any[] }>();

function extractHostname(headers: Headers, requestUrl: string): string {
  const rawHost =
    headers.get('cf-connecting-host') ||
    headers.get('x-forwarded-host') ||
    headers.get('host') ||
    '';
  const candidate = rawHost.split(',')[0].trim().toLowerCase();
  if (candidate) {
    return candidate.split(':')[0];
  }
  try {
    return new URL(requestUrl).hostname.toLowerCase();
  } catch {
    return 'localhost';
  }
}

export const AdminAccessWorker = {
  async ensureConfig(db: SecurityDbAdapter, env?: AdminAccessEnv): Promise<AdminPerimeterConfigRecord> {
    try {
      const existing = await db
        .prepare("SELECT * FROM admin_perimeter_config WHERE id = 'primary' LIMIT 1")
        .first<any>();
      if (existing) {
        return mapPerimeterConfig(existing);
      }

      const nowIso = new Date().toISOString();
      const defaultHost = env?.ADMIN_HOSTNAME?.trim().toLowerCase() || 'admin.serverless-security.local';
      await db
        .prepare(
          `INSERT INTO admin_perimeter_config (
            id, admin_hostname, require_cloudflare_access, access_team_domain, access_aud,
            require_mtls, allowed_mtls_fingerprints_json, enforce_host_isolation,
            require_break_glass_for_high_risk, session_ttl_seconds, idle_timeout_seconds,
            panic_revocation_epoch, updated_at, updated_by
          ) VALUES ('primary', ?, 0, ?, ?, 0, '[]', 0, 1, 900, 300, 1, ?, 'system_init')`
        )
        .bind(
          defaultHost,
          env?.CF_ACCESS_TEAM_DOMAIN?.trim() || null,
          env?.CF_ACCESS_AUD?.trim() || null,
          nowIso
        )
        .run();

      const inserted = await db
        .prepare("SELECT * FROM admin_perimeter_config WHERE id = 'primary' LIMIT 1")
        .first<any>();
      return mapPerimeterConfig(inserted);
    } catch {
      return {
        id: 'primary',
        adminHostname: env?.ADMIN_HOSTNAME?.trim().toLowerCase() || 'admin.serverless-security.local',
        requireCloudflareAccess: false,
        accessTeamDomain: env?.CF_ACCESS_TEAM_DOMAIN?.trim() || null,
        accessAud: env?.CF_ACCESS_AUD?.trim() || null,
        requireMtls: false,
        allowedMtlsFingerprints: [],
        enforceHostIsolation: false,
        requireBreakGlassForHighRisk: true,
        sessionTtlSeconds: 900,
        idleTimeoutSeconds: 300,
        panicRevocationEpoch: 1,
        updatedAt: new Date().toISOString(),
        updatedBy: 'fallback'
      };
    }
  },

  async updateConfig(
    db: SecurityDbAdapter,
    actorUsername: string,
    patch: Partial<{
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
    }>,
    forwardMainAudit?: MainAuditForwarder
  ): Promise<AdminPerimeterConfigRecord> {
    const current = await this.ensureConfig(db);
    const nextHost =
      typeof patch.adminHostname === 'string' && patch.adminHostname.trim()
        ? patch.adminHostname.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0]
        : current.adminHostname;
    const nextTtl =
      typeof patch.sessionTtlSeconds === 'number' && Number.isFinite(patch.sessionTtlSeconds)
        ? Math.max(60, Math.min(900, Math.round(patch.sessionTtlSeconds)))
        : current.sessionTtlSeconds;
    const nextIdle =
      typeof patch.idleTimeoutSeconds === 'number' && Number.isFinite(patch.idleTimeoutSeconds)
        ? Math.max(30, Math.min(nextTtl, Math.round(patch.idleTimeoutSeconds)))
        : Math.min(nextTtl, current.idleTimeoutSeconds);

    const fingerprints = Array.isArray(patch.allowedMtlsFingerprints)
      ? Array.from(
          new Set(
            patch.allowedMtlsFingerprints
              .map((f) => String(f || '').trim().toLowerCase().replace(/:/g, ''))
              .filter((f) => /^[a-f0-9]{64}$/.test(f))
          )
        )
      : current.allowedMtlsFingerprints;

    const nowIso = new Date().toISOString();
    await db
      .prepare(
        `UPDATE admin_perimeter_config SET
          admin_hostname = ?,
          require_cloudflare_access = ?,
          access_team_domain = ?,
          access_aud = ?,
          require_mtls = ?,
          allowed_mtls_fingerprints_json = ?,
          enforce_host_isolation = ?,
          require_break_glass_for_high_risk = ?,
          session_ttl_seconds = ?,
          idle_timeout_seconds = ?,
          updated_at = ?,
          updated_by = ?
         WHERE id = 'primary'`
      )
      .bind(
        nextHost,
        (patch.requireCloudflareAccess ?? current.requireCloudflareAccess) ? 1 : 0,
        patch.accessTeamDomain !== undefined ? patch.accessTeamDomain?.trim() || null : current.accessTeamDomain,
        patch.accessAud !== undefined ? patch.accessAud?.trim() || null : current.accessAud,
        (patch.requireMtls ?? current.requireMtls) ? 1 : 0,
        JSON.stringify(fingerprints),
        (patch.enforceHostIsolation ?? current.enforceHostIsolation) ? 1 : 0,
        (patch.requireBreakGlassForHighRisk ?? current.requireBreakGlassForHighRisk) ? 1 : 0,
        nextTtl,
        nextIdle,
        nowIso,
        actorUsername
      )
      .run();

    const updated = await this.ensureConfig(db);
    await AdminAuditService.record(
      db,
      {
        actorUsername,
        category: 'PERIMETER',
        action: 'PERIMETER_CONFIG_UPDATED',
        outcome: 'ALLOW',
        hostname: updated.adminHostname,
        revocationEpoch: updated.panicRevocationEpoch,
        details: {
          requireCloudflareAccess: updated.requireCloudflareAccess,
          requireMtls: updated.requireMtls,
          enforceHostIsolation: updated.enforceHostIsolation,
          requireBreakGlassForHighRisk: updated.requireBreakGlassForHighRisk,
          sessionTtlSeconds: updated.sessionTtlSeconds,
          idleTimeoutSeconds: updated.idleTimeoutSeconds
        }
      },
      forwardMainAudit
    );

    return updated;
  },

  async validatePerimeter(params: {
    headers: Headers;
    url: string;
    db: SecurityDbAdapter;
    env?: AdminAccessEnv;
    actorUsername?: string;
    ipAddress?: string;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<AdminAccessValidationResult> {
    const config = await this.ensureConfig(params.db, params.env);
    const hostname = extractHostname(params.headers, params.url);

    // 1. Separate Admin Hostname Enforcement
    if (config.enforceHostIsolation) {
      const targetHost = config.adminHostname.toLowerCase();
      const isAllowedAdminHost =
        hostname === targetHost ||
        (targetHost === 'admin.*' && hostname.startsWith('admin.'));
      if (!isAllowedAdminHost) {
        await AdminAuditService.record(
          params.db,
          {
            actorUsername: params.actorUsername || null,
            category: 'ISOLATION',
            action: 'HOST_PERIMETER_CHECK',
            outcome: 'DENY',
            hostname,
            ipAddress: params.ipAddress,
            revocationEpoch: config.panicRevocationEpoch,
            details: {
              reason: `Admin perimeter route accessed via non-admin hostname '${hostname}' (expected '${targetHost}')`
            }
          },
          params.forwardMainAudit
        );
        return {
          allowed: false,
          status: 403,
          errorCode: 'ADMIN_PERIMETER_HOST_MISMATCH',
          error: `Admin Perimeter Denied: Host '${hostname}' is not authorized for administrative control. Use isolated admin hostname '${targetHost}'.`,
          hostname,
          config
        };
      }
    }

    // 2. Reject Direct-Origin Spoofed Access Identity Headers without Signed Access JWT
    const accessJwt = params.headers.get('cf-access-jwt-assertion')?.trim() || '';
    const spoofedEmailHeader = params.headers.get('cf-access-authenticated-user-email')?.trim();
    if (spoofedEmailHeader && !accessJwt) {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername || null,
          category: 'PERIMETER',
          action: 'DIRECT_ORIGIN_BYPASS_ATTEMPT',
          outcome: 'DENY',
          hostname,
          ipAddress: params.ipAddress,
          revocationEpoch: config.panicRevocationEpoch,
          details: {
            reason: 'Unsigned Cf-Access-Authenticated-User-Email header rejected without verified Cf-Access-Jwt-Assertion'
          }
        },
        params.forwardMainAudit
      );
      return {
        allowed: false,
        status: 403,
        errorCode: 'ACCESS_DIRECT_BYPASS_REJECTED',
        error: 'Fail-Closed Perimeter Defense: Unsigned Cloudflare Access identity header rejected without a verified Access JWT assertion.',
        hostname,
        config
      };
    }

    // 3. Cloudflare Access JWT Enforcement (when enabled OR when assertion is presented)
    let accessClaims: AdminAccessValidationResult['accessClaims'] | undefined;
    if (config.requireCloudflareAccess || accessJwt) {
      if (!accessJwt) {
        await AdminAuditService.record(
          params.db,
          {
            actorUsername: params.actorUsername || null,
            category: 'PERIMETER',
            action: 'CF_ACCESS_JWT_MISSING',
            outcome: 'DENY',
            hostname,
            ipAddress: params.ipAddress,
            revocationEpoch: config.panicRevocationEpoch,
            details: { reason: 'Missing required Cf-Access-Jwt-Assertion header' }
          },
          params.forwardMainAudit
        );
        return {
          allowed: false,
          status: 401,
          errorCode: 'CF_ACCESS_JWT_REQUIRED',
          error: 'Cloudflare Access Zero-Trust Perimeter requires a valid Cf-Access-Jwt-Assertion token.',
          hostname,
          config
        };
      }

      const verifyRes = await verifyCloudflareAccessJwt(accessJwt, config, params.env);
      if (!verifyRes.valid || !verifyRes.claims) {
        await AdminAuditService.record(
          params.db,
          {
            actorUsername: params.actorUsername || null,
            category: 'PERIMETER',
            action: 'CF_ACCESS_JWT_REJECTED',
            outcome: 'DENY',
            hostname,
            ipAddress: params.ipAddress,
            revocationEpoch: config.panicRevocationEpoch,
            details: { reason: verifyRes.error || 'Access JWT verification failed' }
          },
          params.forwardMainAudit
        );
        return {
          allowed: false,
          status: 403,
          errorCode: verifyRes.errorCode || 'CF_ACCESS_JWT_INVALID',
          error: verifyRes.error || 'Invalid Cloudflare Access JWT assertion.',
          hostname,
          config
        };
      }
      accessClaims = verifyRes.claims;
    }

    // 4. mTLS Client Certificate Enforcement
    const certVerified = (
      params.headers.get('cf-client-cert-verified') ||
      params.headers.get('x-client-cert-verified') ||
      ''
    )
      .trim()
      .toUpperCase();
    const certSha256 = (
      params.headers.get('cf-client-cert-sha256') ||
      params.headers.get('x-client-cert-sha256') ||
      ''
    )
      .trim()
      .toLowerCase()
      .replace(/:/g, '');

    if (config.requireMtls) {
      if (certVerified !== 'SUCCESS') {
        await AdminAuditService.record(
          params.db,
          {
            actorUsername: params.actorUsername || accessClaims?.email || null,
            category: 'PERIMETER',
            action: 'MTLS_HANDSHAKE_MISSING',
            outcome: 'DENY',
            hostname,
            ipAddress: params.ipAddress,
            revocationEpoch: config.panicRevocationEpoch,
            details: { reason: `mTLS client certificate verification missing or not SUCCESS (got '${certVerified || 'NONE'}')` }
          },
          params.forwardMainAudit
        );
        return {
          allowed: false,
          status: 403,
          errorCode: 'MTLS_CLIENT_CERT_REQUIRED',
          error: 'mTLS Perimeter Denied: Valid verified client certificate is required for administrative access.',
          hostname,
          config
        };
      }

      if (!/^[a-f0-9]{64}$/.test(certSha256)) {
        await AdminAuditService.record(
          params.db,
          {
            actorUsername: params.actorUsername || accessClaims?.email || null,
            category: 'PERIMETER',
            action: 'MTLS_FINGERPRINT_MALFORMED',
            outcome: 'DENY',
            hostname,
            ipAddress: params.ipAddress,
            revocationEpoch: config.panicRevocationEpoch,
            details: { reason: 'Client certificate SHA-256 fingerprint missing or malformed' }
          },
          params.forwardMainAudit
        );
        return {
          allowed: false,
          status: 403,
          errorCode: 'MTLS_FINGERPRINT_REQUIRED',
          error: 'mTLS Perimeter Denied: Client certificate SHA-256 fingerprint header missing or malformed.',
          hostname,
          config
        };
      }

      if (config.allowedMtlsFingerprints.length > 0) {
        const matched = config.allowedMtlsFingerprints.some((allowedFp) =>
          constantTimeEqualStr(allowedFp, certSha256)
        );
        if (!matched) {
          await AdminAuditService.record(
            params.db,
            {
              actorUsername: params.actorUsername || accessClaims?.email || null,
              category: 'PERIMETER',
              action: 'MTLS_FINGERPRINT_UNTRUSTED',
              outcome: 'DENY',
              hostname,
              ipAddress: params.ipAddress,
              revocationEpoch: config.panicRevocationEpoch,
              details: { reason: `mTLS cert fingerprint ${certSha256.slice(0, 12)}... is not in allowlist` }
            },
            params.forwardMainAudit
          );
          return {
            allowed: false,
            status: 403,
            errorCode: 'MTLS_FINGERPRINT_UNTRUSTED',
            error: 'mTLS Perimeter Denied: Presented client certificate fingerprint is not authorized.',
            hostname,
            config
          };
        }
      }
    }

    return {
      allowed: true,
      status: 200,
      hostname,
      accessClaims,
      mtlsFingerprint: certSha256 || null,
      config
    };
  }
};

function mapPerimeterConfig(row: any): AdminPerimeterConfigRecord {
  let fingerprints: string[] = [];
  try {
    const parsed = JSON.parse(row?.allowed_mtls_fingerprints_json || '[]');
    if (Array.isArray(parsed)) fingerprints = parsed;
  } catch {
    fingerprints = [];
  }
  return {
    id: row?.id || 'primary',
    adminHostname: String(row?.admin_hostname || 'admin.serverless-security.local').toLowerCase(),
    requireCloudflareAccess: Boolean(row?.require_cloudflare_access),
    accessTeamDomain: row?.access_team_domain || null,
    accessAud: row?.access_aud || null,
    requireMtls: Boolean(row?.require_mtls),
    allowedMtlsFingerprints: fingerprints,
    enforceHostIsolation: Boolean(row?.enforce_host_isolation),
    requireBreakGlassForHighRisk: row?.require_break_glass_for_high_risk !== undefined
      ? Boolean(row.require_break_glass_for_high_risk)
      : true,
    sessionTtlSeconds: Number(row?.session_ttl_seconds || 900),
    idleTimeoutSeconds: Number(row?.idle_timeout_seconds || 300),
    panicRevocationEpoch: Number(row?.panic_revocation_epoch || 1),
    updatedAt: row?.updated_at || new Date().toISOString(),
    updatedBy: row?.updated_by || null
  };
}

async function verifyCloudflareAccessJwt(
  token: string,
  config: AdminPerimeterConfigRecord,
  env?: AdminAccessEnv
): Promise<{
  valid: boolean;
  errorCode?: string;
  error?: string;
  claims?: {
    sub: string;
    email?: string;
    iss: string;
    aud: string | string[];
    amr: string[];
    exp: number;
  };
}> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, errorCode: 'CF_ACCESS_JWT_MALFORMED', error: 'Malformed Cloudflare Access JWT.' };
  }

  let header: any;
  let payload: any;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(parts[1])));
  } catch {
    return { valid: false, errorCode: 'CF_ACCESS_JWT_DECODE_ERROR', error: 'Unable to decode Cloudflare Access JWT.' };
  }

  if (!header?.alg || String(header.alg).toLowerCase() === 'none') {
    return { valid: false, errorCode: 'CF_ACCESS_JWT_ALG_NONE', error: 'Unsigned alg:none Access JWT rejected.' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    return { valid: false, errorCode: 'CF_ACCESS_JWT_EXPIRED', error: 'Cloudflare Access JWT has expired.' };
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) {
    return { valid: false, errorCode: 'CF_ACCESS_JWT_NOT_YET_VALID', error: 'Cloudflare Access JWT nbf is in the future.' };
  }

  const expectedTeamDomain = (config.accessTeamDomain || env?.CF_ACCESS_TEAM_DOMAIN || '').trim();
  if (expectedTeamDomain) {
    const expectedIss = expectedTeamDomain.startsWith('http')
      ? expectedTeamDomain.replace(/\/+$/, '')
      : `https://${expectedTeamDomain.replace(/\/+$/, '')}`;
    if (String(payload.iss || '').replace(/\/+$/, '') !== expectedIss) {
      return {
        valid: false,
        errorCode: 'CF_ACCESS_ISS_MISMATCH',
        error: `Cloudflare Access JWT issuer mismatch (expected '${expectedIss}').`
      };
    }
  }

  const expectedAud = (config.accessAud || env?.CF_ACCESS_AUD || '').trim();
  if (expectedAud) {
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(expectedAud)) {
      return {
        valid: false,
        errorCode: 'CF_ACCESS_AUD_MISMATCH',
        error: 'Cloudflare Access JWT audience tag (aud) does not match configured admin policy.'
      };
    }
  }

  if (!payload.sub && !payload.email) {
    return { valid: false, errorCode: 'CF_ACCESS_IDENTITY_MISSING', error: 'Access JWT missing sub/email claim.' };
  }

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const sigBytes = base64UrlDecodeBytes(parts[2]);
  const alg = String(header.alg);

  if (alg === 'HS256') {
    const testSecret = env?.CF_ACCESS_TEST_SECRET?.trim();
    if (!testSecret) {
      return {
        valid: false,
        errorCode: 'CF_ACCESS_HS256_DISABLED',
        error: 'HS256 Access JWT verification requires explicit CF_ACCESS_TEST_SECRET configuration.'
      };
    }
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(testSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify('HMAC', key, sigBytes as BufferSource, signingInput as BufferSource);
    if (!ok) {
      return { valid: false, errorCode: 'CF_ACCESS_SIGNATURE_INVALID', error: 'Access JWT signature verification failed.' };
    }
  } else if (alg === 'RS256') {
    const jwksKeys = await loadAccessJwks(expectedTeamDomain, env?.CF_ACCESS_JWKS_JSON);
    if (jwksKeys.length === 0) {
      return {
        valid: false,
        errorCode: 'CF_ACCESS_JWKS_UNAVAILABLE',
        error: 'Cloudflare Access JWKS public keys are unavailable for RS256 verification.'
      };
    }
    const matchingKeys = header.kid
      ? jwksKeys.filter((k) => k.kid === header.kid)
      : jwksKeys;
    const candidates = matchingKeys.length > 0 ? matchingKeys : jwksKeys;
    let verified = false;
    for (const jwk of candidates) {
      try {
        const pubKey = await crypto.subtle.importKey(
          'jwk',
          jwk,
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
          false,
          ['verify']
        );
        const ok = await crypto.subtle.verify(
          'RSASSA-PKCS1-v1_5',
          pubKey,
          sigBytes as BufferSource,
          signingInput as BufferSource
        );
        if (ok) {
          verified = true;
          break;
        }
      } catch {
        // try next key
      }
    }
    if (!verified) {
      return { valid: false, errorCode: 'CF_ACCESS_RS256_INVALID', error: 'Cloudflare Access RS256 signature failed.' };
    }
  } else {
    return {
      valid: false,
      errorCode: 'CF_ACCESS_ALG_UNSUPPORTED',
      error: `Unsupported Access JWT algorithm '${alg}'. Expected RS256 or configured HS256 test secret.`
    };
  }

  return {
    valid: true,
    claims: {
      sub: String(payload.sub || payload.email),
      email: typeof payload.email === 'string' ? payload.email : undefined,
      iss: String(payload.iss || ''),
      aud: payload.aud,
      amr: Array.isArray(payload.amr) ? payload.amr.map((v: any) => String(v)) : [],
      exp: payload.exp
    }
  };
}

async function loadAccessJwks(teamDomain: string, jwksJsonEnv?: string): Promise<any[]> {
  if (jwksJsonEnv?.trim()) {
    try {
      const parsed = JSON.parse(jwksJsonEnv);
      if (Array.isArray(parsed?.keys)) return parsed.keys;
    } catch {
      return [];
    }
  }

  if (!teamDomain) return [];
  const baseUrl = teamDomain.startsWith('http')
    ? teamDomain.replace(/\/+$/, '')
    : `https://${teamDomain.replace(/\/+$/, '')}`;
  const cacheEntry = jwksCache.get(baseUrl);
  if (cacheEntry && Date.now() - cacheEntry.fetchedAt < 300_000) {
    return cacheEntry.keys;
  }

  try {
    const res = await fetch(`${baseUrl}/cdn-cgi/access/certs`);
    if (!res.ok) return [];
    const data: any = await res.json().catch(() => ({}));
    const keys = Array.isArray(data?.keys) ? data.keys : [];
    if (keys.length > 0) {
      jwksCache.set(baseUrl, { fetchedAt: Date.now(), keys });
    }
    return keys;
  } catch {
    return [];
  }
}
