/**
 * Comprehensive Automated Verification Suite for:
 * 1. AdminAccessWorker (Isolated hostname, Cloudflare Access RS256 JWKS & HS256 JWT, mTLS SHA-256 allowlist, fail-closed spoof protection)
 * 2. AdminSessionDO & AdminSessionManager (15-min TTL ceiling, 5-min idle timeout, fresh-auth check, Panic Button epoch bump & WS 4001 close)
 * 3. BreakGlassWorkflow (WebCrypto ECDSA P-256 second device SPKI registration, immutable SHA-256 action_hash, 60s expiry, tamper detection, single-use replay guard)
 * 4. PublicApplicationWorker (Host isolation + least-privilege DB proxy blocking admin tables)
 * 5. HoneypotWorker (Decoy endpoints, zero secret leakage, IP auto-blocking on non-loopback IPs, audit + SSE hook)
 * 6. Express + Cloudflare Worker HTTP Parity & Header ThemeToggle persistence check
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_admin_sec_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_admin_sec_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
process.env.SECURITY_DB_PATH = tmpExpressDbPath;

function createAsyncD1Adapter(sqliteDb: any) {
  return {
    prepare(sql: string) {
      let params: any[] = [];
      const stmt: any = {
        bind(...args: any[]) {
          params = args;
          return stmt;
        },
        async first<T = any>(colName?: string): Promise<T | null> {
          return (sqliteDb.prepare(sql).bind(...params).first(colName) as T) ?? null;
        },
        async all<T = any>(): Promise<{ results: T[]; success?: boolean }> {
          return sqliteDb.prepare(sql).bind(...params).all() as { results: T[]; success?: boolean };
        },
        async run() {
          const r = sqliteDb.prepare(sql).bind(...params).run();
          return {
            success: r.success,
            changes: r.changes,
            meta: { changes: r.changes, last_row_id: r.lastRowId }
          };
        }
      };
      return stmt;
    }
  };
}

function base64UrlEncodeBytes(bytes: Uint8Array | Buffer): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function signHs256Jwt(header: Record<string, any>, payload: Record<string, any>, secret: string): string {
  const h = base64UrlEncodeBytes(Buffer.from(JSON.stringify(header)));
  const p = base64UrlEncodeBytes(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sig = base64UrlEncodeBytes(crypto.createHmac('sha256', secret).update(signingInput).digest());
  return `${signingInput}.${sig}`;
}

async function signRs256Jwt(
  header: Record<string, any>,
  payload: Record<string, any>,
  privateKey: CryptoKey
): Promise<string> {
  const h = base64UrlEncodeBytes(Buffer.from(JSON.stringify(header)));
  const p = base64UrlEncodeBytes(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sigBuf))}`;
}

async function runTests() {
  console.log('\n=== RUNNING ADMIN SECURITY LAYER, DO PANIC, BREAK-GLASS & HONEYPOT TESTS ===\n');

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { CONFIG } = await import('../server/config/env.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { hashPassword, signJwt } = await import('../server/utils/crypto.ts');
  const { AdminAccessWorker } = await import('../src/security/adminAccessWorker.ts');
  const { AdminSessionDO, AdminSessionManager } = await import('../src/durableObjects/AdminSessionDO.ts');
  const { BreakGlassWorkflow } = await import('../src/security/breakGlassWorkflow.ts');
  const { PublicApplicationWorker } = await import('../src/security/publicAppWorker.ts');
  const { HoneypotWorker } = await import('../src/security/honeypotWorker.ts');
  const { AdminAuditService } = await import('../src/security/adminAuditService.ts');
  const workerMod = await import('../src/worker.ts');
  const worker = workerMod.default;

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    // Prepare Express test server with Honeypot early hook mirroring server.ts
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);

    const expressAdapter = {
      prepare(sql: string) {
        return db.prepare(sql);
      }
    };

    app.use(async (req, res, next) => {
      const forwarded = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      const sourceIp = forwarded || req.ip || '127.0.0.1';
      if (HoneypotWorker.isDecoyPath(req.path)) {
        const trap = await HoneypotWorker.handleDecoyHit({
          db: expressAdapter,
          path: req.path,
          method: req.method,
          sourceIp,
          userAgent: req.get('user-agent') || null
        });
        return res.status(trap.status).json(trap.body);
      }
      next();
    });

    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // Mock Resend / Gmail outbound calls so Break-Glass email alert never touches external network
    const interceptedEmails: any[] = [];
    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url.includes('api.resend.com') || url.includes('gmail.googleapis.com')) {
        interceptedEmails.push({ url, body: init?.body });
        return Promise.resolve(new Response(JSON.stringify({ id: `mock_msg_${interceptedEmails.length}` }), { status: 200 }));
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    // Seed admin and ordinary developer users in Express DB
    const adminUser = userRepository.findByUsername('secops_admin')!;
    assert.ok(adminUser, 'Seeded secops_admin must exist');

    const devUser = userRepository.create({
      username: 'regular_dev',
      password: 'DevPass#Secure1',
      role: 'Developer',
      base_risk_score: 20,
      status: 'APPROVED',
      department: 'Engineering',
      mfa_enabled: true
    });

    const adminJti = `jti_adm_${crypto.randomBytes(4).toString('hex')}`;
    const adminToken = signJwt({ sub: adminUser.id, username: adminUser.username, role: adminUser.role, jti: adminJti });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role as any,
      token: adminToken,
      expiresInSeconds: 3600
    });

    const devJti = `jti_dev_${crypto.randomBytes(4).toString('hex')}`;
    const devToken = signJwt({ sub: devUser.id, username: devUser.username, role: devUser.role, jti: devJti });
    sessionRepository.createSession({
      userId: devUser.id,
      username: devUser.username,
      role: devUser.role as any,
      token: devToken,
      expiresInSeconds: 3600
    });

    // -------------------------------------------------------------------------
    // TEST 1: Express Auth & RBAC enforcement on /api/admin/*
    // -------------------------------------------------------------------------
    const unauthAdminRes = await originalFetch(`${baseUrl}/api/admin/perimeter/config`);
    assert.strictEqual(unauthAdminRes.status, 401, 'Unauthenticated /api/admin/* must return 401');

    const devAdminRes = await originalFetch(`${baseUrl}/api/admin/perimeter/config`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.strictEqual(devAdminRes.status, 403, 'Non-admin Developer must receive 403 on /api/admin/*');

    const adminCfgRes = await originalFetch(`${baseUrl}/api/admin/perimeter/config`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(adminCfgRes.status, 200, 'Authenticated admin must fetch perimeter config');
    const adminCfgJson: any = await adminCfgRes.json();
    assert.strictEqual(adminCfgJson.designatedAdminEmail, 'saidineshreddyp255@gmail.com');
    console.log('✔ PASS 1: Express /api/admin/* enforces 401 unauthenticated & 403 RBAC isolation');

    // -------------------------------------------------------------------------
    // TEST 2: AdminAccessWorker Perimeter (Spoof, Alg:none, Exp, Aud, HS256, RS256, mTLS, Host Isolation)
    // -------------------------------------------------------------------------
    const workerDb = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const workerD1 = createAsyncD1Adapter(workerDb);
    const workerJwtSecret = CONFIG.JWT_SECRET;
    const workerEnvBase: any = {
      DB: workerD1,
      JWT_SECRET: workerJwtSecret,
      CF_ACCESS_TEST_SECRET: 'cf_access_unit_test_secret_32bytes_min',
      CF_ACCESS_TEAM_DOMAIN: 'secops-corp.cloudflareaccess.com',
      CF_ACCESS_AUD: 'aud_admin_perimeter_v1',
      ADMIN_HOSTNAME: 'admin.secops.internal'
    };

    // Provision RS256 JWKS keypair for Cloudflare Access JWKS testing
    const rsaKeys = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['sign', 'verify']
    );
    const rsaPubJwk = await crypto.subtle.exportKey('jwk', rsaKeys.publicKey);
    (rsaPubJwk as any).kid = 'cf-access-test-kid-1';
    (rsaPubJwk as any).use = 'sig';
    (rsaPubJwk as any).alg = 'RS256';
    workerEnvBase.CF_ACCESS_JWKS_JSON = JSON.stringify({ keys: [rsaPubJwk] });

    const validMtlsFp = 'a'.repeat(64);
    await AdminAccessWorker.updateConfig(workerD1, 'secops_admin', {
      adminHostname: 'admin.secops.internal',
      enforceHostIsolation: true,
      requireCloudflareAccess: true,
      accessTeamDomain: 'secops-corp.cloudflareaccess.com',
      accessAud: 'aud_admin_perimeter_v1',
      requireMtls: true,
      allowedMtlsFingerprints: [validMtlsFp]
    });

    // 2a. Public host rejected with 403 ADMIN_PERIMETER_HOST_MISMATCH
    const badHostCheck = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({ host: 'app.public-users.com' }),
      url: 'https://app.public-users.com/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(badHostCheck.allowed, false);
    assert.strictEqual(badHostCheck.status, 403);
    assert.strictEqual(badHostCheck.errorCode, 'ADMIN_PERIMETER_HOST_MISMATCH');

    // 2b. Unsigned direct-origin spoof header rejected with 403 ACCESS_DIRECT_BYPASS_REJECTED
    const spoofCheck = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-authenticated-user-email': 'attacker@evil.com'
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(spoofCheck.allowed, false);
    assert.strictEqual(spoofCheck.status, 403);
    assert.strictEqual(spoofCheck.errorCode, 'ACCESS_DIRECT_BYPASS_REJECTED');

    // 2c. Missing Access JWT -> 401 CF_ACCESS_JWT_REQUIRED
    const missingJwtCheck = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({ host: 'admin.secops.internal' }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(missingJwtCheck.allowed, false);
    assert.strictEqual(missingJwtCheck.status, 401);
    assert.strictEqual(missingJwtCheck.errorCode, 'CF_ACCESS_JWT_REQUIRED');

    // 2d. alg:none JWT -> 403 CF_ACCESS_JWT_ALG_NONE
    const algNoneJwt = `${base64UrlEncodeBytes(Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })))}.${base64UrlEncodeBytes(
      Buffer.from(JSON.stringify({ sub: 'admin1', iss: 'https://secops-corp.cloudflareaccess.com', aud: ['aud_admin_perimeter_v1'], exp: Math.floor(Date.now() / 1000) + 300 }))
    )}.`;
    const algNoneRes = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-jwt-assertion': algNoneJwt
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(algNoneRes.allowed, false);
    assert.strictEqual(algNoneRes.errorCode, 'CF_ACCESS_JWT_ALG_NONE');

    // 2e. Wrong aud -> 403 CF_ACCESS_AUD_MISMATCH
    const wrongAudJwt = signHs256Jwt(
      { alg: 'HS256', typ: 'JWT' },
      {
        sub: 'usr_secops',
        email: 'saidineshreddyp255@gmail.com',
        iss: 'https://secops-corp.cloudflareaccess.com',
        aud: ['wrong_aud'],
        exp: Math.floor(Date.now() / 1000) + 300
      },
      workerEnvBase.CF_ACCESS_TEST_SECRET
    );
    const wrongAudRes = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-jwt-assertion': wrongAudJwt
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(wrongAudRes.allowed, false);
    assert.strictEqual(wrongAudRes.errorCode, 'CF_ACCESS_AUD_MISMATCH');

    // 2f. Valid RS256 Access JWT + untrusted mTLS fingerprint -> 403 MTLS_FINGERPRINT_UNTRUSTED
    const validRs256Jwt = await signRs256Jwt(
      { alg: 'RS256', typ: 'JWT', kid: 'cf-access-test-kid-1' },
      {
        sub: 'cf_sub_secops_admin',
        email: 'saidineshreddyp255@gmail.com',
        iss: 'https://secops-corp.cloudflareaccess.com',
        aud: ['aud_admin_perimeter_v1'],
        amr: ['pwd', 'hwk', 'mfa'],
        exp: Math.floor(Date.now() / 1000) + 600
      },
      rsaKeys.privateKey
    );

    const untrustedMtlsRes = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-jwt-assertion': validRs256Jwt,
        'cf-client-cert-verified': 'SUCCESS',
        'cf-client-cert-sha256': 'b'.repeat(64)
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(untrustedMtlsRes.allowed, false);
    assert.strictEqual(untrustedMtlsRes.errorCode, 'MTLS_FINGERPRINT_UNTRUSTED');

    // 2g. Valid RS256 + matching mTLS + admin hostname -> ALLOWED
    const validRs256Ok = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-jwt-assertion': validRs256Jwt,
        'cf-client-cert-verified': 'SUCCESS',
        'cf-client-cert-sha256': validMtlsFp
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(validRs256Ok.allowed, true);
    assert.strictEqual(validRs256Ok.accessClaims?.email, 'saidineshreddyp255@gmail.com');

    // 2h. Valid HS256 test secret JWT + matching mTLS -> ALLOWED
    const validHs256Jwt = signHs256Jwt(
      { alg: 'HS256', typ: 'JWT' },
      {
        sub: 'cf_sub_hs256',
        email: 'saidineshreddyp255@gmail.com',
        iss: 'https://secops-corp.cloudflareaccess.com',
        aud: ['aud_admin_perimeter_v1'],
        amr: ['pwd', 'mfa'],
        exp: Math.floor(Date.now() / 1000) + 600
      },
      workerEnvBase.CF_ACCESS_TEST_SECRET
    );
    const validHs256Ok = await AdminAccessWorker.validatePerimeter({
      headers: new Headers({
        host: 'admin.secops.internal',
        'cf-access-jwt-assertion': validHs256Jwt,
        'cf-client-cert-verified': 'SUCCESS',
        'cf-client-cert-sha256': validMtlsFp
      }),
      url: 'https://admin.secops.internal/api/admin/sessions',
      db: workerD1,
      env: workerEnvBase
    });
    assert.strictEqual(validHs256Ok.allowed, true);
    console.log('✔ PASS 2: AdminAccessWorker validates hostname isolation, spoof rejection, RS256 JWKS, HS256, and mTLS allowlist');

    // -------------------------------------------------------------------------
    // TEST 3: PublicApplicationWorker Least-Privilege DB Proxy & Host Isolation
    // -------------------------------------------------------------------------
    assert.strictEqual(PublicApplicationWorker.isAdminPerimeterRoute('/api/admin/sessions', 'GET'), true);
    assert.strictEqual(PublicApplicationWorker.isAdminPerimeterRoute('/api/system/policy-config', 'GET'), false);
    assert.strictEqual(PublicApplicationWorker.isAdminPerimeterRoute('/api/system/policy-config', 'POST'), true);

    const publicProxy = PublicApplicationWorker.createLeastPrivilegeDbProxy(workerD1);
    assert.throws(
      () => publicProxy.prepare('SELECT * FROM admin_do_sessions'),
      /ISOLATION_BOUNDARY_VIOLATION/,
      'PublicApplicationWorker DB proxy must block admin_do_sessions'
    );
    assert.throws(
      () => publicProxy.prepare('SELECT * FROM break_glass_requests'),
      /ISOLATION_BOUNDARY_VIOLATION/,
      'PublicApplicationWorker DB proxy must block break_glass_requests'
    );
    const allowedUsersRow = await publicProxy.prepare('SELECT COUNT(*) as c FROM users').first<any>();
    assert.ok(Number(allowedUsersRow?.c) >= 1, 'Public DB proxy permits ordinary user tables');

    const isolationDenied = await PublicApplicationWorker.checkPublicHostIsolation({
      headers: new Headers({ host: 'public.example.com' }),
      url: 'https://public.example.com/api/admin/sessions',
      db: workerD1,
      pathname: '/api/admin/sessions',
      method: 'GET'
    });
    assert.strictEqual(isolationDenied.allowed, false);
    assert.strictEqual(isolationDenied.status, 403);
    console.log('✔ PASS 3: PublicApplicationWorker enforces least-privilege DB proxy & public host isolation');

    // -------------------------------------------------------------------------
    // TEST 4: AdminSessionDO & AdminSessionManager (15m TTL, Idle, Fresh-Auth, Panic WS 4001)
    // -------------------------------------------------------------------------
    const createdSess = await AdminSessionManager.createSession({
      db: workerD1,
      userId: 'usr_secops',
      username: 'secops_admin',
      role: 'Admin',
      ttlSeconds: 3600 // intentionally over 900s to test strict 15-min cap
    });
    const ttlDeltaSec = Math.round((Date.parse(createdSess.expiresAt) - Date.parse(createdSess.createdAt)) / 1000);
    assert.strictEqual(ttlDeltaSec, 900, 'Admin session lifetime must be capped strictly at 900s (15 min)');

    // 4a. Idle timeout exceeded (>300s) -> 401 ADMIN_SESSION_IDLE_EXPIRED
    const idleExpiredRes = await AdminSessionManager.verifyAndTouchSession({
      db: workerD1,
      sessionId: createdSess.id,
      nowMs: Date.parse(createdSess.createdAt) + 305_000
    });
    assert.strictEqual(idleExpiredRes.valid, false);
    assert.strictEqual(idleExpiredRes.errorCode, 'ADMIN_SESSION_IDLE_EXPIRED');

    // 4b. Absolute 15-min TTL exceeded -> 401 ADMIN_SESSION_EXPIRED
    const sessForAbsTest = await AdminSessionManager.createSession({
      db: workerD1,
      userId: 'usr_secops',
      username: 'secops_admin',
      role: 'Admin'
    });
    const absExpiredRes = await AdminSessionManager.verifyAndTouchSession({
      db: workerD1,
      sessionId: sessForAbsTest.id,
      nowMs: Date.parse(sessForAbsTest.createdAt) + 905_000
    });
    assert.strictEqual(absExpiredRes.valid, false);
    assert.strictEqual(absExpiredRes.errorCode, 'ADMIN_SESSION_EXPIRED');

    // 4c. Fresh-auth check (> 5m) -> 403 ADMIN_FRESH_AUTH_REQUIRED
    const sessForFresh = await AdminSessionManager.createSession({
      db: workerD1,
      userId: 'usr_secops',
      username: 'secops_admin',
      role: 'Admin'
    });
    // Slide activity at 250s so idle doesn't expire, then test freshAuth at 310s
    await AdminSessionManager.verifyAndTouchSession({
      db: workerD1,
      sessionId: sessForFresh.id,
      nowMs: Date.parse(sessForFresh.createdAt) + 250_000
    });
    const staleFreshRes = await AdminSessionManager.verifyAndTouchSession({
      db: workerD1,
      sessionId: sessForFresh.id,
      requireFreshAuth: true,
      freshAuthMaxAgeSeconds: 300,
      nowMs: Date.parse(sessForFresh.createdAt) + 310_000
    });
    assert.strictEqual(staleFreshRes.valid, false);
    assert.strictEqual(staleFreshRes.status, 403);
    assert.strictEqual(staleFreshRes.errorCode, 'ADMIN_FRESH_AUTH_REQUIRED');

    // 4d. AdminSessionDO direct class + WebSocket close code 4001 on Panic
    const doStorageMap = new Map<string, any>();
    const mockDoState = {
      storage: {
        async get(k: string) {
          return doStorageMap.get(k);
        },
        async put(k: string, v: any) {
          doStorageMap.set(k, v);
        }
      }
    };
    const closedEvents: Array<{ code?: number; reason?: string; sent: string[] }> = [];
    const origWebSocketPair = (globalThis as any).WebSocketPair;
    (globalThis as any).WebSocketPair = function MockWebSocketPair(this: any) {
      const sent: string[] = [];
      const serverSock = {
        accept() {},
        send(msg: string) {
          sent.push(msg);
        },
        close(code?: number, reason?: string) {
          closedEvents.push({ code, reason, sent: [...sent] });
        },
        addEventListener() {}
      };
      return [{}, serverSock];
    };

    const sessionDo = new AdminSessionDO(mockDoState);
    const wsRes = await sessionDo.fetch(
      new Request('https://admin-session-do.internal/ws', { headers: { Upgrade: 'websocket' } })
    );
    assert.strictEqual(wsRes.status, 101, 'AdminSessionDO /ws must return 101 Switching Protocols');

    const localSocketEvents: Array<{ code?: number; reason?: string }> = [];
    AdminSessionManager.registerLocalSocket('conn_unit_1', sessForFresh.id, {
      send() {},
      close(code, reason) {
        localSocketEvents.push({ code, reason });
      }
    });

    const panicOut = await AdminSessionManager.panicRevokeAll({
      db: workerD1,
      actorUsername: 'secops_admin',
      reason: 'Compromise drill'
    });
    const doPanicRes = await sessionDo.fetch(new Request('https://admin-session-do.internal/panic', { method: 'POST' }));
    const doPanicJson: any = await doPanicRes.json();

    if (origWebSocketPair) {
      (globalThis as any).WebSocketPair = origWebSocketPair;
    } else {
      delete (globalThis as any).WebSocketPair;
    }

    assert.ok(panicOut.newEpoch >= 2, 'Panic button must increment revocation epoch');
    assert.strictEqual(localSocketEvents[0]?.code, 4001, 'Local AdminSessionManager WebSocket must close with code 4001');
    assert.strictEqual(doPanicJson.closedWebSockets, 1, 'AdminSessionDO /panic must terminate active WebSockets');
    assert.strictEqual(closedEvents[0]?.code, 4001, 'AdminSessionDO WebSocket must close with code 4001');

    const postPanicCheck = await AdminSessionManager.verifyAndTouchSession({
      db: workerD1,
      sessionId: sessForFresh.id
    });
    assert.strictEqual(postPanicCheck.valid, false, 'Session must remain invalid after Panic Revocation');
    console.log('✔ PASS 4: AdminSessionDO & AdminSessionManager enforce 15m TTL, idle, fresh-auth & Panic WebSocket 4001 close');

    // -------------------------------------------------------------------------
    // TEST 5: BreakGlassWorkflow (ECDSA P-256, 60s TTL, Tamper Detection, Single-Use Replay Guard)
    // -------------------------------------------------------------------------
    const ecKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify']
    );
    const spkiBuf = await crypto.subtle.exportKey('spki', ecKeyPair.publicKey);
    const spkiB64 = Buffer.from(spkiBuf).toString('base64');

    const badDevRes = await BreakGlassWorkflow.registerSecondDevice({
      db: workerD1,
      userId: 'usr_secops',
      username: 'secops_admin',
      deviceLabel: 'Broken Key',
      publicKeySpkiB64: 'bm90LWEtdmFsaWQtc3BraS1wdWJsaWMta2V5LWF0LWFsbA=='
    });
    assert.strictEqual(badDevRes.success, false, 'Malformed SPKI public key must be rejected');

    const devRegRes = await BreakGlassWorkflow.registerSecondDevice({
      db: workerD1,
      userId: 'usr_secops',
      username: 'secops_admin',
      deviceLabel: 'Hardware YubiKey SecOps #2',
      publicKeySpkiB64: spkiB64
    });
    assert.strictEqual(devRegRes.success, true);
    const secondDeviceId = devRegRes.device!.id;

    // 5a. Initiate challenge -> 60s TTL
    const initBg = await BreakGlassWorkflow.initiateChallenge({
      db: workerD1,
      action: 'ROTATE_MASTER_KEYS',
      targetResource: 'kms:root:primary',
      params: { reason: 'scheduled_drill', keyVersion: 4 },
      requesterUserId: 'usr_secops',
      requesterUsername: 'secops_admin'
    });
    assert.strictEqual(initBg.success, true);
    const bgReq = initBg.request!;

    // 5b. Bad signature rejected
    const badSigApprove = await BreakGlassWorkflow.approveWithSecondDeviceSignature({
      db: workerD1,
      requestId: bgReq.id,
      deviceId: secondDeviceId,
      signatureB64: Buffer.from(new Uint8Array(64)).toString('base64'),
      actorUsername: 'secops_admin'
    });
    assert.strictEqual(badSigApprove.success, false);
    assert.strictEqual(badSigApprove.errorCode, 'BREAK_GLASS_INVALID_SIGNATURE');

    // 5c. Expired challenge (>60s) rejected
    const expiredApprove = await BreakGlassWorkflow.approveWithSecondDeviceSignature({
      db: workerD1,
      requestId: bgReq.id,
      deviceId: secondDeviceId,
      signatureB64: Buffer.from(new Uint8Array(64)).toString('base64'),
      actorUsername: 'secops_admin',
      nowMs: Date.parse(bgReq.expiresAt) + 2000
    });
    assert.strictEqual(expiredApprove.success, false);
    assert.strictEqual(expiredApprove.errorCode, 'BREAK_GLASS_EXPIRED');

    // 5d. Fresh valid challenge + real ECDSA P-256 signature -> tamper check -> execute -> replay rejected
    const initBg2 = await BreakGlassWorkflow.initiateChallenge({
      db: workerD1,
      action: 'ROTATE_MASTER_KEYS',
      targetResource: 'kms:root:primary',
      params: { reason: 'emergency_rotation', keyVersion: 5 },
      requesterUserId: 'usr_secops',
      requesterUsername: 'secops_admin'
    });
    const bg2 = initBg2.request!;
    const sigBuf = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      ecKeyPair.privateKey,
      new TextEncoder().encode(bg2.challengePayload)
    );
    const sigB64 = Buffer.from(sigBuf).toString('base64');

    const approveOk = await BreakGlassWorkflow.approveWithSecondDeviceSignature({
      db: workerD1,
      requestId: bg2.id,
      deviceId: secondDeviceId,
      signatureB64: sigB64,
      signedActionHash: bg2.actionHash,
      actorUsername: 'secops_admin'
    });
    assert.strictEqual(approveOk.success, true);

    // Tampered target/params must trigger BREAK_GLASS_HASH_TAMPER_DETECTED
    const tamperRes = await BreakGlassWorkflow.authorizeAndConsumeExecution({
      db: workerD1,
      requestId: bg2.id,
      expectedAction: 'ROTATE_MASTER_KEYS',
      expectedTargetResource: 'kms:root:TAMPERED',
      expectedParams: { reason: 'emergency_rotation', keyVersion: 5 },
      actorUsername: 'secops_admin'
    });
    assert.strictEqual(tamperRes.authorized, false);
    assert.strictEqual(tamperRes.errorCode, 'BREAK_GLASS_HASH_TAMPER_DETECTED');

    // Untampered execution succeeds
    const execOk = await BreakGlassWorkflow.authorizeAndConsumeExecution({
      db: workerD1,
      requestId: bg2.id,
      expectedAction: 'ROTATE_MASTER_KEYS',
      expectedTargetResource: 'kms:root:primary',
      expectedParams: { reason: 'emergency_rotation', keyVersion: 5 },
      actorUsername: 'secops_admin'
    });
    assert.strictEqual(execOk.authorized, true);
    assert.strictEqual(execOk.request?.status, 'EXECUTED');

    // Replay execution returns 409 BREAK_GLASS_REPLAY_REJECTED
    const replayRes = await BreakGlassWorkflow.authorizeAndConsumeExecution({
      db: workerD1,
      requestId: bg2.id,
      expectedAction: 'ROTATE_MASTER_KEYS',
      expectedTargetResource: 'kms:root:primary',
      expectedParams: { reason: 'emergency_rotation', keyVersion: 5 },
      actorUsername: 'secops_admin'
    });
    assert.strictEqual(replayRes.authorized, false);
    assert.strictEqual(replayRes.status, 409);
    assert.strictEqual(replayRes.errorCode, 'BREAK_GLASS_REPLAY_REJECTED');
    console.log('✔ PASS 5: BreakGlassWorkflow enforces P-256 SPKI verification, 60s expiry, tamper detection & single-use replay protection');

    // -------------------------------------------------------------------------
    // TEST 6: HoneypotWorker + Cloudflare Worker End-to-End Parity (with AdminSessionDO)
    // -------------------------------------------------------------------------
    // Configure Worker perimeter back to valid test state for worker.fetch tests
    await AdminAccessWorker.updateConfig(workerD1, 'secops_admin', {
      adminHostname: 'admin.secops.internal',
      enforceHostIsolation: true,
      requireCloudflareAccess: true,
      requireMtls: true,
      allowedMtlsFingerprints: [validMtlsFp]
    });

    // Insert active_sessions entry in Worker DB for secops_admin
    const workerAdminRow = workerDb.getUser('secops_admin')!;
    const workerAdminJwt = signHs256Jwt(
      { alg: 'HS256', typ: 'JWT' },
      {
        sub: workerAdminRow.id,
        username: workerAdminRow.username,
        role: workerAdminRow.role,
        jti: `jti_w_${crypto.randomBytes(4).toString('hex')}`,
        iss: CONFIG.JWT_ISSUER,
        aud: CONFIG.JWT_AUDIENCE,
        iat: Math.floor(Date.now() / 1000),
        nbf: Math.floor(Date.now() / 1000) - 5,
        exp: Math.floor(Date.now() / 1000) + 3600
      },
      workerJwtSecret
    );
    const currentEpochAfterPanic = await AdminSessionManager.getCurrentEpoch(workerD1);
    workerDb
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked, revocation_epoch) VALUES (?, ?, ?, ?, ?, ?, 0, ?)")
      .bind(
        `wsess_${Date.now()}`,
        workerAdminJwt,
        workerAdminRow.username,
        workerAdminRow.role,
        new Date().toISOString(),
        new Date(Date.now() + 3600_000).toISOString(),
        currentEpochAfterPanic
      )
      .run();

    const workerEnvWithDo = {
      ...workerEnvBase,
      ADMIN_SESSION_DO: {
        idFromName: (name: string) => name,
        get: () => sessionDo
      }
    };

    const mockExecCtx: any = { waitUntil() {}, passThroughOnException() {} };

    // 6a. Honeypot trap via worker.fetch on non-loopback IP -> /.env returns controlled 403, zero leaks, blocks subsequent requests
    const attackerIp = '203.0.113.77';
    const decoyRes = await worker.fetch(
      new Request('https://public.secops.internal/.env', {
        method: 'GET',
        headers: {
          'CF-Connecting-IP': attackerIp,
          'User-Agent': 'EvilScanner/9.1'
        }
      }),
      workerEnvWithDo,
      mockExecCtx
    );
    assert.strictEqual(decoyRes.status, 403, 'Critical decoy /.env must return controlled 403');
    const decoyText = await decoyRes.text();
    assert.ok(!decoyText.includes('JWT_SECRET') && !decoyText.includes('RESEND_API_KEY'), 'Decoy response must never leak secrets');

    const followUpBlockedRes = await worker.fetch(
      new Request('https://public.secops.internal/api/system/policy-config', {
        method: 'GET',
        headers: { 'CF-Connecting-IP': attackerIp }
      }),
      workerEnvWithDo,
      mockExecCtx
    );
    assert.strictEqual(followUpBlockedRes.status, 403, 'Blocked attacker IP must be denied across Worker routes');

    const honeypotEvents = await HoneypotWorker.listEvents(workerD1, 20);
    assert.ok(honeypotEvents.some((e) => e.path === '/.env' && e.sourceIp === attackerIp), 'Honeypot probe must be recorded');

    // 6b. Worker /api/admin/sessions create + /api/admin/audit parity
    const workerSessRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          host: 'admin.secops.internal',
          Authorization: `Bearer ${workerAdminJwt}`,
          'cf-access-jwt-assertion': validRs256Jwt,
          'cf-client-cert-verified': 'SUCCESS',
          'cf-client-cert-sha256': validMtlsFp,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      workerEnvWithDo,
      mockExecCtx
    );
    assert.strictEqual(workerSessRes.status, 200, 'Worker /api/admin/sessions POST must succeed with valid RS256 Access + mTLS');
    const workerSessJson: any = await workerSessRes.json();
    assert.ok(workerSessJson.session?.id, 'Worker session creation must return session id');

    // 6c. Express /.env trap also records without crashing
    const expDecoy = await originalFetch(`${baseUrl}/wp-admin`, {
      headers: { 'x-forwarded-for': '198.51.100.42' }
    });
    assert.strictEqual(expDecoy.status, 404, 'First hit to /wp-admin returns deceptive 404');

    const workerAudits = await AdminAuditService.list(workerD1, { category: 'ALL', limit: 50 });
    assert.ok(workerAudits.some((a) => a.category === 'HONEYPOT' && a.outcome === 'TRAPPED'), 'AdminAuditService must log HONEYPOT events');
    assert.ok(workerAudits.some((a) => a.category === 'SESSION' && a.action === 'PANIC_GLOBAL_REVOCATION'), 'AdminAuditService must log PANIC events');
    console.log('✔ PASS 6: HoneypotWorker & Worker /api/admin/* end-to-end parity verified (zero secret leaks + auto-block)');

    // -------------------------------------------------------------------------
    // TEST 7: ThemeToggle in Header + ThemeContext localStorage Persistence Verification
    // -------------------------------------------------------------------------
    const headerSrc = fs.readFileSync('src/components/Header.tsx', 'utf8');
    const themeToggleSrc = fs.readFileSync('src/components/ThemeToggle.tsx', 'utf8');
    const themeCtxSrc = fs.readFileSync('src/context/ThemeContext.tsx', 'utf8');
    const cmdCenterSrc = fs.readFileSync('src/components/AdminCommandCenter.tsx', 'utf8');

    assert.ok(headerSrc.includes("import { ThemeToggle } from './ThemeToggle.tsx'") && headerSrc.includes('<ThemeToggle'), 'Header.tsx must mount ThemeToggle');
    assert.ok(themeToggleSrc.includes('useTheme()') && themeToggleSrc.includes('onClick={toggleTheme}'), 'ThemeToggle must invoke ThemeContext toggleTheme');
    assert.ok(themeCtxSrc.includes('zt_theme_preference') && themeCtxSrc.includes('localStorage.setItem'), 'ThemeContext must persist zt_theme_preference to localStorage');
    assert.ok(cmdCenterSrc.includes('<AdminSecurityLayerPanel'), 'AdminCommandCenter must render AdminSecurityLayerPanel');
    console.log('✔ PASS 7: ThemeToggle mounted in Header with localStorage persistence & AdminSecurityLayerPanel mounted');

    console.log('\n🎉 ALL 7 ADMIN SECURITY ARCHITECTURE & THEME TOGGLE TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    for (const p of [tmpExpressDbPath, `${tmpExpressDbPath}-wal`, `${tmpExpressDbPath}-shm`, tmpWorkerDbPath, `${tmpWorkerDbPath}-wal`, `${tmpWorkerDbPath}-shm`]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  }
}

runTests().catch((err) => {
  console.error('❌ ADMIN SECURITY LAYER TEST FAILED:', err);
  process.exit(1);
});
