import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_hardening_v2_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_hardening_v2_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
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

function createMockDurableObjectState() {
  const store = new Map<string, any>();
  let scheduledAlarm: number | null = null;
  const closedSockets: Array<{ code: number; reason: string }> = [];

  const storage: any = {
    async get<T = any>(key: string): Promise<T | undefined> {
      return store.get(key);
    },
    async put(key: string, value: any): Promise<void> {
      store.set(key, value);
    },
    async delete(key: string): Promise<boolean> {
      return store.delete(key);
    },
    async list<T = any>(opts?: { prefix?: string }): Promise<Map<string, T>> {
      const result = new Map<string, T>();
      for (const [k, v] of store.entries()) {
        if (!opts?.prefix || k.startsWith(opts.prefix)) {
          result.set(k, v);
        }
      }
      return result;
    },
    async setAlarm(ts: number): Promise<void> {
      scheduledAlarm = ts;
    },
    async getAlarm(): Promise<number | null> {
      return scheduledAlarm;
    }
  };

  const state: any = {
    storage,
    blockConcurrencyWhile(fn: () => Promise<void>) {
      return fn();
    }
  };

  return { state, store, closedSockets, getScheduledAlarm: () => scheduledAlarm };
}

async function runTests() {
  console.log('\n=== RUNNING SECURITY HARDENING V2 VERIFICATION SUITE ===\n');

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { signJwt } = await import('../server/utils/crypto.ts');
  const { generateTotpSecret, generateTotpToken, verifyTotpToken } = await import('../src/utils/mfa.ts');
  const {
    validateAdminWorkerPath,
    sanitizeOutboundAdminHeaders,
    createAdminWorkerClient
  } = await import('../src/services/adminWorkerClient.ts');
  const { AdminSessionDO } = await import('../src/durableObjects/AdminSessionDO.ts');
  const adminWorkerEntry = (await import('../src/adminWorkerEntry.ts')).default;
  const worker = (await import('../src/worker.ts')).default;

  const originalAdminSecret = process.env.ADMIN_LOGIN_SECRET;
  let server: http.Server | null = null;

  const workerSqlite = new PersistentSecurityDatabase(tmpWorkerDbPath);
  const workerDbAdapter = createAsyncD1Adapter(workerSqlite);

  try {
    // =========================================================================
    // TEST 1: AdminSessionDO Persistence (blockConcurrencyWhile, alarm(), /epoch, /panic)
    // =========================================================================
    const mockDo = createMockDurableObjectState();
    const doInstance = new AdminSessionDO(mockDo.state);

    const epochRes1 = await doInstance.fetch(new Request('https://admin-do.internal/epoch'));
    const epochJson1: any = await epochRes1.json();
    assert.strictEqual(epochRes1.status, 200);
    assert.ok(epochJson1.epoch >= 1, 'blockConcurrencyWhile must initialize epoch >= 1');

    // Seed one expired session and one active session via DO storage / endpoint
    const createSessRes = await doInstance.fetch(
      new Request('https://admin-do.internal/session/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'usr_admin',
          username: 'secops_admin',
          role: 'Super Administrator',
          hostname: 'localhost',
          ttlSeconds: 600,
          idleSeconds: 300
        })
      })
    );
    const createSessJson: any = await createSessRes.json();
    assert.strictEqual(createSessRes.status, 200);
    assert.ok(createSessJson.session?.id);
    assert.strictEqual(createSessJson.session?.revocationEpoch, epochJson1.epoch);
    assert.ok(mockDo.getScheduledAlarm() !== null, 'Creating a DO session must schedule cleanup alarm');

    // Insert an already-expired session directly in DO storage to verify alarm() pruning
    mockDo.store.set('sess:expired_dummy', {
      id: 'expired_dummy',
      userId: 'usr_test',
      username: 'expired_user',
      role: 'Admin',
      hostname: 'localhost',
      createdAtMs: Date.now() - 1_000_000,
      lastActivityMs: Date.now() - 1_000_000,
      idleExpiresAtMs: Date.now() - 10_000,
      expiresAtMs: Date.now() - 10_000,
      freshAuthAtMs: Date.now() - 1_000_000,
      revoked: false,
      revocationEpoch: epochJson1.epoch
    });
    await doInstance.alarm();
    assert.strictEqual(mockDo.store.has('sess:expired_dummy'), false, 'alarm() must prune expired DO sessions');
    assert.strictEqual(mockDo.store.has(`sess:${createSessJson.session.id}`), true, 'alarm() must preserve active sessions');

    // Connect a live WebSocket via DO WebSocketPair upgrade path before panic
    const origWebSocketPair = (globalThis as any).WebSocketPair;
    let doPanicJson: any;
    try {
      (globalThis as any).WebSocketPair = function MockWebSocketPair() {
        const client = {};
        const server = {
          accept() {},
          send() {},
          addEventListener() {},
          close(code: number, reason: string) {
            mockDo.closedSockets.push({ code, reason });
          }
        };
        return [client, server];
      };
      const wsRes = await doInstance.fetch(
        new Request(`https://admin-do.internal/ws?sessionId=${encodeURIComponent(createSessJson.session.id)}`, {
          headers: { Upgrade: 'websocket' }
        })
      );
      assert.strictEqual(wsRes.status, 101);

      // Panic bump atomically increases epoch and closes WebSockets with 4001
      const doPanicRes = await doInstance.fetch(
        new Request('https://admin-do.internal/panic', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actor: 'secops_admin', reason: 'DO Epoch Bump Test' })
        })
      );
      doPanicJson = await doPanicRes.json();
      assert.strictEqual(doPanicRes.status, 200);
      assert.strictEqual(doPanicJson.newEpoch, epochJson1.epoch + 1);
      assert.ok(mockDo.closedSockets.some((s) => s.code === 4001), 'Panic must close live WebSockets with code 4001');
    } finally {
      if (origWebSocketPair === undefined) delete (globalThis as any).WebSocketPair;
      else (globalThis as any).WebSocketPair = origWebSocketPair;
    }

    // Previously valid DO session must now be rejected (panic marks existing DO records REVOKED & bumps epoch)
    const verifyStaleDoRes = await doInstance.fetch(
      new Request('https://admin-do.internal/session/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: createSessJson.session.id })
      })
    );
    assert.strictEqual(verifyStaleDoRes.status, 401);
    const verifyStaleDoJson: any = await verifyStaleDoRes.json();
    assert.strictEqual(verifyStaleDoJson.revoked, true);
    assert.strictEqual(verifyStaleDoJson.reason, 'REVOKED');
    assert.strictEqual(verifyStaleDoJson.epoch, doPanicJson.newEpoch);

    // An unrevoked record from a prior epoch must also be rejected as EPOCH_BUMPED
    mockDo.store.set('sess:stale_epoch_sess', {
      id: 'stale_epoch_sess',
      userId: 'usr_admin',
      username: 'secops_admin',
      role: 'Super Administrator',
      revocationEpoch: epochJson1.epoch,
      createdAtMs: Date.now(),
      freshAuthAtMs: Date.now(),
      lastActivityMs: Date.now(),
      idleExpiresAtMs: Date.now() + 300_000,
      expiresAtMs: Date.now() + 600_000,
      revoked: false
    });
    const verifyEpochMismatchRes = await doInstance.fetch(
      new Request('https://admin-do.internal/session/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: 'stale_epoch_sess' })
      })
    );
    assert.strictEqual(verifyEpochMismatchRes.status, 401);
    const verifyEpochMismatchJson: any = await verifyEpochMismatchRes.json();
    assert.strictEqual(verifyEpochMismatchJson.revoked, true);
    assert.strictEqual(verifyEpochMismatchJson.reason, 'EPOCH_BUMPED');
    console.log('✔ PASS 1: AdminSessionDO blockConcurrencyWhile hydration, alarm() cleanup, /epoch, & /panic verified');

    // =========================================================================
    // TEST 2: AdminWorkerClient Validation, Header Sanitization, Payload Cap & Binding Dispatch
    // =========================================================================
    assert.strictEqual(validateAdminWorkerPath('/api/admin/sessions/epoch', 'GET'), '/api/admin/sessions/epoch');
    assert.throws(() => validateAdminWorkerPath('/api/admin/../users', 'GET'), 'Path traversal must be blocked');
    assert.throws(() => validateAdminWorkerPath('/api/admin/%2e%2e/users', 'GET'), 'Encoded traversal must be blocked');
    assert.throws(() => validateAdminWorkerPath('/api/users', 'GET'), 'Non-admin allowlist path must be rejected');

    const inboundSpoofed = new Headers({
      'Cf-Access-Jwt-Assertion': 'spoofed.jwt.value',
      'Cf-Access-Client-Cert-Fingerprint': 'spoofed-fp',
      'X-Internal-Caller-Id': 'fake_admin',
      'X-Internal-Auth-Epoch': '999',
      'Cookie': 'session=leak_me',
      'Accept': 'application/json'
    });
    const sanitizedHeaders = sanitizeOutboundAdminHeaders(
      {
        userId: 'usr_secops_admin',
        username: 'secops_admin',
        role: 'Super Administrator',
        revocationEpoch: 3,
        ipAddress: '127.0.0.1'
      },
      inboundSpoofed,
      'application/json'
    );
    assert.strictEqual(sanitizedHeaders.get('Cf-Access-Jwt-Assertion'), null, 'Spoofable CF Access header must be stripped');
    assert.strictEqual(sanitizedHeaders.get('Cookie'), null, 'Cookie header must be stripped');
    assert.strictEqual(sanitizedHeaders.get('X-Internal-Caller-Id'), 'usr_secops_admin');
    assert.strictEqual(sanitizedHeaders.get('X-Internal-Caller-Username'), 'secops_admin');
    assert.strictEqual(sanitizedHeaders.get('X-Internal-Auth-Epoch'), '3');

    const missingBindingClient = createAdminWorkerClient(undefined);
    await assert.rejects(
      () =>
        missingBindingClient.dispatch({
          path: '/api/admin/sessions/epoch',
          method: 'GET',
          caller: { userId: 'usr_secops_admin', username: 'secops_admin', role: 'Admin', revocationEpoch: 1 }
        }),
      (err: any) => err?.status === 503
    );

    const fakeBinding = {
      fetch(req: Request) {
        return adminWorkerEntry.fetch(req, { DB: workerDbAdapter });
      }
    };
    const oversizedClient = createAdminWorkerClient(fakeBinding);
    await assert.rejects(
      () =>
        oversizedClient.dispatch({
          path: '/api/admin/perimeter/config',
          method: 'POST',
          caller: { userId: 'usr_secops_admin', username: 'secops_admin', role: 'Admin', revocationEpoch: 1 },
          bodyText: 'x'.repeat(257 * 1024)
        }),
      (err: any) => err?.status === 413
    );
    console.log('✔ PASS 2: AdminWorkerClient path validation, header sanitization, 256KB cap & 503 fail-closed verified');

    // =========================================================================
    // TEST 3: Express Server Setup — Epoch Enforcement on Protected Pipelines,
    //         ADMIN_LOGIN_SECRET Auth, Strict ±1 TOTP Drift & Atomic Replay CAS
    // =========================================================================
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const adminPwd = 'HardeningAdmin!2026';
    let adminUser = userRepository.findByUsername('secops_admin');
    if (!adminUser) {
      adminUser = userRepository.create({
        username: 'secops_admin',
        password: adminPwd,
        role: 'Super Administrator',
        base_risk_score: 0,
        status: 'APPROVED'
      });
    } else {
      userRepository.updatePassword('secops_admin', adminPwd);
    }

    const devPwd = 'HardeningDev!2026';
    const devUser = userRepository.create({
      username: `HardDev_${Date.now()}`,
      password: devPwd,
      role: 'Developer',
      base_risk_score: 10,
      status: 'APPROVED'
    });

    // 3A: Strict ±1 TOTP Drift Window
    const totpSecret = generateTotpSecret(20);
    const codePrev1 = generateTotpToken(totpSecret, -30);
    const codeNext1 = generateTotpToken(totpSecret, 30);
    const codePrev2 = generateTotpToken(totpSecret, -60);
    const codeNext2 = generateTotpToken(totpSecret, 60);
    assert.strictEqual(verifyTotpToken(codePrev1, totpSecret, 0).valid, true, '±1 step (past) must be accepted');
    assert.strictEqual(verifyTotpToken(codeNext1, totpSecret, 0).valid, true, '±1 step (future) must be accepted');
    assert.strictEqual(verifyTotpToken(codePrev2, totpSecret, 0).valid, false, '±2 step (past) must be REJECTED');
    assert.strictEqual(verifyTotpToken(codeNext2, totpSecret, 0).valid, false, '±2 step (future) must be REJECTED');

    // 3B: Concurrent Atomic CAS on last_totp_step prevents parallel TOTP replay
    userRepository.update(devUser.id, { mfa_secret: totpSecret, totp_enrolled: true, mfa_enrolled: true, last_totp_step: 0 });
    const concurrentLoginChallenges: string[] = [];
    for (let i = 0; i < 3; i++) {
      const lRes: any = await (await fetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: devUser.username, password: devPwd })
      })).json();
      assert.strictEqual(lRes.mfaRequired, true);
      concurrentLoginChallenges.push(lRes.mfaChallengeId);
    }
    const currentTotpCode = generateTotpToken(totpSecret, 0);
    const raceResults = await Promise.all(
      concurrentLoginChallenges.map((cid) =>
        fetch(`${baseUrl}/api/auth/mfa/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mfaChallengeId: cid,
            username: devUser.username,
            code: currentTotpCode,
            method: 'authenticator'
          })
        }).then(async (r) => ({ status: r.status, body: await r.json() }))
      )
    );
    const successes = raceResults.filter((r) => r.status === 200 && r.body.success);
    assert.strictEqual(successes.length, 1, 'Atomic CAS on last_totp_step must allow exactly ONE concurrent TOTP verification');
    console.log('✔ PASS 3: Strict ±1 TOTP drift & atomic CAS concurrent replay defense verified');

    // 3C: ADMIN_LOGIN_SECRET Auth Controls (503 unconfigured, 403 non-admin, 429 lockout, timing-safe success, 0 DB persistence)
    delete process.env.ADMIN_LOGIN_SECRET;
    const admLogin1: any = await (await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
    })).json();
    assert.ok(admLogin1.methods.includes('admin_secret'));
    assert.strictEqual(admLogin1.adminSecretConfigured, false);

    const unconfSecretAttempt = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: admLogin1.mfaChallengeId,
        username: 'secops_admin',
        code: 'SomeLongSecret12345',
        method: 'admin_secret'
      })
    });
    assert.strictEqual(unconfSecretAttempt.status, 503, 'Missing ADMIN_LOGIN_SECRET must fail closed (503)');

    // Non-admin attempting admin_secret must receive 403
    process.env.ADMIN_LOGIN_SECRET = 'UltraSecureAdminSecret#2026!';
    const devLoginForSecret: any = await (await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: devUser.username, password: devPwd })
    })).json();
    assert.strictEqual(devLoginForSecret.methods.includes('admin_secret'), false);
    const nonAdminSecretAttempt = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: devLoginForSecret.mfaChallengeId,
        username: devUser.username,
        code: 'UltraSecureAdminSecret#2026!',
        method: 'admin_secret'
      })
    });
    assert.strictEqual(nonAdminSecretAttempt.status, 403, 'Non-admin using admin_secret must be blocked (403)');

    // 5 failed attempts trigger progressive lockout (429) on Express
    const admLogin2: any = await (await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
    })).json();
    for (let i = 0; i < 4; i++) {
      const failRes = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mfaChallengeId: admLogin2.mfaChallengeId,
          username: 'secops_admin',
          code: `WrongSecretAttempt_${i}`,
          method: 'admin_secret'
        })
      });
      assert.strictEqual(failRes.status, 401);
    }
    const fifthFail = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: admLogin2.mfaChallengeId,
        username: 'secops_admin',
        code: 'WrongSecretAttempt_4',
        method: 'admin_secret'
      })
    });
    assert.strictEqual(fifthFail.status, 429, '5 consecutive bad ADMIN_LOGIN_SECRET attempts must trigger 429 lockout');

    // Clear rate limit table for valid login check
    db.prepare('DELETE FROM admin_secret_rate_limits').run();
    const admLogin3: any = await (await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
    })).json();
    assert.strictEqual(admLogin3.adminSecretConfigured, true);

    const validSecretRes: any = await (await fetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: admLogin3.mfaChallengeId,
        username: 'secops_admin',
        code: 'UltraSecureAdminSecret#2026!',
        method: 'admin_secret'
      })
    })).json();
    assert.strictEqual(validSecretRes.success, true);
    assert.strictEqual(validSecretRes.mfaMethod, 'admin_secret');
    assert.ok(validSecretRes.token);

    // Ensure ADMIN_LOGIN_SECRET plaintext never persisted in DB
    const userRowDump = JSON.stringify(db.prepare('SELECT * FROM users WHERE username = ?').bind('secops_admin').first());
    assert.ok(!userRowDump.includes('UltraSecureAdminSecret'), 'ADMIN_LOGIN_SECRET must never be stored in users DB');

    // 3D: Operational Pipeline Revocation Epoch Enforcement (Express)
    const adminJwt = validSecretRes.token;
    const createDoRes: any = await (await fetch(`${baseUrl}/api/admin/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminJwt}` },
      body: JSON.stringify({ ttlSeconds: 600, idleSeconds: 300 })
    })).json();
    assert.strictEqual(createDoRes.success, true);
    const adminDoSessId = createDoRes.session.id;

    // Valid pipeline calls succeed prior to panic revocation
    const prePanicPipe = await fetch(`${baseUrl}/api/getDashboardMetrics`, {
      headers: { Authorization: `Bearer ${adminJwt}`, 'X-Admin-Session-ID': adminDoSessId }
    });
    const prePanicBody = await prePanicPipe.clone().text();
    assert.strictEqual(prePanicPipe.status, 200, `Active epoch + DO session must permit /api/getDashboardMetrics, got ${prePanicPipe.status}: ${prePanicBody}`);

    // Trigger Panic Revocation -> bumps epoch
    const panicRes = await fetch(`${baseUrl}/api/admin/sessions/panic`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminJwt}` },
      body: JSON.stringify({ reason: 'Epoch Enforcement Test' })
    });
    assert.strictEqual(panicRes.status, 200);

    // Pipeline execution MUST now reject with 401 revoked: true
    const postPanicMetrics = await fetch(`${baseUrl}/api/getDashboardMetrics`, {
      headers: { Authorization: `Bearer ${adminJwt}`, 'X-Admin-Session-ID': adminDoSessId }
    });
    assert.strictEqual(postPanicMetrics.status, 401);
    const postPanicMetricsJson: any = await postPanicMetrics.json();
    assert.strictEqual(postPanicMetricsJson.revoked, true);

    const postPanicInvoke = await fetch(`${baseUrl}/api/v1/verify/invoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminJwt}` },
      body: JSON.stringify({ route: 'getDashboardMetrics' })
    });
    assert.strictEqual(postPanicInvoke.status, 401);
    const postPanicInvokeJson: any = await postPanicInvoke.json();
    assert.strictEqual(postPanicInvokeJson.revoked, true);
    console.log('✔ PASS 4: Express ADMIN_LOGIN_SECRET, /api/getDashboardMetrics & /api/v1/verify/invoke epoch revocation verified');

    // =========================================================================
    // TEST 4: Cloudflare Worker Parity — Service Binding /api/admin-proxy/*,
    //         ADMIN_LOGIN_SECRET, & Epoch Revocation Enforcement
    // =========================================================================
    const workerAdminRow = workerSqlite.getUser('secops_admin')!;
    const workerEpoch = 1;
    const workerJwtSecret = 'worker_test_jwt_secret_key_for_v2_tests';
    const workerAdminEnv = {
      DB: workerDbAdapter,
      JWT_SECRET: workerJwtSecret,
      ADMIN_LOGIN_SECRET: 'WorkerAdminSecret!2026#99',
      ADMIN_WORKER: {
        fetch(req: Request) {
          return adminWorkerEntry.fetch(req, { DB: workerDbAdapter, ENVIRONMENT: 'test' });
        }
      }
    };
    const ctx: any = { waitUntil() {}, passThroughOnException() {} };

    // Issue fresh Worker admin password & login through Worker
    const { hashPassword } = await import('../server/utils/crypto.ts');
    const hashed = hashPassword('WorkerPass!2026');
    workerSqlite.prepare('UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?')
      .bind(hashed.salt, hashed.hash, workerAdminRow.id)
      .run();

    const wLogin1: any = await (await worker.fetch(new Request('http://localhost/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'secops_admin', password: 'WorkerPass!2026' })
    }), workerAdminEnv, ctx)).json();
    assert.strictEqual(wLogin1.mfaRequired, true);
    assert.ok(wLogin1.methods.includes('admin_secret'));

    const wSecretVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: wLogin1.mfaChallengeId,
        username: 'secops_admin',
        code: 'WorkerAdminSecret!2026#99',
        method: 'admin_secret'
      })
    }), workerAdminEnv, ctx)).json();
    assert.strictEqual(wSecretVerify.success, true);
    assert.strictEqual(wSecretVerify.mfaMethod, 'admin_secret');
    const wAdminJwt = wSecretVerify.token;

    // Proxy dispatch via ADMIN_WORKER service binding
    const proxyEpochRes = await worker.fetch(new Request('http://localhost/api/admin-proxy/sessions/epoch', {
      method: 'GET',
      headers: { Authorization: `Bearer ${wAdminJwt}` }
    }), workerAdminEnv, ctx);
    assert.strictEqual(proxyEpochRes.status, 200);
    const proxyEpochJson: any = await proxyEpochRes.json();
    assert.strictEqual(proxyEpochJson.epoch, workerEpoch);

    // Trigger Worker panic revocation -> bumps epoch in D1
    const wPanicRes = await worker.fetch(new Request('http://localhost/api/admin/sessions/panic', {
      method: 'POST',
      headers: { Authorization: `Bearer ${wAdminJwt}` }
    }), workerAdminEnv, ctx);
    assert.strictEqual(wPanicRes.status, 200);

    // Previously valid Worker JWT must now be rejected on protected pipeline & /api/admin-proxy/*
    const wPostPanicMetrics = await worker.fetch(new Request('http://localhost/api/getDashboardMetrics', {
      headers: { Authorization: `Bearer ${wAdminJwt}` }
    }), workerAdminEnv, ctx);
    assert.strictEqual(wPostPanicMetrics.status, 401);
    const wPostPanicJson: any = await wPostPanicMetrics.json();
    assert.strictEqual(wPostPanicJson.revoked, true);

    // Without ADMIN_WORKER binding -> /api/admin-proxy/* fails closed (503) even with valid current-epoch token
    const wSess2Jwt = signJwt({
      sub: workerAdminRow.id,
      username: workerAdminRow.username,
      role: 'Super Administrator',
      jti: `jti_w2_${crypto.randomBytes(4).toString('hex')}`,
      expiresInSeconds: 3600
    });
    void wSess2Jwt;
    const wNoBindingEnv = { ...workerAdminEnv, ADMIN_WORKER: undefined };
    const wRelogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'secops_admin', password: 'WorkerPass!2026' })
    }), workerAdminEnv, ctx)).json();
    const wReloginVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: wRelogin.mfaChallengeId,
        username: 'secops_admin',
        code: 'WorkerAdminSecret!2026#99',
        method: 'admin_secret'
      })
    }), workerAdminEnv, ctx)).json();
    const wProxyNoBinding = await worker.fetch(new Request('http://localhost/api/admin-proxy/sessions/epoch', {
      headers: { Authorization: `Bearer ${wReloginVerify.token}` }
    }), wNoBindingEnv, ctx);
    assert.strictEqual(wProxyNoBinding.status, 503, 'Worker /api/admin-proxy/* must fail closed (503) when ADMIN_WORKER binding absent');
    console.log('✔ PASS 5: Cloudflare Worker Service Binding /api/admin-proxy/*, ADMIN_LOGIN_SECRET, & epoch revocation verified');

    console.log('\n🎉 ALL SECURITY HARDENING V2 TESTS PASSED!\n');
  } finally {
    if (originalAdminSecret === undefined) delete process.env.ADMIN_LOGIN_SECRET;
    else process.env.ADMIN_LOGIN_SECRET = originalAdminSecret;
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    try { db.close(); } catch {}
    try { workerSqlite.close(); } catch {}
    for (const p of [
      tmpExpressDbPath,
      `${tmpExpressDbPath}-wal`,
      `${tmpExpressDbPath}-shm`,
      tmpWorkerDbPath,
      `${tmpWorkerDbPath}-wal`,
      `${tmpWorkerDbPath}-shm`
    ]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch {}
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Security hardening v2 test failed:', err);
  process.exit(1);
});
