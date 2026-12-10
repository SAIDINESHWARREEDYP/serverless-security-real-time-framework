/**
 * Automated Regression Suite for Production Security Incidents A - F:
 * - Incident A: EMAIL_FROM quote/copy/whitespace sanitization & RFC validation + ordinary user isolation
 * - Incident B: Gmail OAuth credential/redirect validation, OAuth code/URL Copy-suffix trimming & UI copy safety
 * - Incident C: AdminSessionDO shared singleton name, Public <-> Admin Worker lifecycle, fail-closed create/verify/revoke & direct-activate
 * - Incident D: Strict JSON on API endpoints (401/400/405/404, never SPA HTML) while preserving SSE, OAuth callback HTML, and CSV export
 * - Incident E: Firebase Web API Key placeholder rejection, getFirebaseAuthSafe guard & auth/api-key-not-valid error guidance
 * - Incident F: Gemini 4 Hydrogen disallowed temperature removal, placeholder key rejection (503), HTTP 401 mapping & key redaction
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_prod_incident_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_prod_incident_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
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
        async all<T = any>() {
          return sqliteDb.prepare(sql).bind(...params).all();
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

function createSharedDoNamespace(AdminSessionDOCtor: any) {
  const instances = new Map<string, { instance: any; storageMap: Map<string, any> }>();

  function getOrCreate(name: string) {
    let entry = instances.get(name);
    if (!entry) {
      const storageMap = new Map<string, any>();
      const state = {
        blockConcurrencyWhile(fn: () => Promise<void>) {
          return fn();
        },
        storage: {
          async get(k: string) {
            return storageMap.get(k);
          },
          async put(k: string, v: any) {
            storageMap.set(k, v);
          },
          async delete(k: string) {
            return storageMap.delete(k);
          },
          async list(opts?: { prefix?: string }) {
            const out = new Map<string, any>();
            const prefix = opts?.prefix || '';
            for (const [k, v] of storageMap.entries()) {
              if (!prefix || k.startsWith(prefix)) {
                out.set(k, v);
              }
            }
            return out;
          },
          async setAlarm() {}
        }
      };
      entry = { instance: new AdminSessionDOCtor(state), storageMap };
      instances.set(name, entry);
    }
    return entry;
  }

  return {
    idFromName(name: string) {
      return { toString: () => name, name };
    },
    get(id: any) {
      const name = typeof id === 'string' ? id : id?.name || id?.toString?.() || 'default';
      return {
        fetch(reqOrUrl: Request | string, init?: RequestInit) {
          const req = reqOrUrl instanceof Request ? reqOrUrl : new Request(reqOrUrl, init);
          return getOrCreate(name).instance.fetch(req);
        }
      };
    },
    evictInstance(name: string) {
      const existing = instances.get(name);
      if (!existing) return false;
      const preservedMap = existing.storageMap;
      instances.delete(name);
      const state = {
        blockConcurrencyWhile(fn: () => Promise<void>) {
          return fn();
        },
        storage: {
          async get(k: string) {
            return preservedMap.get(k);
          },
          async put(k: string, v: any) {
            preservedMap.set(k, v);
          },
          async delete(k: string) {
            return preservedMap.delete(k);
          },
          async list(opts?: { prefix?: string }) {
            const out = new Map<string, any>();
            const prefix = opts?.prefix || '';
            for (const [k, v] of preservedMap.entries()) {
              if (!prefix || k.startsWith(prefix)) {
                out.set(k, v);
              }
            }
            return out;
          },
          async setAlarm() {}
        }
      };
      instances.set(name, { instance: new AdminSessionDOCtor(state), storageMap: preservedMap });
      return true;
    },
    getStorageMap(name: string) {
      return getOrCreate(name).storageMap;
    },
    getInstanceNames() {
      return Array.from(instances.keys());
    }
  };
}

function base64UrlEncode(bytes: Buffer | Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function signHs256Jwt(header: Record<string, any>, payload: Record<string, any>, secret: string): string {
  const h = base64UrlEncode(Buffer.from(JSON.stringify(header)));
  const p = base64UrlEncode(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sig = base64UrlEncode(crypto.createHmac('sha256', secret).update(signingInput).digest());
  return `${signingInput}.${sig}`;
}

async function runTests() {
  console.log('\n=== RUNNING PRODUCTION INCIDENT REPAIR REGRESSION SUITE (15 TESTS / INCIDENTS A-F, CROSS-WORKER DO & MARKOV RULES) ===\n');

  const watchedEnvKeys = [
    'EMAIL_FROM',
    'RESEND_API_KEY',
    'GMAIL_CLIENT_ID',
    'GMAIL_CLIENT_SECRET',
    'GMAIL_TOKEN_ENCRYPTION_KEY',
    'GOOGLE_OAUTH_REDIRECT_URI',
    'GMAIL_REDIRECT_URI',
    'GEMINI_API_KEY',
    'VITE_FIREBASE_API_KEY',
    'VITE_FIREBASE_AUTH_DOMAIN',
    'VITE_FIREBASE_PROJECT_ID',
    'VITE_FIREBASE_APP_ID',
    'VITE_GOOGLE_OAUTH_CLIENT_ID',
    'APP_URL'
  ] as const;

  const envBackup: Record<string, string | undefined> = {};
  for (const k of watchedEnvKeys) {
    envBackup[k] = process.env[k];
    delete process.env[k];
  }

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { policyRepository } = await import('../server/repositories/policy.repository.ts');
  const { sessionRepository } = await import('../server/repositories/session.repository.ts');
  const { signJwt } = await import('../server/utils/crypto.ts');
  const { CONFIG } = await import('../server/config/env.ts');
  const { parseAndValidateEmailFrom } = await import('../server/services/emailDelivery.service.ts');
  const { __setAiClientOverrideForTests, aiSecurityService, normalizeAndValidateGeminiApiKey } = await import(
    '../server/services/aiSecurity.service.ts'
  );
  const {
    ADMIN_DESIGNATED_GMAIL_SENDER,
    normalizeExactGmailRedirectUri,
    parseNormalizedEmailFromConfig,
    sanitizeOAuthAuthorizationCode,
    validateConfiguredGmailRedirectUri,
    validateFinalGmailCallbackUrl
  } = await import('../src/utils/gmailOAuthCrypto.ts');
  const {
    getFirebaseAuthSafe,
    getFirebaseClientConfigFromEnv,
    getFirebaseClientConfigValidation,
    googleSignInForGmail,
    isValidFirebaseWebApiKey,
    parseGoogleOAuthError
  } = await import('../src/utils/gmailMfaDelivery.ts');
  const { ADMIN_SESSION_DO_NAME, AdminSessionDO, AdminSessionManager } = await import(
    '../src/durableObjects/AdminSessionDO.ts'
  );
  const { AdminAccessWorker } = await import('../src/security/adminAccessWorker.ts');
  const worker = (await import('../src/worker.ts')).default;
  const adminWorker = (await import('../src/adminWorkerEntry.ts')).default;

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;
  let workerSqlite: any = null;

  try {
    policyRepository.updatePolicy({ requireAdminApprovalForNewLogins: false });

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use('/api', (req: any, res: any) => {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(404).json({
        success: false,
        errorCode: 'API_ROUTE_NOT_FOUND',
        error: `API endpoint not found: ${req.method} ${req.originalUrl || req.url}`
      });
    });
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // Seed admin and ordinary developer users
    const adminUser = userRepository.findByUsername('secops_admin')!;
    assert.ok(adminUser, 'Seeded secops_admin must exist');
    userRepository.updatePassword('secops_admin', 'AdminStepUp!2026');

    const adminJti = `jti_adm_inc_${crypto.randomBytes(4).toString('hex')}`;
    const adminToken = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: adminJti,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: adminUser.id,
      username: adminUser.username,
      role: adminUser.role as any,
      token: adminToken,
      expiresInSeconds: 3600
    });

    const ordinaryUser = userRepository.create({
      username: 'ordinary_dev_inc',
      password: 'UserPass!2026',
      role: 'Developer',
      base_risk_score: 15,
      status: 'APPROVED',
      department: 'AppSec',
      mfa_enabled: true
    });
    userRepository.update(ordinaryUser.id, {
      auth_email: 'saidineshwar97@gmail.com',
      auth_email_verified: true,
      auth_email_approved: true
    });
    const ordinaryToken = signJwt({
      sub: ordinaryUser.id,
      username: ordinaryUser.username,
      role: ordinaryUser.role,
      jti: `jti_dev_inc_${crypto.randomBytes(4).toString('hex')}`,
      expiresInSeconds: 3600
    });
    sessionRepository.createSession({
      userId: ordinaryUser.id,
      username: ordinaryUser.username,
      role: ordinaryUser.role as any,
      token: ordinaryToken,
      expiresInSeconds: 3600
    });

    // Worker isolated DB + D1 adapter
    workerSqlite = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const workerD1 = createAsyncD1Adapter(workerSqlite);

    // =========================================================================
    // TEST 1 (Incident A): EMAIL_FROM validation, quote unwrapping & isolation
    // =========================================================================
    const quotedBare = parseNormalizedEmailFromConfig('"saidineshreddyp255@gmail.com"');
    assert.strictEqual(quotedBare.valid, true, 'Quoted valid EMAIL_FROM must unwrap cleanly');
    assert.strictEqual(quotedBare.address, 'saidineshreddyp255@gmail.com');

    const withDisplay = parseNormalizedEmailFromConfig('SecOps <saidineshreddyp255@gmail.com>');
    assert.strictEqual(withDisplay.valid, true);
    assert.strictEqual(withDisplay.address, 'saidineshreddyp255@gmail.com');

    const copyCorrupted = parseNormalizedEmailFromConfig('saidineshreddyp255@gmail.com Copy');
    assert.strictEqual(copyCorrupted.valid, false);
    assert.ok(copyCorrupted.error?.includes('EMAIL_FROM address is invalid'));

    const invalidSyntax = parseAndValidateEmailFrom('not-an-email');
    assert.strictEqual(invalidSyntax.valid, false);
    assert.ok(invalidSyntax.error?.includes('EMAIL_FROM address is invalid'));

    const placeholderDomain = parseAndValidateEmailFrom('alerts@example.com');
    assert.strictEqual(placeholderDomain.valid, false);

    // Verify ordinary user remains isolated to personal email, never admin email
    const ordStatusRes = await originalFetch(`${baseUrl}/api/auth/email/status`, {
      headers: { Authorization: `Bearer ${ordinaryToken}` }
    });
    const ordStatusData: any = await ordStatusRes.json();
    assert.strictEqual(ordStatusRes.status, 200);
    assert.strictEqual(ordStatusData.authEmail, 'saidineshwar97@gmail.com');
    assert.notStrictEqual(ordStatusData.authEmail, ADMIN_DESIGNATED_GMAIL_SENDER);
    console.log('✔ TEST 1 PASS: Incident A — EMAIL_FROM validation, quote unwrapping, copy rejection & user isolation');

    // =========================================================================
    // TEST 2 (Incident B): Express + Worker Gmail OAuth validation & Copy-trimming
    // =========================================================================
    const validKeyHex = crypto.randomBytes(32).toString('hex');
    process.env.GMAIL_CLIENT_ID = '  "123456789012-validclientid.apps.googleusercontent.com" ';
    process.env.GMAIL_CLIENT_SECRET = '  "GOCSPX-validTestClientSecret123" ';
    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = validKeyHex;
    process.env.EMAIL_FROM = `"${ADMIN_DESIGNATED_GMAIL_SENDER}"`;
    process.env.GOOGLE_OAUTH_REDIRECT_URI = `${baseUrl}/api/oauth/gmail/callback`;

    const expressStatusRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/status`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    const expressStatusJson: any = await expressStatusRes.json();
    assert.strictEqual(expressStatusRes.status, 200);
    assert.strictEqual(expressStatusJson.gmailSender?.clientConfigured, true);
    assert.strictEqual(expressStatusJson.gmailSender?.clientIdValidFormat, true);
    assert.strictEqual(expressStatusJson.gmailSender?.encryptionKeyConfigured, true);
    assert.strictEqual(expressStatusJson.gmailSender?.emailFromMatchesDesignatedSender, true);
    assert.strictEqual(expressStatusJson.gmailSender?.redirectUriConfigured, true);

    // Test Worker with malformed GOOGLE_OAUTH_REDIRECT_URI ending in Copy -> rejected cleanly
    const workerJwtSecret = CONFIG.JWT_SECRET;
    const workerAdminToken = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: 'w_admin_jti',
      expiresInSeconds: 3600
    });
    await workerD1
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind('w_admin_sess_1', workerAdminToken, adminUser.username, adminUser.role)
      .run();

    const badRedirectWorkerRes = await worker.fetch(
      new Request('https://secops.example.com/api/system/email-config/gmail/status', {
        headers: { Authorization: `Bearer ${workerAdminToken}` }
      }),
      {
        DB: workerD1,
        JWT_SECRET: workerJwtSecret,
        GMAIL_CLIENT_ID: '123456789012-validclientid.apps.googleusercontent.com',
        GMAIL_CLIENT_SECRET: 'GOCSPX-validTestClientSecret123',
        GMAIL_TOKEN_ENCRYPTION_KEY: validKeyHex,
        EMAIL_FROM: ADMIN_DESIGNATED_GMAIL_SENDER,
        GOOGLE_OAUTH_REDIRECT_URI: 'https://secops.example.com/api/oauth/gmail/callbackCopy'
      } as any,
      {}
    );
    const badRedirectWorkerJson: any = await badRedirectWorkerRes.json();
    assert.strictEqual(badRedirectWorkerRes.status, 200);
    assert.strictEqual(badRedirectWorkerJson.gmailSender?.redirectUriConfigured, false);
    assert.ok(
      badRedirectWorkerJson.gmailSender?.missingOrInvalidConfig?.some((m: string) =>
        m.includes('GOOGLE_OAUTH_REDIRECT_URI')
      ),
      'Malformed callbackCopy URI must appear in missingOrInvalidConfig'
    );

    // Express callback route with inadvertent Copy suffix in path + code
    let capturedTokenBody = '';
    globalThis.fetch = ((input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr === 'https://oauth2.googleapis.com/token') {
        capturedTokenBody = String(init?.body || '');
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: 'ya29.incb-access',
              refresh_token: '1//incb-refresh',
              expires_in: 3600,
              scope: 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email'
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }
      if (urlStr === 'https://www.googleapis.com/oauth2/v2/userinfo') {
        return Promise.resolve(
          new Response(
            JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: true }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    const connectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminToken}`,
        Origin: baseUrl,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({})
    });
    const connectJson: any = await connectRes.json();
    assert.strictEqual(connectRes.status, 200);
    assert.ok(connectJson.authorizationUrl);
    const authUrl = new URL(connectJson.authorizationUrl);
    const stateParam = authUrl.searchParams.get('state')!;
    const setCookieHeader = connectRes.headers.get('set-cookie') || '';
    const cookiePair = setCookieHeader.split(';')[0];

    const callbackRes = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callbackCopy?code=${encodeURIComponent('4/0AcvTestAuthCode123 Copy ')}&state=${encodeURIComponent(stateParam)}`,
      { headers: { Cookie: cookiePair } }
    );
    assert.strictEqual(callbackRes.status, 200);
    assert.ok(capturedTokenBody.includes('code=4%2F0AcvTestAuthCode123'), 'OAuth code Copy suffix/whitespace must be trimmed cleanly');
    assert.ok(!capturedTokenBody.includes('Copy'), 'Token exchange code must never contain Copy suffix');
    console.log('✔ TEST 2 PASS: Incident B — Express & Worker OAuth config checks & callback Copy-suffix trimming');

    // =========================================================================
    // TEST 3 (Incident B): Redirect URI normalization & AdminCommandCenter copy guard
    // =========================================================================
    assert.strictEqual(
      normalizeExactGmailRedirectUri('https://app.example.com/api/oauth/gmail/callbackCopy'),
      'https://app.example.com/api/oauth/gmail/callback'
    );
    assert.strictEqual(
      normalizeExactGmailRedirectUri('https://app.example.com/api/oauth/gmail/callback%20Copied/'),
      'https://app.example.com/api/oauth/gmail/callback'
    );
    assert.strictEqual(validateFinalGmailCallbackUrl('https://app.example.com/wrong/path').valid, false);
    const sanitizedCode = sanitizeOAuthAuthorizationCode('  4/0TestCodeXYZ Copy\n');
    assert.strictEqual(sanitizedCode.valid, true);
    assert.strictEqual(sanitizedCode.code, '4/0TestCodeXYZ');

    const adminUiSource = fs.readFileSync(path.join(process.cwd(), 'src/components/AdminCommandCenter.tsx'), 'utf8');
    assert.ok(adminUiSource.includes('data-testid="gmail-redirect-uri-text"'), 'Redirect URI code block present');
    assert.ok(adminUiSource.includes("e.clipboardData?.setData('text/plain', uri)"), 'onCopy enforces clean clipboard URI without Copy');
    assert.ok(adminUiSource.includes('const cleanUri = normalizeExactGmailRedirectUri(uri)'), 'handleCopyRedirectUri enforces exact URI normalization');
    console.log('✔ TEST 3 PASS: Incident B — Redirect URI normalization & UI clipboard guards verified');

    // =========================================================================
    // TEST 4 (Incident C): Single shared ADMIN_SESSION_DO_NAME across Worker & AdminWorker
    // =========================================================================
    assert.strictEqual(ADMIN_SESSION_DO_NAME, 'global-admin-sessions');
    const workerSrc = fs.readFileSync(path.join(process.cwd(), 'src/worker.ts'), 'utf8');
    const adminEntrySrc = fs.readFileSync(path.join(process.cwd(), 'src/adminWorkerEntry.ts'), 'utf8');
    assert.ok(workerSrc.includes('ADMIN_SESSION_DO_NAME'), 'worker.ts must import ADMIN_SESSION_DO_NAME');
    assert.ok(adminEntrySrc.includes('ADMIN_SESSION_DO_NAME'), 'adminWorkerEntry.ts must import ADMIN_SESSION_DO_NAME');
    assert.strictEqual(workerSrc.includes('global-admin-session-do'), false, 'worker.ts must not contain split-brain DO name');
    assert.strictEqual(adminEntrySrc.includes('global-admin-session-do'), false, 'adminWorkerEntry.ts must not contain split-brain DO name');
    console.log('✔ TEST 4 PASS: Incident C — Unified ADMIN_SESSION_DO_NAME eliminates DO split-brain');

    // =========================================================================
    // TEST 5 (Incident C): Public Worker <-> Admin Worker DO Lifecycle & Fail-Closed
    // =========================================================================
    const sharedDoNs = createSharedDoNamespace(AdminSessionDO);
    const testAccessSecret = 'cf-access-hs256-incident-c-secret';
    const validAccessJwt = signHs256Jwt(
      { alg: 'HS256', typ: 'JWT' },
      {
        sub: adminUser.id,
        email: ADMIN_DESIGNATED_GMAIL_SENDER,
        aud: 'secops-admin-aud',
        iss: 'https://secops-team.cloudflareaccess.com',
        exp: Math.floor(Date.now() / 1000) + 600,
        amr: ['pwd', 'mfa']
      },
      testAccessSecret
    );
    const adminPerimeterEnv: any = {
      DB: workerD1,
      ADMIN_SESSION_DO: sharedDoNs,
      JWT_SECRET: workerJwtSecret,
      CF_ACCESS_AUD: 'secops-admin-aud',
      CF_ACCESS_TEAM_DOMAIN: 'secops-team.cloudflareaccess.com',
      CF_ACCESS_TEST_SECRET: testAccessSecret,
      ADMIN_HOSTNAME: 'admin.secops.internal'
    };
    await AdminAccessWorker.ensureConfig(workerD1, adminPerimeterEnv);

    // 5a. Issue Admin DO Session via Public Worker
    const createSessRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      adminPerimeterEnv,
      {}
    );
    const createSessJson: any = await createSessRes.json();
    assert.strictEqual(createSessRes.status, 200);
    const doSessionId = createSessJson.session?.id;
    assert.ok(doSessionId, 'Admin DO session ID must be issued');

    // Verify only single DO instance name was ever instantiated
    assert.deepStrictEqual(sharedDoNs.getInstanceNames(), [ADMIN_SESSION_DO_NAME]);

    // 5b. Verify via Isolated Admin Worker Entry (shared DO instance)
    const verifyViaAdminWorkerRes = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: doSessionId, requireFreshAuth: true })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(verifyViaAdminWorkerRes.status, 200, 'Admin Worker must verify DO session issued by Public Worker');

    // 5c. Never-issued session -> 401 ADMIN_SESSION_NOT_FOUND
    const unissuedRes = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: 'ads_never_issued_999' })
      }),
      adminPerimeterEnv
    );
    const unissuedJson: any = await unissuedRes.json();
    assert.strictEqual(unissuedRes.status, 401);
    assert.strictEqual(unissuedJson.errorCode, 'ADMIN_SESSION_NOT_FOUND');
    assert.strictEqual(unissuedJson.error, 'Admin Durable Session not found or never issued.');

    // 5d. Revoke via Public Worker syncs DO -> Admin Worker rejects
    const revokeRes = await worker.fetch(
      new Request(`https://admin.secops.internal/api/admin/sessions/${encodeURIComponent(doSessionId)}/revoke`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ reason: 'Regression revoke sync check' })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(revokeRes.status, 200);

    const verifyRevokedRes = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: doSessionId })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(verifyRevokedRes.status, 401, 'Revoked DO session must be rejected by Admin Worker');

    // 5e. Fail-closed on DO /session/create error (503 ADMIN_SESSION_DO_CREATE_FAILED)
    const failingDoNs = {
      idFromName: () => 'fail-do',
      get: () => ({
        fetch: async (reqOrUrl: Request | string) => {
          const u = new URL(typeof reqOrUrl === 'string' ? reqOrUrl : reqOrUrl.url);
          if (u.pathname === '/epoch') return Response.json({ epoch: 1 });
          return Response.json({ error: 'Storage failure' }, { status: 500 });
        }
      })
    };
    const failCreateRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      { ...adminPerimeterEnv, ADMIN_SESSION_DO: failingDoNs },
      {}
    );
    const failCreateJson: any = await failCreateRes.json();
    assert.strictEqual(failCreateRes.status, 503);
    assert.strictEqual(failCreateJson.errorCode, 'ADMIN_SESSION_DO_CREATE_FAILED');
    console.log('✔ TEST 5 PASS: Incident C — Public<->Admin DO lifecycle, revoke sync & fail-closed 503');

    // =========================================================================
    // TEST 6 (Incident C): direct-activate step-up with valid vs revoked DO session
    // =========================================================================
    // Re-issue a fresh DO session
    const freshSessRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      adminPerimeterEnv,
      {}
    );
    const freshSessJson: any = await freshSessRes.json();
    const freshDoId = freshSessJson.session?.id;
    assert.ok(freshDoId);

    // Revoked/unissued DO session fails step-up cleanly on direct-activate with 401 ADMIN_SESSION_NOT_FOUND
    const badDirectRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/system/email-config/admin/direct-activate', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'X-Admin-Session-ID': 'ads_unissued_stepup_000',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
      }),
      adminPerimeterEnv,
      {}
    );
    const badDirectJson: any = await badDirectRes.json();
    assert.strictEqual(badDirectRes.status, 401);
    assert.strictEqual(badDirectJson.errorCode, 'ADMIN_SESSION_NOT_FOUND');

    // Valid <5m DO session passes step-up and calls Resend outbound cleanly
    globalThis.fetch = ((input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr === 'https://api.resend.com/domains') {
        return Promise.resolve(
          new Response(JSON.stringify({ data: [{ name: 'verified-secops.dev', status: 'verified' }] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          })
        );
      }
      if (urlStr === 'https://api.resend.com/emails') {
        return Promise.resolve(
          new Response(JSON.stringify({ id: 're_direct_ok_123' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          })
        );
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    const validDirectRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/system/email-config/admin/direct-activate', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'X-Admin-Session-ID': freshDoId,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
      }),
      {
        ...adminPerimeterEnv,
        RESEND_API_KEY: 're_test_valid_key_123456',
        EMAIL_FROM: 'secops@verified-secops.dev'
      },
      {}
    );
    const validDirectJson: any = await validDirectRes.json();
    assert.strictEqual(validDirectRes.status, 200, `Expected direct-activate 200, got ${validDirectRes.status}: ${JSON.stringify(validDirectJson)}`);
    assert.strictEqual(validDirectJson.success, true);
    assert.strictEqual(validDirectJson.verificationEmailSent, true);
    console.log('✔ TEST 6 PASS: Incident C — direct-activate step-up validates live <5m Admin DO session');

    // =========================================================================
    // TEST 7 (Incident D): Strict JSON responses on Incident D routes (Express + Worker)
    // =========================================================================
    const incidentDRoutes: Array<{ path: string; method: string }> = [
      { path: '/api/auth/mfa/recovery/notify-admin', method: 'POST' },
      { path: '/api/system/email-config/admin/verify', method: 'GET' },
      { path: '/api/system/email-config/admin/verify', method: 'POST' },
      { path: '/api/system/email-config/admin/direct-activate', method: 'POST' },
      { path: '/api/system/email-requests', method: 'GET' }
    ];

    for (const ep of incidentDRoutes) {
      // Unauthenticated Express check -> strict JSON 401 (never HTML)
      const exRes = await originalFetch(`${baseUrl}${ep.path}`, {
        method: ep.method,
        ...(ep.method === 'POST' ? { headers: { 'Content-Type': 'application/json' }, body: '{}' } : {})
      });
      const exCt = (exRes.headers.get('content-type') || '').toLowerCase();
      assert.ok(exCt.includes('application/json'), `Express unauth ${ep.method} ${ep.path} must return JSON, got ${exCt}`);
      assert.strictEqual(exRes.status, 401);

      // Unauthenticated Worker check -> strict JSON 401 (never HTML)
      const wkRes = await worker.fetch(
        new Request(`https://secops.example.com${ep.path}`, {
          method: ep.method,
          ...(ep.method === 'POST' ? { headers: { 'Content-Type': 'application/json' }, body: '{}' } : {})
        }),
        { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
        {}
      );
      const wkCt = (wkRes.headers.get('content-type') || '').toLowerCase();
      assert.ok(wkCt.includes('application/json'), `Worker unauth ${ep.method} ${ep.path} must return JSON, got ${wkCt}`);
      assert.strictEqual(wkRes.status, 401);
    }

    // Authenticated Refresh Email Queue & Admin Email Verify GET
    const eqExpressRes = await originalFetch(`${baseUrl}/api/system/email-requests?status=ALL`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(eqExpressRes.status, 200);
    const eqExpressJson: any = await eqExpressRes.json();
    assert.strictEqual(eqExpressJson.success, true);
    assert.ok(Array.isArray(eqExpressJson.requests));

    const verifyGetExpress = await originalFetch(`${baseUrl}/api/system/email-config/admin/verify`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(verifyGetExpress.status, 200);
    const verifyGetJson: any = await verifyGetExpress.json();
    assert.strictEqual(verifyGetJson.success, true);
    console.log('✔ TEST 7 PASS: Incident D — Strict JSON guaranteed across Express & Worker for all target routes');

    // =========================================================================
    // TEST 8 (Incident D): 405 Method Not Allowed, 404 JSON & Preserved Non-JSON Endpoints
    // =========================================================================
    const methodCheckPaths = [
      '/api/system/email-config/admin/verify',
      '/api/system/email-config/admin/direct-activate',
      '/api/system/email-requests',
      '/api/auth/mfa/recovery/notify-admin'
    ];
    for (const p of methodCheckPaths) {
      const ex405 = await originalFetch(`${baseUrl}${p}`, { method: 'DELETE' });
      assert.strictEqual(ex405.status, 405, `Express DELETE ${p} must return 405`);
      const ex405Json: any = await ex405.json();
      assert.strictEqual(ex405Json.errorCode, 'METHOD_NOT_ALLOWED');

      const wk405 = await worker.fetch(
        new Request(`https://secops.example.com${p}`, { method: 'DELETE' }),
        { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
        {}
      );
      assert.strictEqual(wk405.status, 405, `Worker DELETE ${p} must return 405`);
      const wk405Json: any = await wk405.json();
      assert.strictEqual(wk405Json.errorCode, 'METHOD_NOT_ALLOWED');
    }

    // Unknown /api/* returns JSON 404 API_ROUTE_NOT_FOUND
    const ex404 = await originalFetch(`${baseUrl}/api/unknown/nested/nonexistent`);
    assert.strictEqual(ex404.status, 404);
    const ex404Json: any = await ex404.json();
    assert.strictEqual(ex404Json.errorCode, 'API_ROUTE_NOT_FOUND');

    const wk404 = await worker.fetch(
      new Request('https://secops.example.com/api/unknown/nested/nonexistent'),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(wk404.status, 404);
    const wk404Json: any = await wk404.json();
    assert.strictEqual(wk404Json.errorCode, 'API_ROUTE_NOT_FOUND');

    // Confirm preserved special non-JSON API endpoints still work:
    // 1) CSV report
    const csvRes = await originalFetch(`${baseUrl}/api/system/security-report?format=csv`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(csvRes.status, 200);
    assert.ok((csvRes.headers.get('content-type') || '').includes('text/csv'));

    // 2) OAuth callback HTML popup
    const cbHtmlRes = await worker.fetch(
      new Request('https://secops.example.com/api/oauth/gmail/callback?error=access_denied'),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.ok((cbHtmlRes.headers.get('content-type') || '').includes('text/html'));

    // 3) SSE stream (abort cleanly after receiving initial event)
    const sseAbort = new AbortController();
    const sseRes = await originalFetch(`${baseUrl}/api/realtime/stream`, { signal: sseAbort.signal });
    assert.strictEqual(sseRes.status, 200);
    assert.ok((sseRes.headers.get('content-type') || '').includes('text/event-stream'));
    sseAbort.abort();
    console.log('✔ TEST 8 PASS: Incident D — 405 JSON, 404 JSON & preserved SSE/OAuth HTML/CSV endpoints');

    // =========================================================================
    // TEST 9 (Incident E): Firebase Web API Key placeholder rejection & Safe Init
    // =========================================================================
    assert.strictEqual(isValidFirebaseWebApiKey('SET_VIA_AI_STUDIO_SECRETS'), false);
    assert.strictEqual(isValidFirebaseWebApiKey('YOUR_FIREBASE_API_KEY'), false);
    assert.strictEqual(isValidFirebaseWebApiKey('"placeholder_key"'), false);
    assert.strictEqual(isValidFirebaseWebApiKey('AIzaSyValidMockFirebaseWebKey_123456'), true);

    process.env.VITE_FIREBASE_API_KEY = 'SET_VIA_AI_STUDIO_SECRETS';
    process.env.VITE_FIREBASE_AUTH_DOMAIN = 'example.firebaseapp.com';
    process.env.VITE_FIREBASE_PROJECT_ID = 'example-proj';
    process.env.VITE_FIREBASE_APP_ID = '1:123:web:abc';

    const sanitizedCfg = getFirebaseClientConfigFromEnv();
    assert.strictEqual(sanitizedCfg.apiKey, '', 'Placeholder VITE_FIREBASE_API_KEY must be stripped to empty');

    const validationInfo = getFirebaseClientConfigValidation();
    assert.strictEqual(validationInfo.firebaseApiKeyValid, false);
    assert.strictEqual(validationInfo.firebaseConfigured, false);
    assert.strictEqual(validationInfo.errorCode, 'FIREBASE_API_KEY_INVALID');

    assert.strictEqual(getFirebaseAuthSafe(), null, 'getFirebaseAuthSafe must return null cleanly without throwing');
    console.log('✔ TEST 9 PASS: Incident E — Firebase API Key placeholder filtering & safe init guard');

    // =========================================================================
    // TEST 10 (Incident E): auth/api-key-not-valid error parsing & credential guidance
    // =========================================================================
    const parsedFirebaseErr = parseGoogleOAuthError({
      code: 'auth/api-key-not-valid.-please-pass-a-valid-api-key',
      message: 'Firebase: Error (auth/api-key-not-valid.-please-pass-a-valid-api-key).'
    });
    assert.strictEqual(parsedFirebaseErr.isInvalidFirebaseApiKey, true);
    assert.strictEqual(parsedFirebaseErr.errorCode, 'FIREBASE_API_KEY_INVALID');
    assert.ok(parsedFirebaseErr.message.includes('VITE_FIREBASE_API_KEY'));
    assert.ok(parsedFirebaseErr.guidance?.includes('GMAIL_CLIENT_ID'));
    assert.ok(parsedFirebaseErr.guidance?.includes('VITE_GOOGLE_OAUTH_CLIENT_ID'));

    // Ensure googleSignInForGmail surfaces VITE_FIREBASE_API_KEY error rather than masking behind missing GSI
    delete process.env.VITE_GOOGLE_OAUTH_CLIENT_ID;
    await assert.rejects(
      async () => googleSignInForGmail(),
      (err: any) => {
        const msg = String(err?.message || '');
        return msg.includes('VITE_FIREBASE_API_KEY');
      },
      'googleSignInForGmail must report VITE_FIREBASE_API_KEY issue instead of masking'
    );
    console.log('✔ TEST 10 PASS: Incident E — auth/api-key-not-valid mapped with clear credential separation guidance');

    // =========================================================================
    // TEST 11 (Incident F): Gemini payload has NO temperature & placeholder key -> 503
    // =========================================================================
    assert.strictEqual(normalizeAndValidateGeminiApiKey('YOUR_GEMINI_API_KEY'), null);
    assert.strictEqual(normalizeAndValidateGeminiApiKey('"SET_VIA_SECRETS"'), null);
    assert.strictEqual(normalizeAndValidateGeminiApiKey('short_key'), null);

    process.env.GEMINI_API_KEY = '"YOUR_GEMINI_API_KEY"';
    const placeholderInspectRes = await originalFetch(`${baseUrl}/api/ai/inspect-payload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ payload: 'SELECT * FROM users' })
    });
    const placeholderInspectJson: any = await placeholderInspectRes.json();
    assert.strictEqual(placeholderInspectRes.status, 503);
    assert.strictEqual(placeholderInspectJson.errorCode, 'GEMINI_API_KEY_MISSING');

    // Capture Express @google/genai config and verify temperature is NOT set
    let capturedExpressGenAiParams: any = null;
    __setAiClientOverrideForTests({
      models: {
        generateContent: async (params: any) => {
          capturedExpressGenAiParams = params;
          return {
            text: JSON.stringify({
              threatDetected: false,
              threatCategory: 'BENIGN',
              severity: 'LOW',
              confidencePct: 95,
              riskScore: 5,
              mitreAttackTechnique: 'None',
              bypassVectors: [],
              indicators: [],
              executiveSummary: 'Benign check',
              recommendedMitigation: 'None',
              cloudflareWafExpression: 'false'
            })
          };
        },
        generateContentStream: async () => (async function* () {})()
      }
    });
    const expressInspectOk = await originalFetch(`${baseUrl}/api/ai/inspect-payload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ payload: 'Normal status query' })
    });
    assert.strictEqual(expressInspectOk.status, 200);
    assert.ok(capturedExpressGenAiParams);
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(capturedExpressGenAiParams.config || {}, 'temperature'),
      false,
      'Express Gemini 4 Hydrogen config must not include disallowed temperature parameter'
    );
    __setAiClientOverrideForTests(null);

    // Capture Worker fetch generationConfig and verify temperature is NOT set
    let capturedWorkerGenBody: any = null;
    globalThis.fetch = ((input: any, init?: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr.includes('generativelanguage.googleapis.com')) {
        capturedWorkerGenBody = JSON.parse(String(init?.body || '{}'));
        return Promise.resolve(
          new Response(
            JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        text: JSON.stringify({
                          threatDetected: false,
                          threatCategory: 'BENIGN',
                          severity: 'LOW',
                          confidencePct: 92,
                          riskScore: 4,
                          mitreAttackTechnique: 'None',
                          bypassVectors: [],
                          indicators: [],
                          executiveSummary: 'Clean telemetry payload',
                          recommendedMitigation: 'Monitor',
                          cloudflareWafExpression: 'false'
                        })
                      }
                    ]
                  }
                }
              ]
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    const wkInspectOk = await worker.fetch(
      new Request('https://secops.example.com/api/v1/ai/inspect-payload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ payload: 'Healthy telemetry event' })
      }),
      {
        DB: workerD1,
        JWT_SECRET: workerJwtSecret,
        GEMINI_API_KEY: 'AIzaSyTestWorkerValidGeminiKey_1234567'
      } as any,
      {}
    );
    assert.strictEqual(wkInspectOk.status, 200);
    assert.ok(capturedWorkerGenBody);
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(capturedWorkerGenBody.generationConfig || {}, 'temperature'),
      false,
      'Worker Gemini 4 Hydrogen generationConfig must not include disallowed temperature parameter'
    );
    console.log('✔ TEST 11 PASS: Incident F — Placeholder key rejected (503) & temperature excluded on Express + Worker');

    // =========================================================================
    // TEST 12 (Incident F): Upstream HTTP 401 API_KEY_INVALID mapping & key redaction
    // =========================================================================
    const leakedSecretExample = 'AIzaSyLEAKED_DO_NOT_EXPOSE_KEY_998877';

    // Express 401 mapping + redaction (fail-closed, zero mock fallback)
    __setAiClientOverrideForTests({
      models: {
        generateContent: async () => {
          const e: any = new Error(`Request failed: API_KEY_INVALID for key=${leakedSecretExample}`);
          e.status = 401;
          throw e;
        },
        generateContentStream: async () => (async function* () {})()
      }
    });
    const ex401Res = await originalFetch(`${baseUrl}/api/ai/inspect-payload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ payload: 'Test upstream 401' })
    });
    const ex401Json: any = await ex401Res.json();
    assert.strictEqual(ex401Res.status, 401);
    assert.strictEqual(ex401Json.errorCode, 'GEMINI_API_KEY_INVALID');
    assert.strictEqual(JSON.stringify(ex401Json).includes(leakedSecretExample), false, 'Express must never leak API key');
    __setAiClientOverrideForTests(null);

    // Worker 401 mapping + redaction
    globalThis.fetch = ((input: any) => {
      const urlStr = typeof input === 'string' ? input : input.url;
      if (urlStr.includes('generativelanguage.googleapis.com')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: 401,
                status: 'UNAUTHENTICATED',
                message: `API_KEY_INVALID: API key not valid (${leakedSecretExample})`
              }
            }),
            { status: 401, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }
      return originalFetch(input);
    }) as typeof fetch;

    const wk401Res = await worker.fetch(
      new Request('https://secops.example.com/api/v1/ai/inspect-payload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ payload: 'Test worker 401' })
      }),
      {
        DB: workerD1,
        JWT_SECRET: workerJwtSecret,
        GEMINI_API_KEY: 'AIzaSyTestWorkerInvalidKey_987654321'
      } as any,
      {}
    );
    const wk401Json: any = await wk401Res.json();
    assert.strictEqual(wk401Res.status, 401);
    assert.strictEqual(wk401Json.errorCode, 'GEMINI_API_KEY_INVALID');
    assert.strictEqual(JSON.stringify(wk401Json).includes(leakedSecretExample), false, 'Worker must never leak API key');
    console.log('✔ TEST 12 PASS: Incident F — HTTP 401 API_KEY_INVALID mapped cleanly with zero fallback & zero key leak');

    assert.ok(aiSecurityService.getStatus().model === 'gemini-4-hydrogen');

    // =========================================================================
    // TEST 13 (Markov Matrix): FunctionRule.active toggle, validation & enforcement
    // =========================================================================
    const { validateMarkovRuleInput } = await import('../src/utils/markovRuleValidation.ts');
    const identicalCheck = validateMarkovRuleInput('login', 'LOGIN', []);
    assert.strictEqual(identicalCheck.valid, false);
    assert.strictEqual(identicalCheck.identical, true);

    const invalidPatternCheck = validateMarkovRuleInput('123invalid!', 'getDashboardMetrics', []);
    assert.strictEqual(invalidPatternCheck.valid, false);
    assert.strictEqual(invalidPatternCheck.currentValid, false);

    const dupCheck = validateMarkovRuleInput('login', 'getDashboardMetrics', [
      { id: 1, current_function: 'login', allowed_next_function: 'getDashboardMetrics', active: true }
    ]);
    assert.strictEqual(dupCheck.valid, false);
    assert.strictEqual(dupCheck.duplicate, true);

    const validRuleCheck = validateMarkovRuleInput('viewAuditEvents', 'deployWorkerCode', [
      { id: 1, current_function: 'login', allowed_next_function: 'getDashboardMetrics', active: true }
    ]);
    assert.strictEqual(validRuleCheck.valid, true);

    // Express POST validation rejects identical & invalid pattern with 400
    const badExRuleRes = await originalFetch(`${baseUrl}/api/system/rules`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_function: 'viewSecurityLogs', allowed_next_function: 'viewSecurityLogs' })
    });
    assert.strictEqual(badExRuleRes.status, 400);

    // Express create rule -> active=true -> PATCH toggle to false -> enforcement skips inactive rule -> restore active=true
    const newExRuleRes = await originalFetch(`${baseUrl}/api/system/rules`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_function: 'auditCheck', allowed_next_function: 'exportAuditSnapshot', active: true })
    });
    const newExRuleJson: any = await newExRuleRes.json();
    assert.strictEqual(newExRuleRes.status, 200);
    assert.strictEqual(newExRuleJson.rule?.active, true);
    const createdExRuleId = Number(newExRuleJson.rule?.id);
    assert.ok(createdExRuleId > 0);
    assert.strictEqual(policyRepository.isTransitionAllowed('auditCheck', 'exportAuditSnapshot'), true);

    // Ordinary non-admin cannot toggle rule status (403)
    const ordPatchRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${ordinaryToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: false })
    });
    assert.strictEqual(ordPatchRes.status, 403);

    // Admin sets rule to Pending Verification (active: false)
    const exDeactivateRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: false })
    });
    const exDeactivateJson: any = await exDeactivateRes.json();
    assert.strictEqual(exDeactivateRes.status, 200);
    assert.strictEqual(exDeactivateJson.rule?.active, false);
    assert.strictEqual(policyRepository.isTransitionAllowed('auditCheck', 'exportAuditSnapshot'), false);

    // Worker rules POST validation & PATCH active toggle
    const badWkRuleRes = await worker.fetch(
      new Request('https://secops.example.com/api/system/rules', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_function: 'bad func!', allowed_next_function: 'getDashboardMetrics' })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(badWkRuleRes.status, 400);

    const newWkRuleRes = await worker.fetch(
      new Request('https://secops.example.com/api/system/rules', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_function: 'workerStageA', allowed_next_function: 'workerStageB', active: true })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const newWkRuleJson: any = await newWkRuleRes.json();
    assert.strictEqual(newWkRuleRes.status, 201);
    assert.strictEqual(newWkRuleJson.rule?.active, true);
    const wkRuleId = Number(newWkRuleJson.rule?.id);

    const wkToggleRes = await worker.fetch(
      new Request(`https://secops.example.com/api/v1/policies/rules/${wkRuleId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${workerAdminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: false })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const wkToggleJson: any = await wkToggleRes.json();
    assert.strictEqual(wkToggleRes.status, 200);
    assert.strictEqual(wkToggleJson.rule?.active, false);

    // Unauthenticated <App /> render regression check (currentSession === null must not throw)
    const prevWindow = (globalThis as any).window;
    const prevDocument = (globalThis as any).document;
    const prevLocalStorage = (globalThis as any).localStorage;
    try {
      const storageMap = new Map<string, string>();
      (globalThis as any).localStorage = {
        getItem: (k: string) => storageMap.get(k) ?? null,
        setItem: (k: string, v: string) => storageMap.set(k, String(v)),
        removeItem: (k: string) => storageMap.delete(k)
      };
      (globalThis as any).window = {
        location: { search: '', pathname: '/', origin: 'http://127.0.0.1:3000', href: 'http://127.0.0.1:3000/' },
        history: { replaceState: () => {} },
        localStorage: (globalThis as any).localStorage,
        matchMedia: () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} })
      };
      (globalThis as any).document = {
        documentElement: {
          classList: { add: () => {}, remove: () => {} },
          style: {}
        }
      };
      const React = await import('react');
      const { renderToStaticMarkup } = await import('react-dom/server');
      const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
      const { default: App } = await import('../src/App.tsx');
      const html = renderToStaticMarkup(
        React.createElement(ThemeProvider, null, React.createElement(App))
      );
      assert.ok(html.includes('Serverless Security Verification Framework'), 'Unauthenticated <App /> must render footer without null-session TypeError');
    } finally {
      if (prevWindow === undefined) delete (globalThis as any).window;
      else (globalThis as any).window = prevWindow;
      if (prevDocument === undefined) delete (globalThis as any).document;
      else (globalThis as any).document = prevDocument;
      if (prevLocalStorage === undefined) delete (globalThis as any).localStorage;
      else (globalThis as any).localStorage = prevLocalStorage;
    }

    console.log('✔ TEST 13 PASS: Markov Matrix — active boolean, DB toggle PATCH (Express + Worker), validation & unauthenticated <App /> render');

    // =========================================================================
    // TEST 14 (Cross-Worker DO Sharing): Admin->Public revoke, Eviction/Reinit, Expiry, Panic Epoch & DO Outage 503s
    // =========================================================================
    // Re-issue a DO session via Public Worker
    const b1IssueRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ ttlSeconds: 300, idleSeconds: 120 })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(b1IssueRes.status, 200);
    const b1IssueJson: any = await b1IssueRes.json();
    const b1SessionId = String(b1IssueJson.session?.id || '');
    assert.ok(b1SessionId);

    // Verify in Admin Worker -> 200
    const b2VerifyRes = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: b1SessionId })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(b2VerifyRes.status, 200);

    // Revoke in Admin Worker -> Public Worker must immediately reject (401)
    const b3RevokeInAdminRes = await adminWorker.fetch(
      new Request(`https://admin.secops.internal/api/admin/sessions/${encodeURIComponent(b1SessionId)}/revoke`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ reason: 'Revoked directly inside Admin Worker' })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(b3RevokeInAdminRes.status, 200);

    const b4PublicRejectVerify = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: b1SessionId })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(b4PublicRejectVerify.status, 401, 'Public Worker must reject session revoked by Admin Worker');

    const b4ProxyReject = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin-proxy/perimeter/config', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'X-Admin-Session-ID': b1SessionId
        }
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(b4ProxyReject.status, 401, 'Public Worker admin-proxy must reject revoked DO session');

    // Eviction & Reinitialization test (B.5)
    const b5IssueRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      adminPerimeterEnv,
      {}
    );
    const b5SessionId = String(((await b5IssueRes.json()) as any).session?.id || '');
    assert.ok(b5SessionId);

    // Evict in-memory AdminSessionDO instance (preserving persisted storageMap) and verify active session survives
    assert.strictEqual(sharedDoNs.evictInstance(ADMIN_SESSION_DO_NAME), true);
    const afterEvictActiveCheck = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: b5SessionId })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(afterEvictActiveCheck.status, 200, 'Active session must survive DO memory eviction via state.storage');

    // Revoke in Admin Worker, evict again, confirm Public Worker still rejects after cold restart
    const b5RevokeRes = await adminWorker.fetch(
      new Request(`https://admin.secops.internal/api/admin/sessions/${encodeURIComponent(b5SessionId)}/revoke`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ reason: 'Post-eviction revocation persistence check' })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(b5RevokeRes.status, 200);
    assert.strictEqual(sharedDoNs.evictInstance(ADMIN_SESSION_DO_NAME), true);

    const afterEvictRevokedPublic = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: b5SessionId })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(afterEvictRevokedPublic.status, 401, 'Revoked state must persist across DO eviction/reinitialization');

    // Expired session fails closed (B.6)
    const expSessRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      adminPerimeterEnv,
      {}
    );
    const expSessionId = String(((await expSessRes.json()) as any).session?.id || '');
    const doStorageMap = sharedDoNs.getStorageMap(ADMIN_SESSION_DO_NAME);
    const expRecord = doStorageMap.get(`sess:${expSessionId}`);
    assert.ok(expRecord);
    doStorageMap.set(`sess:${expSessionId}`, { ...expRecord, expiresAtMs: Date.now() - 5000 });

    const verifyExpiredPublic = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: expSessionId })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(verifyExpiredPublic.status, 401, 'Expired DO session must fail closed on Public Worker');

    const verifyExpiredAdmin = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: expSessionId })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(verifyExpiredAdmin.status, 401, 'Expired DO session must fail closed on Admin Worker');

    // DO Outage handling fails closed with safe 503 JSON responses across Public & Admin Workers (B.7)
    const throwingDoNs = {
      idFromName: () => 'outage-do',
      get: () => ({
        fetch: async () => {
          throw new Error('Simulated Cloudflare Durable Object network outage');
        }
      })
    };

    const pubVerifyOutage = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: freshDoId })
      }),
      { ...adminPerimeterEnv, ADMIN_SESSION_DO: throwingDoNs },
      {}
    );
    assert.strictEqual(pubVerifyOutage.status, 503);
    assert.strictEqual(((await pubVerifyOutage.json()) as any).errorCode, 'ADMIN_SESSION_DO_UNAVAILABLE');

    const admVerifyOutage = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ sessionId: freshDoId })
      }),
      { ...adminPerimeterEnv, ADMIN_SESSION_DO: throwingDoNs }
    );
    assert.strictEqual(admVerifyOutage.status, 503);
    assert.strictEqual(((await admVerifyOutage.json()) as any).errorCode, 'ADMIN_SESSION_DO_UNAVAILABLE');

    const pubRevokeOutage = await worker.fetch(
      new Request(`https://admin.secops.internal/api/admin/sessions/${encodeURIComponent(freshDoId)}/revoke`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ reason: 'Outage drill' })
      }),
      { ...adminPerimeterEnv, ADMIN_SESSION_DO: throwingDoNs },
      {}
    );
    assert.strictEqual(pubRevokeOutage.status, 503);
    assert.strictEqual(((await pubRevokeOutage.json()) as any).errorCode, 'ADMIN_SESSION_DO_UNAVAILABLE');

    // Admin Worker create outage must return 503 AND roll back D1 row so no active orphaned row remains
    const beforeOutageCount = Number(
      workerSqlite.prepare("SELECT COUNT(*) as c FROM admin_do_sessions WHERE revoked = 0 AND revoked_reason IS NULL").first()?.c || 0
    );
    const admCreateOutage = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({})
      }),
      {
        ...adminPerimeterEnv,
        ADMIN_SESSION_DO: {
          idFromName: () => 'outage-create-do',
          get: () => ({
            fetch: async (reqOrUrl: Request | string) => {
              const u = new URL(typeof reqOrUrl === 'string' ? reqOrUrl : reqOrUrl.url);
              if (u.pathname === '/epoch') return Response.json({ epoch: 1 });
              throw new Error('DO create failed');
            }
          })
        }
      }
    );
    assert.strictEqual(admCreateOutage.status, 503);
    assert.strictEqual(((await admCreateOutage.json()) as any).errorCode, 'ADMIN_SESSION_DO_CREATE_FAILED');
    const afterOutageCount = Number(
      workerSqlite.prepare("SELECT COUNT(*) as c FROM admin_do_sessions WHERE revoked = 0 AND revoked_reason IS NULL").first()?.c || 0
    );
    assert.strictEqual(afterOutageCount, beforeOutageCount, 'Failed DO session create must roll back D1 active row');

    // Panic revocation across Admin Worker -> DO bump -> evict -> Public Worker rejects
    const liveSessForPanicRes = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      }),
      adminPerimeterEnv,
      {}
    );
    const liveSessForPanicId = String(((await liveSessForPanicRes.json()) as any).session?.id || '');
    const panicAdminRes = await adminWorker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/panic', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Internal-Caller-Id': adminUser.id,
          'X-Internal-Caller-Username': adminUser.username,
          'X-Internal-Caller-Role': adminUser.role,
          'X-Internal-Auth-Epoch': '1',
          'Cf-Access-Jwt-Assertion': validAccessJwt
        },
        body: JSON.stringify({ reason: 'Cross-worker panic verification' })
      }),
      adminPerimeterEnv
    );
    assert.strictEqual(panicAdminRes.status, 200);
    assert.strictEqual(sharedDoNs.evictInstance(ADMIN_SESSION_DO_NAME), true);

    // Mint a post-panic (epoch 2) active_sessions token to verify the evicted DO itself rejects liveSessForPanicId
    const postPanicEpoch = await AdminSessionManager.getCurrentEpoch(workerD1);
    assert.strictEqual(postPanicEpoch, 2, 'Panic revocation must bump epoch to 2');
    const workerAdminToken2 = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: 'w_admin_jti_post_panic',
      expiresInSeconds: 3600
    });
    await workerD1
      .prepare("INSERT INTO active_sessions (id, token, username, role, revocation_epoch, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind('w_admin_sess_2', workerAdminToken2, adminUser.username, adminUser.role, postPanicEpoch)
      .run();

    const postPanicRejectOldToken = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: liveSessForPanicId })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(postPanicRejectOldToken.status, 401, 'Old-epoch JWT must fail closed after panic revocation');

    const postPanicVerifyPub = await worker.fetch(
      new Request('https://admin.secops.internal/api/admin/sessions/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workerAdminToken2}`,
          'Cf-Access-Jwt-Assertion': validAccessJwt,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ sessionId: liveSessForPanicId })
      }),
      adminPerimeterEnv,
      {}
    );
    assert.strictEqual(postPanicVerifyPub.status, 401, 'Post-panic evicted DO must reject pre-panic session');

    console.log('✔ TEST 14 PASS: Cross-Worker DO sharing — Admin<->Public sync, eviction/reinit, expiry, panic epoch & fail-closed 503 outages');

    // =========================================================================
    // TEST 15 (Markov Persistence C.1-C.9): Duplicates (409), Concurrency CAS (409), Policy Merge, Live Enforcement, RBAC, Audit & Modal UI
    // =========================================================================
    // 15a. Duplicate rule rejection (409 DUPLICATE_RULE, case-insensitive) on Express & Worker
    const dupExRes = await originalFetch(`${baseUrl}/api/system/rules`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_function: 'AUDITCHECK', allowed_next_function: 'EXPORTAUDITSNAPSHOT', active: true })
    });
    const dupExJson: any = await dupExRes.json();
    assert.strictEqual(dupExRes.status, 409, 'Express must reject case-insensitive duplicate rule with 409');
    assert.strictEqual(dupExJson.errorCode, 'DUPLICATE_RULE');

    const dupWkRes = await worker.fetch(
      new Request('https://secops.example.com/api/system/rules', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_function: 'WORKERSTAGEA', allowed_next_function: 'WORKERSTAGEB', active: true })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const dupWkJson: any = await dupWkRes.json();
    assert.strictEqual(dupWkRes.status, 409, 'Worker must reject case-insensitive duplicate rule with 409');
    assert.strictEqual(dupWkJson.errorCode, 'DUPLICATE_RULE');

    // 15b. Concurrency conflict check (expectedActive mismatch -> 409 CONCURRENT_RULE_CONFLICT) on Express & Worker
    const staleExPatchRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: true, expectedActive: true }) // createdExRuleId is currently false!
    });
    assert.strictEqual(staleExPatchRes.status, 409, 'Express must reject stale expectedActive with 409');
    assert.strictEqual(((await staleExPatchRes.json()) as any).errorCode, 'CONCURRENT_RULE_CONFLICT');

    const staleWkPatchRes = await worker.fetch(
      new Request(`https://secops.example.com/api/system/rules/${wkRuleId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: true, expectedActive: true }) // wkRuleId is currently false!
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(staleWkPatchRes.status, 409, 'Worker must reject stale expectedActive with 409');
    assert.strictEqual(((await staleWkPatchRes.json()) as any).errorCode, 'CONCURRENT_RULE_CONFLICT');

    // Reactivate both with matching expectedActive=false -> 200
    const reactivateExRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: true, expectedActive: false })
    });
    assert.strictEqual(reactivateExRes.status, 200);
    assert.strictEqual(policyRepository.isTransitionAllowed('auditCheck', 'exportAuditSnapshot'), true);

    const reactivateWkRes = await worker.fetch(
      new Request(`https://secops.example.com/api/v1/policies/rules/${wkRuleId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: true, expectedActive: false })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(reactivateWkRes.status, 200);

    // 15c. Live /api/v1/verify/invoke Worker Markov active=1 vs active=0 runtime enforcement
    // Isolate 60s sliding-window rate limiter on ephemeral test DB before seeding Markov anchor
    workerSqlite.prepare(
      "UPDATE security_audit_logs SET timestamp = datetime('now', '-10 minutes') WHERE username = ?"
    ).bind(adminUser.username).run();
    workerSqlite.prepare(
      `INSERT INTO security_audit_logs (timestamp, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type)
       VALUES (?, ?, ?, 0, 'ALLOWED', 'Seed transition anchor', 0.5, 'STANDARD_VERIFICATION')`
    ).bind(new Date().toISOString(), adminUser.username, 'workerStageA').run();

    // When active=true, workerStageA -> workerStageB is allowed with 0 penalty
    const invokeActiveRes = await worker.fetch(
      new Request('https://secops.example.com/api/v1/verify/invoke', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ functionName: 'workerStageB', payload: { ok: true } })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const invokeActiveJson: any = await invokeActiveRes.json();
    assert.strictEqual(invokeActiveRes.status, 200);
    assert.strictEqual(invokeActiveJson.metrics?.eventType, 'STANDARD_VERIFICATION', 'Active Markov rule must verify as STANDARD_VERIFICATION without sequence penalty');
    assert.ok(Number(invokeActiveJson.metrics?.riskScore) < 40, 'Active Markov rule must not apply +40 sequence penalty');

    // Toggle rule back to inactive (active=false), reset last audit fn to workerStageA, verify sequence penalty +40 triggers
    const deactivateWkForInvoke = await worker.fetch(
      new Request(`https://secops.example.com/api/system/rules/${wkRuleId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: false, expectedActive: true })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(deactivateWkForInvoke.status, 200);
    workerSqlite.prepare(
      `INSERT INTO security_audit_logs (timestamp, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type)
       VALUES (?, ?, ?, 0, 'ALLOWED', 'Reset anchor for inactive rule test', 0.5, 'STANDARD_VERIFICATION')`
    ).bind(new Date().toISOString(), adminUser.username, 'workerStageA').run();

    const invokeInactiveRes = await worker.fetch(
      new Request('https://secops.example.com/api/v1/verify/invoke', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ functionName: 'workerStageB', payload: { ok: true } })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const invokeInactiveJson: any = await invokeInactiveRes.json();
    assert.strictEqual(invokeInactiveJson.metrics?.eventType, 'SEQUENCE_VIOLATION', 'Inactive (Pending Verification) Markov rule must trigger SEQUENCE_VIOLATION');
    assert.ok(
      Number(invokeInactiveJson.metrics?.riskScore) >= Number(invokeActiveJson.metrics?.riskScore) + 40,
      'Inactive Markov rule must add +40 sequence penalty to riskScore'
    );

    // 15d. Partial policy update preserves fields & rejects stale expectedUpdatedAt (409) in Worker
    const wkPolicySet1 = await worker.fetch(
      new Request('https://secops.example.com/api/system/policy-config', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ maxRiskThreshold: 82 })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    const wkPolicy1Json: any = await wkPolicySet1.json();
    assert.strictEqual(wkPolicySet1.status, 200);
    assert.strictEqual(wkPolicy1Json.policyConfig?.maxRiskThreshold, 82);
    assert.strictEqual(wkPolicy1Json.policyConfig?.sequenceViolationPenalty, 40, 'Partial Worker policy update must preserve sequenceViolationPenalty');

    const wkPolicyPartial2 = await worker.fetch(
      new Request('https://secops.example.com/api/system/policy-config', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sequenceViolationPenalty: 35, expectedUpdatedAt: wkPolicy1Json.policyConfig?.updatedAt })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(wkPolicyPartial2.status, 200);
    const wkPolicy2Json: any = await wkPolicyPartial2.json();
    assert.strictEqual(wkPolicy2Json.policyConfig?.maxRiskThreshold, 82, 'Partial Worker policy update must preserve maxRiskThreshold');
    assert.strictEqual(wkPolicy2Json.policyConfig?.sequenceViolationPenalty, 35);

    const wkPolicyStale = await worker.fetch(
      new Request('https://secops.example.com/api/system/policy-config', {
        method: 'POST',
        headers: { Authorization: `Bearer ${workerAdminToken2}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ maxRiskThreshold: 70, expectedUpdatedAt: '1999-01-01T00:00:00.000Z' })
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(wkPolicyStale.status, 409);
    assert.strictEqual(((await wkPolicyStale.json()) as any).errorCode, 'CONCURRENT_POLICY_CONFLICT');

    // 15e. Non-admin RBAC 403 & Delete 404/200 + Authoritative POLICY_UPDATED audit records
    const ordDelExRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${ordinaryToken}` }
    });
    assert.strictEqual(ordDelExRes.status, 403);

    const delMissingExRes = await originalFetch(`${baseUrl}/api/system/rules/999999`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(delMissingExRes.status, 404);

    const delExRes = await originalFetch(`${baseUrl}/api/system/rules/${createdExRuleId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(delExRes.status, 200);

    const delWkRes = await worker.fetch(
      new Request(`https://secops.example.com/api/system/rules/${wkRuleId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${workerAdminToken2}` }
      }),
      { DB: workerD1, JWT_SECRET: workerJwtSecret } as any,
      {}
    );
    assert.strictEqual(delWkRes.status, 200);

    const exPolicyAudits = db
      .prepare("SELECT reason, event_type FROM audit_events WHERE event_type = 'POLICY_UPDATED' ORDER BY id DESC LIMIT 10")
      .all<any>().results || [];
    assert.ok(exPolicyAudits.some((r: any) => String(r.reason).includes('[RULE CREATED]')), 'Express must record POLICY_UPDATED audit on POST rule');
    assert.ok(exPolicyAudits.some((r: any) => String(r.reason).includes('[RULE STATUS MUTATION]')), 'Express must record POLICY_UPDATED audit on PATCH rule');
    assert.ok(exPolicyAudits.some((r: any) => String(r.reason).includes('[RULE DELETED]')), 'Express must record POLICY_UPDATED audit on DELETE rule');

    const wkPolicyAudits: any[] = workerSqlite
      .prepare("SELECT reason, event_type FROM audit_events WHERE event_type = 'POLICY_UPDATED' ORDER BY id DESC LIMIT 10")
      .all().results || [];
    assert.ok(wkPolicyAudits.some((r: any) => String(r.reason).includes('[RULE CREATED]')), 'Worker must record POLICY_UPDATED audit on POST rule');
    assert.ok(wkPolicyAudits.some((r: any) => String(r.reason).includes('[RULE STATUS MUTATION]')), 'Worker must record POLICY_UPDATED audit on PATCH rule');
    assert.ok(wkPolicyAudits.some((r: any) => String(r.reason).includes('[RULE DELETED]')), 'Worker must record POLICY_UPDATED audit on DELETE rule');
    assert.ok(wkPolicyAudits.some((r: any) => String(r.reason).includes('[POLICY MUTATION]')), 'Worker must record POLICY_UPDATED audit on policy mutation');

    // 15f. SecurityArchitectureModal SSR/state check: reflects active/pending switch state + displays inline error without optimistic flip
    {
      const React = await import('react');
      const { renderToStaticMarkup } = await import('react-dom/server');
      const { SecurityArchitectureModal } = await import('../src/components/SecurityArchitectureModal.tsx');
      const modalHtml = renderToStaticMarkup(
        React.createElement(SecurityArchitectureModal, {
          isOpen: true,
          onClose: () => {},
          users: [],
          rules: [
            { id: 101, current_function: 'login', allowed_next_function: 'getDashboardMetrics', active: true },
            { id: 102, current_function: 'auditCheck', allowed_next_function: 'exportAuditSnapshot', active: false }
          ],
          onAddRule: async () => {},
          onDeleteRule: async () => {},
          onToggleRule: async () => {},
          isAdmin: true,
          actionError: 'Simulated 409 concurrency conflict'
        })
      );
      assert.ok(modalHtml.includes('data-testid="modal-rule-toggle-101"') && modalHtml.includes('aria-checked="true"'));
      assert.ok(modalHtml.includes('data-testid="modal-rule-toggle-102"') && modalHtml.includes('aria-checked="false"'));
      assert.ok(modalHtml.includes('Pending Verification') && modalHtml.includes('1/2 Active'));
      assert.ok(modalHtml.includes('data-testid="modal-rule-action-error"') && modalHtml.includes('Simulated 409 concurrency conflict'));
    }

    console.log('✔ TEST 15 PASS: Markov Persistence — 409 duplicates, CAS concurrency, live enforcement, partial merge, RBAC, POLICY_UPDATED audits & modal UI');

    console.log('\n🎉 ALL 15 PRODUCTION INCIDENT, CROSS-WORKER DO & MARKOV RULE REGRESSION TESTS PASSED (100%) 🎉\n');
  } finally {
    __setAiClientOverrideForTests(null);
    globalThis.fetch = originalFetch;

    for (const k of watchedEnvKeys) {
      if (envBackup[k] === undefined) delete process.env[k];
      else process.env[k] = envBackup[k];
    }

    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    try {
      db.close();
    } catch {
      // ignore
    }
    try {
      workerSqlite?.close?.();
    } catch {
      // ignore
    }
    for (const p of [tmpExpressDbPath, tmpWorkerDbPath]) {
      for (const suffix of ['', '-wal', '-shm']) {
        try {
          if (fs.existsSync(`${p}${suffix}`)) fs.unlinkSync(`${p}${suffix}`);
        } catch {
          // ignore
        }
      }
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Production incident repair test suite failed:', err);
  process.exit(1);
});
