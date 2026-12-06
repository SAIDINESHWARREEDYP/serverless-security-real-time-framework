import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

const tmpExpressDb = path.join(
  os.tmpdir(),
  `test_final_closure_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`
);
const tmpWorkerDb = path.join(
  os.tmpdir(),
  `test_final_closure_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`
);
const tmpAutoDir = path.join(
  os.tmpdir(),
  `test_final_closure_auto_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`
);
process.env.SECURITY_DB_PATH = tmpExpressDb;

function createAsyncD1Adapter(sqliteDb: any) {
  return {
    prepare(sql: string) {
      let params: any[] = [];
      const stmt: any = {
        bind(...args: any[]) {
          params = args;
          return stmt;
        },
        async first() {
          return sqliteDb.prepare(sql).bind(...params).first() ?? null;
        },
        async all() {
          return sqliteDb.prepare(sql).bind(...params).all();
        },
        async run() {
          const r = sqliteDb.prepare(sql).bind(...params).run();
          return { success: r.success, changes: r.changes, meta: { changes: r.changes, last_row_id: r.lastRowId } };
        }
      };
      return stmt;
    }
  };
}

async function runTests() {
  console.log('\n=== RUNNING FINAL CLOSURE ROUTING, SECURITY & AUTOMATION CLI TEST SUITE ===\n');

  const envKeys = [
    'GMAIL_CLIENT_ID',
    'GMAIL_CLIENT_SECRET',
    'GMAIL_REDIRECT_URI',
    'GOOGLE_OAUTH_REDIRECT_URI',
    'GMAIL_TOKEN_ENCRYPTION_KEY',
    'EMAIL_FROM',
    'APP_URL'
  ] as const;
  const envBackup: Record<string, string | undefined> = {};
  for (const k of envKeys) {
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
  const { signJwt } = await import('../server/utils/crypto.ts');
  const { CONFIG } = await import('../server/config/env.ts');
  const worker = (await import('../src/worker.ts')).default;

  const {
    ADMIN_DESIGNATED_GMAIL_SENDER,
    RECOMMENDED_GMAIL_REDIRECT_URIS,
    decodeStrictAes256KeyBytes,
    renderGmailOAuthPopupHtml
  } = await import('../src/utils/gmailOAuthCrypto.ts');

  const { spawnSync } = await import('node:child_process');
  const {
    APPLET_PLACEHOLDER_D1_ID,
    CheckpointStore,
    generateAes256GcmKeyPair,
    isPlaceholderD1DatabaseId
  } = await import('../scripts/automation/common.ts');
  const {
    PRODUCTION_DEPLOY_CONFIRMATION_PHRASE,
    computeApprovalContextHash,
    requestBoundApproval,
    verifyBoundApproval
  } = await import('../scripts/automation/approvalGate.ts');
  const { verificationService } = await import('../server/services/verification.service.ts');
  const { REQUIRED_ADMIN_WORKER_SECRETS, REQUIRED_PUBLIC_WORKER_SECRETS, runCloudflareCheck } = await import(
    '../scripts/automation/cloudflareCheck.ts'
  );
  const { runBackupAndMigrationsInspection, runControlledD1RestorePlan, verifyBackupRestoreInDisposableDb } = await import(
    '../scripts/automation/backupAndMigrations.ts'
  );
  const { runGmailCheck } = await import('../scripts/automation/gmailCheck.ts');
  const { runVerifyRemote } = await import('../scripts/automation/verifyRemote.ts');
  const { runControlledWorkerRollback, runDeployFinal } = await import('../scripts/automation/deployFinal.ts');
  const { runActivationOrchestrator } = await import('../scripts/automation/activateFinal.ts');
  const { runProductionSetup } = await import('../scripts/automation/productionSetup.ts');

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    policyRepository.updatePolicy({ requireAdminApprovalForNewLogins: false });

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);

    // Mirror exact server.ts /api default JSON & HTML-block wrapper
    app.use('/api', (req: any, res: any, next: any) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      const reqPath = (req.path || '').toLowerCase();
      const allowsNonJson =
        reqPath === '/realtime/stream' ||
        reqPath === '/v1/realtime/stream' ||
        reqPath.startsWith('/oauth/gmail/callback') ||
        (reqPath === '/system/security-report' && String(req.query?.format || '').toLowerCase() === 'csv');
      if (!allowsNonJson) {
        const origSend = res.send.bind(res);
        res.send = (body?: any) => {
          if (typeof body === 'string' && /^\s*<(?:!doctype|html)\b/i.test(body)) {
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            if (res.statusCode < 400) res.status(500);
            return origSend(
              JSON.stringify({
                success: false,
                errorCode: 'API_HTML_RESPONSE_BLOCKED',
                error: `Blocked unexpected HTML payload on API route ${req.method} ${req.originalUrl}.`
              })
            );
          }
          if (!res.getHeader('Content-Type')) {
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
          }
          return origSend(body);
        };
        if (!res.getHeader('Content-Type')) {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
        }
      }
      next();
    });

    // Inject test route returning HTML unexpectedly to prove middleware strips/blocks HTML leaks
    app.get('/api/_test/accidental-html', (_req: any, res: any) => {
      res.send('<!doctype html><html><body>SPA Leak</body></html>');
    });

    app.use('/api', rootRouter);
    app.use('/api', (req: any, res: any) => {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(404).json({
        success: false,
        errorCode: 'API_ROUTE_NOT_FOUND',
        error: `API endpoint not found: ${req.method} ${req.originalUrl}`
      });
    });
    app.use(errorHandlerMiddleware);

    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const adminUser = userRepository.findByUsername('secops_admin')!;
    const devUser = userRepository.findByUsername('cloud_dev')!;
    assert.ok(adminUser && devUser);

    const adminToken = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: 'closure_adm_jti',
      expiresInSeconds: 3600
    });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)"
    )
      .bind('closure_adm_sess', adminToken, adminUser.username, adminUser.role)
      .run();

    const devToken = signJwt({
      sub: devUser.id,
      username: devUser.username,
      role: devUser.role,
      jti: 'closure_dev_jti',
      expiresInSeconds: 3600
    });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)"
    )
      .bind('closure_dev_sess', devToken, devUser.username, devUser.role)
      .run();

    // =========================================================================
    // 1. EXPRESS & WORKER UNKNOWN /api/* JSON 404 PARITY + ZERO AUDIT POLLUTION
    // =========================================================================
    const beforeAuditCount = db.prepare('SELECT COUNT(*) as c FROM audit_events').first<any>().c;
    const unknownRes1 = await originalFetch(`${baseUrl}/api/does-not-exist`);
    assert.strictEqual(unknownRes1.status, 404);
    assert.ok((unknownRes1.headers.get('content-type') || '').includes('application/json'));
    const unknownJson1: any = await unknownRes1.json();
    assert.strictEqual(unknownJson1.errorCode, 'API_ROUTE_NOT_FOUND');

    const unknownRes2 = await originalFetch(`${baseUrl}/api/system/nonexistent-endpoint`);
    assert.strictEqual(unknownRes2.status, 404);
    const unknownJson2: any = await unknownRes2.json();
    assert.strictEqual(unknownJson2.errorCode, 'API_ROUTE_NOT_FOUND');

    const afterAuditCount = db.prepare('SELECT COUNT(*) as c FROM audit_events').first<any>().c;
    assert.strictEqual(afterAuditCount, beforeAuditCount, 'Unknown 404 routes must not append spurious AUTHENTICATION_FAILURE rows');

    // Operational routes must still require auth (401) and succeed for authorized callers (200)
    const opUnauth = await originalFetch(`${baseUrl}/api/getDashboardMetrics`, { method: 'POST', body: '{}' });
    assert.strictEqual(opUnauth.status, 401);
    const opAuth = await originalFetch(`${baseUrl}/api/getDashboardMetrics`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.strictEqual(opAuth.status, 200);

    // Accidental HTML leak blocked on /api/*
    const leakRes = await originalFetch(`${baseUrl}/api/_test/accidental-html`);
    assert.strictEqual(leakRes.status, 500);
    assert.ok((leakRes.headers.get('content-type') || '').includes('application/json'));
    const leakJson: any = await leakRes.json();
    assert.strictEqual(leakJson.errorCode, 'API_HTML_RESPONSE_BLOCKED');

    // Worker parity for /api/does-not-exist vs operational /api/getDashboardMetrics
    const workerSqlite = new PersistentSecurityDatabase(tmpWorkerDb);
    const workerEnv: any = {
      DB: createAsyncD1Adapter(workerSqlite),
      JWT_SECRET: CONFIG.JWT_SECRET,
      AUDIT_ANCHOR_KEY: CONFIG.AUDIT_ANCHOR_KEY,
      APP_URL: 'https://closure-worker.example'
    };
    const wUnknown = await worker.fetch(new Request('https://closure-worker.example/api/does-not-exist'), workerEnv, {} as any);
    assert.strictEqual(wUnknown.status, 404);
    assert.ok((wUnknown.headers.get('content-type') || '').includes('application/json'));
    const wUnknownJson: any = await wUnknown.json();
    assert.strictEqual(wUnknownJson.errorCode, 'API_ROUTE_NOT_FOUND');

    const wOpUnauth = await worker.fetch(
      new Request('https://closure-worker.example/api/getDashboardMetrics', { method: 'POST', body: '{}' }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wOpUnauth.status, 401);
    console.log('✔ PASS 1: Express & Worker /api/does-not-exist JSON 404 parity, operational route auth, & API HTML blocker verified');

    // =========================================================================
    // 2. EMAIL REQUEST QUEUE JSON LIFECYCLE, RBAC 403 & EXPIRED/REVOKED/SUSPENDED FAIL-CLOSED
    // =========================================================================
    const eqAdmin = await originalFetch(`${baseUrl}/api/system/email-requests?status=ALL`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(eqAdmin.status, 200);
    assert.ok((eqAdmin.headers.get('content-type') || '').includes('application/json'));

    const eqDev = await originalFetch(`${baseUrl}/api/system/email-requests?status=ALL`, {
      headers: { Authorization: `Bearer ${devToken}` }
    });
    assert.strictEqual(eqDev.status, 403);

    // Expired, revoked, and suspended tokens fail closed across both Express and Worker
    const expiredJwt = signJwt({ sub: devUser.id, username: devUser.username, role: devUser.role, jti: 'exp_jti', expiresInSeconds: -30 });
    assert.strictEqual((await originalFetch(`${baseUrl}/api/auth/email/status`, { headers: { Authorization: `Bearer ${expiredJwt}` } })).status, 401);
    assert.strictEqual(
      (await worker.fetch(new Request('https://closure-worker.example/api/auth/email/status', { headers: { Authorization: `Bearer ${expiredJwt}` } }), workerEnv, {} as any)).status,
      401
    );

    const revokedJwt = signJwt({ sub: devUser.id, username: devUser.username, role: devUser.role, jti: 'rev_jti', expiresInSeconds: 3600 });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES ('rev_sess_1', ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 1)"
    ).bind(revokedJwt, devUser.username, devUser.role).run();
    assert.strictEqual((await originalFetch(`${baseUrl}/api/auth/email/status`, { headers: { Authorization: `Bearer ${revokedJwt}` } })).status, 401);
    workerSqlite
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES ('w_rev_sess', ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 1)")
      .bind(revokedJwt, devUser.username, devUser.role).run();
    assert.strictEqual(
      (await worker.fetch(new Request('https://closure-worker.example/api/auth/email/status', { headers: { Authorization: `Bearer ${revokedJwt}` } }), workerEnv, {} as any)).status,
      401
    );

    const suspUser = userRepository.create({
      username: 'ClosureSuspended01',
      role: 'Developer',
      password: 'SuspPass!2026',
      base_risk_score: 20,
      status: 'SUSPENDED'
    })!;
    const suspJwt = signJwt({ sub: suspUser.id, username: suspUser.username, role: suspUser.role, jti: 'susp_jti', expiresInSeconds: 3600 });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES ('susp_sess_1', ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)"
    ).bind(suspJwt, suspUser.username, suspUser.role).run();
    assert.strictEqual((await originalFetch(`${baseUrl}/api/auth/email/status`, { headers: { Authorization: `Bearer ${suspJwt}` } })).status, 403);

    workerSqlite.prepare("INSERT INTO users (id, username, role, base_risk_score, status, password_hash, mfa_enabled) VALUES (?, ?, 'Developer', 20, 'SUSPENDED', 'hash', 1)").bind(suspUser.id, suspUser.username).run();
    workerSqlite.prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES ('w_susp_sess', ?, ?, 'Developer', datetime('now'), datetime('now', '+1 hour'), 0)").bind(suspJwt, suspUser.username).run();
    assert.strictEqual(
      (await worker.fetch(new Request('https://closure-worker.example/api/auth/email/status', { headers: { Authorization: `Bearer ${suspJwt}` } }), workerEnv, {} as any)).status,
      403
    );
    console.log('✔ PASS 2: Email request queue JSON & RBAC, plus fail-closed expired/revoked/suspended tokens verified');

    // =========================================================================
    // 3. OAUTH CALLBACK POPUP ERROR PATHS LEAK ZERO SECRETS & NO WILDCARD ORIGIN
    // =========================================================================
    const errHtml = renderGmailOAuthPopupHtml({
      success: false,
      connectionState: 'FAILED',
      errorCode: 'GMAIL_OAUTH_STATE_INVALID',
      message: 'State rejected for security safety.',
      openerOrigin: 'https://evil.attacker.example',
      allowedOrigins: [RECOMMENDED_GMAIL_REDIRECT_URIS[0]]
    });
    assert.ok(!errHtml.includes("postMessage(result, '*')"), 'Must never emit wildcard postMessage targetOrigin');
    assert.ok(errHtml.includes('var targetOrigin = null;'), 'Untrusted opener origin must neutralize targetOrigin to null');
    assert.ok(!errHtml.includes('GOCSPX-') && !errHtml.includes('ya29.') && !errHtml.includes('1//0g'));

    process.env.GMAIL_CLIENT_ID = 'closure-client.apps.googleusercontent.com';
    process.env.GMAIL_CLIENT_SECRET = 'GOCSPX-never-leak-callback-secret';
    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = 'closure-32-byte-aes-256-gcm-key!';
    process.env.EMAIL_FROM = ADMIN_DESIGNATED_GMAIL_SENDER;
    process.env.GOOGLE_OAUTH_REDIRECT_URI = RECOMMENDED_GMAIL_REDIRECT_URIS[0];

    const cbCancelled = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?error=access_denied`);
    assert.strictEqual(cbCancelled.status, 400);
    const cbCancelledHtml = await cbCancelled.text();
    assert.ok(!cbCancelledHtml.includes('GOCSPX-never-leak-callback-secret'));
    assert.ok(!cbCancelledHtml.includes('closure-32-byte-aes-256-gcm-key!'));
    assert.ok(!cbCancelledHtml.includes("'*'"));
    console.log('✔ PASS 3: OAuth callback popup error paths leak zero secrets and forbid wildcard origins');

    // =========================================================================
    // 4. KEY GENERATION, PLACEHOLDER D1 REJECTION & CLOUDFLARE CHECKER
    // =========================================================================
    const generated = generateAes256GcmKeyPair();
    assert.strictEqual(decodeStrictAes256KeyBytes(generated.base64Key).length, 32);
    assert.strictEqual(decodeStrictAes256KeyBytes(generated.hexKey).length, 32);
    assert.strictEqual(isPlaceholderD1DatabaseId(APPLET_PLACEHOLDER_D1_ID).isPlaceholder, true);
    assert.strictEqual(isPlaceholderD1DatabaseId('').isPlaceholder, true);
    assert.strictEqual(isPlaceholderD1DatabaseId('not-a-uuid').isPlaceholder, true);
    assert.strictEqual(isPlaceholderD1DatabaseId('12345678-1234-4234-8234-1234567890ab').isPlaceholder, false);

    // Setup isolated temp workspace mirroring wrangler configs + migrations + backups
    fs.mkdirSync(path.join(tmpAutoDir, 'migrations'), { recursive: true });
    for (let i = 1; i <= 11; i++) {
      fs.writeFileSync(path.join(tmpAutoDir, 'migrations', `${String(i).padStart(4, '0')}_mig.sql`), `-- mig ${i}\n`);
    }
    fs.writeFileSync(
      path.join(tmpAutoDir, 'wrangler.jsonc'),
      JSON.stringify({
        name: 'serverless-securityverification',
        d1_databases: [{ binding: 'DB', database_name: 'serverless-security-d1', database_id: APPLET_PLACEHOLDER_D1_ID, migrations_dir: 'migrations' }],
        services: [{ binding: 'ADMIN_WORKER', service: 'serverless-securityverification-admin' }],
        durable_objects: { bindings: [{ name: 'ADMIN_SESSION_DO', class_name: 'AdminSessionDO' }] }
      })
    );
    fs.writeFileSync(
      path.join(tmpAutoDir, 'wrangler.admin.jsonc'),
      JSON.stringify({
        name: 'serverless-securityverification-admin',
        d1_databases: [{ binding: 'DB', database_name: 'serverless-security-d1', database_id: APPLET_PLACEHOLDER_D1_ID, migrations_dir: 'migrations' }],
        durable_objects: { bindings: [{ name: 'ADMIN_SESSION_DO', class_name: 'AdminSessionDO', script_name: 'serverless-securityverification' }] }
      })
    );

    const placeholderCf = runCloudflareCheck({ rootDir: tmpAutoDir, skipRemote: true });
    assert.strictEqual(placeholderCf.overallStatus, 'BLOCKED');
    assert.strictEqual(placeholderCf.details.d1IdIsPlaceholder, true);

    // Replace with real UUID & verify mock authenticated remote Cloudflare secret + D1 checks
    const realUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    for (const fname of ['wrangler.jsonc', 'wrangler.admin.jsonc']) {
      const parsed = JSON.parse(fs.readFileSync(path.join(tmpAutoDir, fname), 'utf8'));
      parsed.d1_databases[0].database_id = realUuid;
      fs.writeFileSync(path.join(tmpAutoDir, fname), JSON.stringify(parsed));
    }

    const mockCfRunner = (cmd: string, args: string[]) => {
      const joined = `${cmd} ${args.join(' ')}`;
      if (args.includes('--version')) return { status: 0, stdout: 'wrangler 3.99.0', stderr: '' };
      if (args.includes('whoami')) return { status: 0, stdout: 'Account Name: SecOpsProd (id: acct_123)', stderr: '' };
      if (joined.includes('secret list')) {
        return {
          status: 0,
          stdout: JSON.stringify([
            { name: 'JWT_SECRET' },
            { name: 'AUDIT_ANCHOR_KEY' },
            { name: 'GMAIL_CLIENT_ID' },
            { name: 'GMAIL_CLIENT_SECRET' },
            { name: 'GMAIL_TOKEN_ENCRYPTION_KEY' },
            { name: 'EMAIL_FROM' },
            { name: 'GOOGLE_OAUTH_REDIRECT_URI' }
          ]),
          stderr: ''
        };
      }
      if (joined.includes('d1 info')) {
        return { status: 0, stdout: JSON.stringify({ uuid: realUuid, name: 'serverless-security-d1' }), stderr: '' };
      }
      if (joined.includes('d1 export')) {
        const outArg = args.find((a) => a.startsWith('--output='))!;
        const outFile = outArg.slice('--output='.length);
        fs.writeFileSync(outFile, '-- Mocked D1 export\nCREATE TABLE IF NOT EXISTS users(id TEXT);\n');
        return { status: 0, stdout: 'Exported cleanly', stderr: '' };
      }
      if (joined.includes('migrations list')) {
        return { status: 0, stdout: 'Migrations to be applied:\n0011_gmail_oauth_browser_binding.sql', stderr: '' };
      }
      if (joined.includes('migrations apply')) {
        throw new Error('backupAndMigrations must STOP before calling migrations apply!');
      }
      return { status: 0, stdout: '', stderr: '' };
    };

    let pendingMigrationsExist = true;
    const dynamicMockCfRunner = (cmd: string, args: string[]) => {
      if (`${cmd} ${args.join(' ')}`.includes('migrations list')) {
        return {
          status: 0,
          stdout: pendingMigrationsExist
            ? 'Migrations to be applied:\n0011_gmail_oauth_browser_binding.sql'
            : 'No migrations to apply.',
          stderr: ''
        };
      }
      return mockCfRunner(cmd, args);
    };

    const cfMissingBackup = runCloudflareCheck({ rootDir: tmpAutoDir, runner: dynamicMockCfRunner });
    assert.strictEqual(cfMissingBackup.overallStatus, 'PENDING', 'Should be PENDING because backup is not created yet');
    assert.strictEqual(cfMissingBackup.details.d1IdIsPlaceholder, false);
    assert.strictEqual(cfMissingBackup.details.remoteMissingPublicSecrets.length, 0);

    // =========================================================================
    // 5. D1 BACKUP CREATION WITHOUT OVERWRITE & PRE-MIGRATION STOP
    // =========================================================================
    const bk1 = runBackupAndMigrationsInspection({ rootDir: tmpAutoDir, runner: dynamicMockCfRunner, timestamp: '20261205T000000Z' });
    assert.strictEqual(bk1.overallStatus, 'PASS');
    assert.strictEqual(bk1.stoppedBeforeApplyingMigrations, true);
    assert.ok(bk1.backupPath && bk1.backupBytes > 10);
    const bk2 = runBackupAndMigrationsInspection({ rootDir: tmpAutoDir, runner: dynamicMockCfRunner, timestamp: '20261205T000000Z' });
    assert.notStrictEqual(bk2.backupPath, bk1.backupPath, 'Second backup must never overwrite existing timestamped SQL snapshot');
    const cfWithPendingMig = runCloudflareCheck({ rootDir: tmpAutoDir, runner: dynamicMockCfRunner });
    assert.strictEqual(cfWithPendingMig.checks.find((c) => c.id === 'cf_remote_migrations')?.status, 'PENDING');
    pendingMigrationsExist = false;
    const cfWithBackup = runCloudflareCheck({ rootDir: tmpAutoDir, runner: dynamicMockCfRunner });
    assert.strictEqual(cfWithBackup.overallStatus, 'PASS');
    console.log('✔ PASS 4–5: AES key generation, placeholder D1 rejection, non-overwriting backup, & pre-migration STOP verified');

    // =========================================================================
    // 6. GMAIL CHECKER + SEPARATE SEND vs INBOX-READ APPROVAL GATES & VERIFY
    // =========================================================================
    let connectivitySendCount = 0;
    let gmailReadCount = 0;
    const mockFetch: typeof fetch = (async (input: any) => {
      const u = typeof input === 'string' ? input : input.url;
      if (u.endsWith('/api/system/email-config/gmail/status')) {
        return new Response(
          JSON.stringify({
            gmailSender: {
              connected: true,
              connectedEmail: ADMIN_DESIGNATED_GMAIL_SENDER,
              connectionState: 'CONNECTED',
              lastDeliveryState: 'IDLE'
            }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.endsWith('/api/auth/email/connectivity-test')) {
        connectivitySendCount += 1;
        return new Response(
          JSON.stringify({ apiAccepted: true, provider: 'gmail_oauth2_server', providerMessageId: 'msg_probe_999' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (u.includes('gmail.googleapis.com/gmail/v1/users/me/messages/')) {
        gmailReadCount += 1;
        return new Response(JSON.stringify({ id: 'msg_probe_999' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
    }) as typeof fetch;

    // 6a. Send test WITHOUT approval must fail closed (BLOCKED, never POSTs)
    const blockedSend = await runGmailCheck({
      verifyConnection: true,
      sendTest: true,
      appUrl: 'https://closure-worker.example',
      adminToken: 'mock_adm_tok',
      promptFn: async () => '',
      fetchImpl: mockFetch
    });
    assert.strictEqual(blockedSend.overallStatus, 'BLOCKED');
    assert.strictEqual(blockedSend.testEmailDelivery?.lifecycleState, 'NOT_SENT');
    assert.strictEqual(connectivitySendCount, 0, 'Must never send test email on empty confirmation');

    // 6b. Send test approved, verifyInbox requested WITHOUT separate inbox-read approval -> PROVIDER_ACCEPTED only
    const gmailAccepted = await runGmailCheck({
      verifyConnection: true,
      sendTest: true,
      verifyInbox: true,
      gmailReadToken: 'readonly_tok_test',
      appUrl: 'https://closure-worker.example',
      adminToken: 'mock_adm_tok',
      promptFn: async (q) => (q.includes('APPROVE TEST EMAIL SEND') ? 'APPROVE TEST EMAIL SEND' : ''),
      fetchImpl: mockFetch
    });
    assert.strictEqual(gmailAccepted.overallStatus, 'BLOCKED', 'Declined separate inbox-read permission must report BLOCKED check');
    assert.strictEqual(gmailAccepted.testEmailDelivery?.lifecycleState, 'PROVIDER_ACCEPTED');
    assert.strictEqual(gmailAccepted.testEmailDelivery?.inboxReadApproved, false);
    assert.strictEqual(gmailAccepted.testEmailDelivery?.inboxReceiptVerified, false);
    assert.strictEqual(connectivitySendCount, 1);
    assert.strictEqual(gmailReadCount, 0, 'Must never query gmail.readonly without separate REQUEST_GMAIL_INBOX_READ_PERMISSION approval');

    // 6c. Both separate approvals granted -> DELIVERY_CONFIRMED
    const gmailConfirmed = await runGmailCheck({
      verifyConnection: true,
      sendTest: true,
      verifyInbox: true,
      gmailReadToken: 'readonly_tok_test',
      appUrl: 'https://closure-worker.example',
      adminToken: 'mock_adm_tok',
      promptFn: async (q) =>
        q.includes('APPROVE TEST EMAIL SEND') ? 'APPROVE TEST EMAIL SEND' : 'APPROVE INBOX READONLY CHECK',
      fetchImpl: mockFetch
    });
    assert.strictEqual(gmailConfirmed.overallStatus, 'PASS');
    assert.strictEqual(gmailConfirmed.testEmailDelivery?.lifecycleState, 'DELIVERY_CONFIRMED');
    assert.strictEqual(gmailConfirmed.testEmailDelivery?.inboxReadApproved, true);
    assert.strictEqual(gmailConfirmed.testEmailDelivery?.inboxReceiptVerified, true);
    assert.strictEqual(gmailReadCount, 1);

    // Run non-destructive remote smoke verification against live isolated Express HTTP server!
    const verifyRes = await runVerifyRemote({
      url: baseUrl,
      adminToken,
      nonAdminToken: devToken,
      fetchImpl: originalFetch
    });
    assert.strictEqual(verifyRes.overallStatus, 'PASS', `verifyRemote failed: ${JSON.stringify(verifyRes.checks)}`);

    // =========================================================================
    // 7. SCOPED APPROVAL GATE UNIT & MATERIAL-CHANGE INVALIDATION TESTS
    // =========================================================================
    const timeoutGrant = await requestBoundApproval({
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'production',
      resource: { d1DatabaseId: realUuid },
      summary: 'Timeout test',
      timeoutMs: 15,
      silentHeader: true,
      promptFn: async () => new Promise<string>((r) => setTimeout(() => r(PRODUCTION_DEPLOY_CONFIRMATION_PHRASE), 120))
    });
    assert.strictEqual(timeoutGrant.approved, false);
    assert.strictEqual(timeoutGrant.reason, 'APPROVAL_TIMEOUT_REJECTED');

    const emptyGrant = await requestBoundApproval({
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'production',
      resource: { d1DatabaseId: realUuid },
      summary: 'Empty input test',
      silentHeader: true,
      promptFn: async () => '   '
    });
    assert.strictEqual(emptyGrant.approved, false);
    assert.strictEqual(emptyGrant.reason, 'APPROVAL_EMPTY_INPUT_REJECTED');

    const oldPhraseGrant = await requestBoundApproval({
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'production',
      resource: { d1DatabaseId: realUuid },
      summary: 'Legacy phrase rejected',
      silentHeader: true,
      promptFn: async () => 'DEPLOY_TO_PRODUCTION'
    });
    assert.strictEqual(oldPhraseGrant.approved, false);
    assert.strictEqual(oldPhraseGrant.reason, 'APPROVAL_PHRASE_MISMATCH_REJECTED');

    const validGrant = await requestBoundApproval({
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'production',
      resource: { d1DatabaseId: realUuid, worker: 'serverless-securityverification' },
      summary: 'Exact phrase test',
      silentHeader: true,
      promptFn: async () => PRODUCTION_DEPLOY_CONFIRMATION_PHRASE
    });
    assert.strictEqual(validGrant.approved, true);
    // Changing D1 UUID or environment invalidates prior grant
    const changedResourceCheck = verifyBoundApproval(validGrant, {
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'production',
      resource: { d1DatabaseId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', worker: 'serverless-securityverification' }
    });
    assert.strictEqual(changedResourceCheck.valid, false);
    assert.strictEqual(changedResourceCheck.reason, 'MATERIAL_CHANGE_REAPPROVAL_REQUIRED');
    const changedEnvCheck = verifyBoundApproval(validGrant, {
      action: 'DEPLOY_PRODUCTION_WORKERS',
      environment: 'staging',
      resource: { d1DatabaseId: realUuid, worker: 'serverless-securityverification' }
    });
    assert.strictEqual(changedEnvCheck.valid, false);
    assert.strictEqual(changedEnvCheck.reason, 'APPROVAL_SCOPE_MISMATCH');

    // =========================================================================
    // 8. DEPLOY GATES, PRE-DEPLOY D1 REVALIDATION, ROLLBACK/RESTORE & CHECKPOINT SAFETY
    // =========================================================================
    let deployCalls: string[] = [];
    let forceD1MismatchRightBeforeDeploy = false;
    let d1InfoCallCount = 0;

    const deployRunner = (cmd: string, args: string[]) => {
      const joined = `${cmd} ${args.join(' ')}`;
      if (cmd === 'git') return { status: 0, stdout: 'git version 2.40', stderr: '' };
      if (cmd === 'npx' && args[0] === 'tsc') return { status: 0, stdout: '', stderr: '' };
      if (cmd === 'npm' && args[1] === 'build') return { status: 0, stdout: 'ok', stderr: '' };
      if (cmd === 'npx' && args[0] === 'esbuild') return { status: 0, stdout: '', stderr: '' };
      if (cmd === 'npx' && args[1] === 'test/secret-scanning-and-bundle.test.ts') return { status: 0, stdout: 'ok', stderr: '' };
      if (cmd === 'npx' && args[1] === 'scripts/baseline-legacy-audit.ts') {
        return {
          status: 0,
          stdout: '{"verificationStatus":"OK","totalInLedger":1,"legacyRecordsCount":0,"suggestedLegacyCutoffMaxId":0}',
          stderr: ''
        };
      }
      if (joined.includes('d1 info')) {
        d1InfoCallCount += 1;
        // 1st call: backupAndMigrations; 2nd call: immediate pre-deploy revalidation
        if (forceD1MismatchRightBeforeDeploy && d1InfoCallCount >= 2) {
          return {
            status: 0,
            stdout: JSON.stringify({ uuid: '99999999-9999-4999-8999-999999999999', name: 'serverless-security-d1' }),
            stderr: ''
          };
        }
        return { status: 0, stdout: JSON.stringify({ uuid: realUuid, name: 'serverless-security-d1' }), stderr: '' };
      }
      if (joined.includes('migrations apply')) {
        deployCalls.push('migrations_apply');
        return { status: 0, stdout: 'Applied 0011', stderr: '' };
      }
      if (joined.includes('deploy --config')) {
        deployCalls.push(joined);
        return { status: 0, stdout: 'Deployed https://serverless-securityverification.example.workers.dev', stderr: '' };
      }
      if (joined.includes('rollback --config')) {
        deployCalls.push(joined);
        return { status: 0, stdout: 'Rolled back cleanly', stderr: '' };
      }
      if (joined.includes('d1 execute')) {
        deployCalls.push(joined);
        return { status: 0, stdout: 'Restored', stderr: '' };
      }
      return mockCfRunner(cmd, args);
    };

    // 8a. Rejects SELECT_CLOUDFLARE_ACCOUNT_OR_D1 if empty
    const abortedAcct = await runDeployFinal({
      rootDir: tmpAutoDir,
      skipTests: true,
      promptFn: async () => '',
      runner: deployRunner
    });
    assert.strictEqual(abortedAcct.overallStatus, 'BLOCKED');
    assert.strictEqual(abortedAcct.steps.find((s) => s.id === 'step_05b_select_account_d1')?.status, 'BLOCKED');

    // 8b. Rejects APPLY_PRODUCTION_MIGRATIONS when legacy phrase or wrong text passed
    const abortedMig = await runDeployFinal({
      rootDir: tmpAutoDir,
      skipTests: true,
      promptFn: async (q) => (q.includes('APPROVE TARGET DATABASE') ? 'APPROVE TARGET DATABASE' : 'APPLY_MIGRATIONS'),
      runner: deployRunner
    });
    assert.strictEqual(abortedMig.overallStatus, 'BLOCKED');
    assert.strictEqual(abortedMig.steps.find((s) => s.id === 'step_08_apply_migrations')?.status, 'BLOCKED');

    // 8c. Rejects DEPLOY_PRODUCTION_WORKERS on old DEPLOY_TO_PRODUCTION phrase (exact "I APPROVE PRODUCTION DEPLOYMENT" required)
    const abortedDeploy = await runDeployFinal({
      rootDir: tmpAutoDir,
      skipTests: true,
      promptFn: async (q) => {
        if (q.includes('APPROVE TARGET DATABASE')) return 'APPROVE TARGET DATABASE';
        if (q.includes('APPROVE PRODUCTION MIGRATIONS')) return 'APPROVE PRODUCTION MIGRATIONS';
        return 'DEPLOY_TO_PRODUCTION';
      },
      runner: deployRunner
    });
    assert.strictEqual(abortedDeploy.overallStatus, 'BLOCKED');
    assert.strictEqual(abortedDeploy.steps.find((s) => s.id === 'step_10_confirm_deploy')?.status, 'BLOCKED');
    assert.strictEqual(deployCalls.filter((c) => c.includes('deploy --config')).length, 0);

    // 8d. Even with exact "I APPROVE PRODUCTION DEPLOYMENT", immediate pre-deploy D1 UUID revalidation blocks deploy on mismatch!
    forceD1MismatchRightBeforeDeploy = true;
    d1InfoCallCount = 0;
    const mismatchPreDeploy = await runDeployFinal({
      rootDir: tmpAutoDir,
      skipTests: true,
      promptFn: async (q) => {
        if (q.includes('APPROVE TARGET DATABASE')) return 'APPROVE TARGET DATABASE';
        if (q.includes('APPROVE PRODUCTION MIGRATIONS')) return 'APPROVE PRODUCTION MIGRATIONS';
        if (q.includes(PRODUCTION_DEPLOY_CONFIRMATION_PHRASE)) return PRODUCTION_DEPLOY_CONFIRMATION_PHRASE;
        return '';
      },
      runner: deployRunner
    });
    assert.strictEqual(mismatchPreDeploy.overallStatus, 'FAIL');
    assert.strictEqual(mismatchPreDeploy.steps.find((s) => s.id === 'step_10b_predeploy_revalidate')?.status, 'FAIL');
    assert.strictEqual(deployCalls.filter((c) => c.includes('deploy --config')).length, 0);
    forceD1MismatchRightBeforeDeploy = false;

    // 8e. Controlled Rollback & D1 Restore gates block without ROLLBACK_OR_RESTORE_D1 and fail-close on tampered backup
    const blockedRb = await runControlledWorkerRollback({
      rootDir: tmpAutoDir,
      targetWorker: 'both',
      reason: 'Drill test',
      promptFn: async () => '',
      runner: deployRunner
    });
    assert.strictEqual(blockedRb.status, 'BLOCKED');
    assert.strictEqual(blockedRb.approvalValid, false);

    const allowedRb = await runControlledWorkerRollback({
      rootDir: tmpAutoDir,
      targetWorker: 'both',
      reason: 'Drill test',
      promptFn: async () => 'APPROVE PRODUCTION ROLLBACK',
      runner: deployRunner
    });
    assert.strictEqual(allowedRb.status, 'PASS');

    const restoreBlocked = await runControlledD1RestorePlan({
      rootDir: tmpAutoDir,
      backupRelativePath: path.basename(bk1.backupPath || '') ? bk1.backupPath! : '',
      promptFn: async () => '',
      runner: deployRunner
    });
    assert.strictEqual(restoreBlocked.status, 'BLOCKED');
    assert.strictEqual(restoreBlocked.approvalValid, false);

    // Material change to backup snapshot invalidates prior restore grant
    const fakeGrantHash = computeApprovalContextHash({
      action: 'ROLLBACK_OR_RESTORE_D1',
      environment: 'production',
      resource: { d1DatabaseName: 'serverless-security-d1', d1DatabaseId: realUuid, backupPath: bk1.backupPath!, backupSha256: '0000' }
    });
    const staleRestore = await runControlledD1RestorePlan({
      rootDir: tmpAutoDir,
      backupRelativePath: bk1.backupPath!,
      priorApproval: {
        action: 'ROLLBACK_OR_RESTORE_D1',
        environment: 'production',
        resource: { backupSha256: '0000' },
        contextHash: fakeGrantHash,
        approved: true,
        approvedAt: new Date().toISOString()
      },
      runner: deployRunner
    });
    assert.strictEqual(staleRestore.status, 'BLOCKED');

    // 8f. Checkpoint store redacts secrets, revalidates on resume, and blocks accidental duplicate irreversible deploy
    const store = new CheckpointStore(tmpAutoDir);
    store.updateStage('preflight', 'PASS', 'Bearer ya29.leak_token_abc GOCSPX-leak_secret');
    store.updateStage('gcloud_oauth_prep', 'PASS', 'Ready');
    store.updateStage('encryption_key_and_secrets', 'PASS', 'Secrets ok');
    store.updateStage('cloudflare_discovery', 'PASS', 'D1 ok');
    store.updateStage('deploy_and_migrations', 'PASS', 'Deployed previously', undefined, 'worker_deploy:abcd1234');
    const savedRaw = fs.readFileSync(store.filePath, 'utf8');
    assert.ok(!savedRaw.includes('ya29.leak_token_abc') && !savedRaw.includes('GOCSPX-leak_secret'), 'Checkpoints must redact secrets');

    const duplicateDeployGuard = await runActivationOrchestrator({
      rootDir: tmpAutoDir,
      skipTests: true,
      fromStage: 'deploy_and_migrations',
      runner: deployRunner,
      promptVisible: async () => PRODUCTION_DEPLOY_CONFIRMATION_PHRASE
    });
    assert.strictEqual(duplicateDeployGuard.overallStatus, 'BLOCKED');
    assert.ok(duplicateDeployGuard.stages.find((s) => s.id === 'deploy_and_migrations')?.summary.includes('already records completed irreversible deployment'));
    assert.ok(store.load().metadata.lastApprovalRevalidatedAt, 'Resume must record approval revalidation timestamp');

    const dryDeploy = await runDeployFinal({ rootDir: tmpAutoDir, dryRun: true, skipTests: true, runner: deployRunner });
    assert.strictEqual(dryDeploy.overallStatus, 'PENDING');

    // =========================================================================
    // 9. CROSS-PLATFORM BASH WRAPPERS (scripts/deployment/*.sh) STOP-ON-FAILURE
    // =========================================================================
    const shCheck = spawnSync('bash', ['scripts/deployment/cloudflare-check.sh', '--skip-remote'], {
      cwd: process.cwd(),
      encoding: 'utf8',
      timeout: 30_000
    });
    assert.strictEqual(shCheck.status, 0, `cloudflare-check.sh failed: ${shCheck.stderr}`);
    assert.ok(!shCheck.stdout.includes('GOCSPX-') && !shCheck.stdout.includes('ya29.'));

    const shVerifyFailClosed = spawnSync('bash', ['scripts/deployment/verify.sh'], {
      cwd: process.cwd(),
      env: { ...process.env, WORKER_URL: '', APP_URL: '' },
      encoding: 'utf8',
      timeout: 15_000
    });
    assert.notStrictEqual(shVerifyFailClosed.status, 0, 'verify.sh must exit non-zero when --url / WORKER_URL is missing');

    console.log('✔ PASS 6–9: Approval gates, timeout/empty/material-change rejection, pre-deploy D1 revalidation, separate inbox-read gate, rollback/restore gates, checkpoint protection, and Bash wrappers verified');

    // =========================================================================
    // 10. LEAST-PRIVILEGE SECRET SCOPING, --from FAIL-CLOSED & NO-BYPASS GATES
    // =========================================================================
    assert.strictEqual(
      REQUIRED_ADMIN_WORKER_SECRETS.length,
      0,
      'Admin Worker (wrangler.admin.jsonc) must require 0 JWT/HMAC/Gmail secrets under least privilege'
    );
    assert.ok(REQUIRED_PUBLIC_WORKER_SECRETS.includes('JWT_SECRET'));
    assert.ok(!REQUIRED_ADMIN_WORKER_SECRETS.includes('JWT_SECRET'));
    assert.ok(!REQUIRED_ADMIN_WORKER_SECRETS.includes('GMAIL_TOKEN_ENCRYPTION_KEY'));

    const invalidFromRes = await runActivationOrchestrator({
      rootDir: tmpAutoDir,
      fromStage: 'bogus_nonexistent_stage',
      dryRun: true
    });
    assert.strictEqual(invalidFromRes.overallStatus, 'FAIL');
    assert.strictEqual(invalidFromRes.stages[0]?.id, 'invalid_from_stage');

    const forceRepeatNoApproval = await runActivationOrchestrator({
      rootDir: tmpAutoDir,
      skipTests: true,
      fromStage: 'deploy_and_migrations',
      forceRepeatIrreversible: true,
      runner: deployRunner,
      promptVisible: async () => ''
    });
    assert.strictEqual(
      forceRepeatNoApproval.overallStatus,
      'BLOCKED',
      '--force-repeat-irreversible must still enforce bound interactive approval gates'
    );
    assert.strictEqual(deployCalls.filter((c) => c.includes('deploy --config')).length, 0);

    // Alternate deploy-and-verify-cloudflare.sh must fail closed on placeholder UUID & delegate without direct deploy bypass
    const altScriptBody = fs.readFileSync(path.join(process.cwd(), 'scripts/deploy-and-verify-cloudflare.sh'), 'utf8');
    assert.ok(altScriptBody.includes('scripts/automation/deployFinal.ts'));
    assert.ok(!altScriptBody.includes('wrangler d1 migrations apply'));
    const altPlaceholderRun = spawnSync('bash', ['scripts/deploy-and-verify-cloudflare.sh'], {
      cwd: process.cwd(),
      env: { ...process.env, CONFIRM_REMOTE_DEPLOY: 'yes' },
      encoding: 'utf8',
      timeout: 25_000
    });
    assert.notStrictEqual(altPlaceholderRun.status, 0);
    assert.ok(altPlaceholderRun.stdout.includes('FAIL-CLOSED'));

    // =========================================================================
    // 11. EXPANDED SSRF VECTOR DETECTION (IPv6, HEX/OCTAL IMDS, UNSAFE SCHEMES)
    // =========================================================================
    let outboundFetchCalls = 0;
    globalThis.fetch = (async () => {
      outboundFetchCalls += 1;
      throw new Error('SSRF scanner must never perform outbound fetch on payload URLs');
    }) as typeof fetch;

    workerSqlite
      .prepare("INSERT OR IGNORE INTO users (id, username, role, base_risk_score, status, password_hash, mfa_enabled) VALUES (?, ?, ?, ?, 'APPROVED', 'hash', 1)")
      .bind(adminUser.id, adminUser.username, adminUser.role, adminUser.base_risk_score)
      .run();
    workerSqlite
      .prepare("INSERT OR IGNORE INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES ('w_ssrf_adm', ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind(adminToken, adminUser.username, adminUser.role)
      .run();

    const ssrfVectors = [
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[fd00:ec2::254]/latest/api/token',
      'http://0xa9fea9fe/computeMetadata/v1/',
      'file:///etc/passwd',
      'http://169.254.169.254.nip.io/latest/meta-data',
      'http://metadata.internal/computeMetadata/v1/',
      'http://127.0.0.1.sslip.io/admin',
      'http://10.0.0.1/metadata',
      'http://192.168.1.50:8080/internal',
      'http://172.16.0.10/metrics',
      'http://localhost:3000/admin'
    ];
    for (const vec of ssrfVectors) {
      const scanOut = verificationService.scanThreatVectors(JSON.stringify({ targetUrl: vec }));
      assert.strictEqual(scanOut.threatDetected, true, `Expected SSRF detection for ${vec}`);
      assert.strictEqual(scanOut.threatCategory, 'CLOUD_METADATA_SSRF', `Expected CLOUD_METADATA_SSRF for ${vec}`);

      // Verify Worker invocation endpoint explicitly returns 403 BLOCKED with CLOUD_METADATA_SSRF & 0 outbound fetches
      const wSsrfRes = await worker.fetch(
        new Request('https://closure-worker.example/api/getDashboardMetrics', {
          method: 'POST',
          headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ targetUrl: vec })
        }),
        workerEnv,
        {} as any
      );
      assert.strictEqual(wSsrfRes.status, 403, `Worker must return 403 BLOCKED for ${vec}`);
      const wSsrfBody: any = await wSsrfRes.json();
      assert.strictEqual(wSsrfBody?.metrics?.eventType, 'CLOUD_METADATA_SSRF');
    }
    // Verify benign internal email string does NOT trigger false-positive SSRF block
    const benignEmailScan = verificationService.scanThreatVectors(JSON.stringify({ contact: 'admin@corp.internal' }));
    assert.strictEqual(benignEmailScan.threatDetected, false);
    assert.strictEqual(outboundFetchCalls, 0, 'Payload threat evaluation must never issue outbound network requests');
    console.log('✔ PASS 10–11: Least-privilege Worker secret scoping, fail-closed --from/no-bypass gates, alternate script safety, & expanded SSRF (IPv6/hex/DNS rebinding/RFC1918) verified');

    // =========================================================================
    // 12. DISPOSABLE SQLITE BACKUP RESTORE TEST & GUIDED PRODUCTION SETUP
    // =========================================================================
    const dispPass = verifyBackupRestoreInDisposableDb(bk1.backupPath!, tmpAutoDir);
    assert.strictEqual(dispPass.status, 'PASS');
    assert.ok(dispPass.restoredTables.includes('users'), 'Disposable restore must populate users table');
    assert.strictEqual(dispPass.disposableDbDeleted, true, 'Disposable temp SQLite file must be cleaned up');

    const corruptRel = path.join('backups', 'corrupt_test.sql');
    fs.writeFileSync(path.join(tmpAutoDir, corruptRel), 'THIS IS NOT VALID SQL STATEMENT;');
    const dispFail = verifyBackupRestoreInDisposableDb(corruptRel, tmpAutoDir);
    assert.strictEqual(dispFail.status, 'FAIL');
    assert.strictEqual(dispFail.disposableDbDeleted, true);

    const setupOffline = await runProductionSetup({
      rootDir: tmpAutoDir,
      env: {},
      offline: true,
      dryRun: true,
      skipTests: true,
      skipBuild: true
    });
    assert.strictEqual(setupOffline.secretsPolicy.leastPrivilegeVerified, true);
    assert.strictEqual(setupOffline.integrations.geminiAi, 'NOT_CONFIGURED');
    assert.strictEqual(setupOffline.integrations.gmailDelivery, 'NOT_CONFIGURED');
    assert.strictEqual(setupOffline.phases.find((p) => p.id === 'phase_5_backup_recovery')?.status, 'BLOCKED');

    // Declined D1 UUID update leaves wrangler*.jsonc unmodified and blocks cleanly
    const wranglerBefore = fs.readFileSync(path.join(tmpAutoDir, 'wrangler.jsonc'), 'utf8');
    const setupDeclinedUuid = await runProductionSetup({
      rootDir: tmpAutoDir,
      env: {},
      offline: false,
      skipTests: true,
      skipBuild: true,
      candidateD1Uuid: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
      applyD1Uuid: true,
      runner: deployRunner,
      promptVisible: async () => ''
    });
    assert.strictEqual(setupDeclinedUuid.phases.find((p) => p.id === 'phase_3_cloudflare_setup')?.status, 'BLOCKED');
    assert.strictEqual(fs.readFileSync(path.join(tmpAutoDir, 'wrangler.jsonc'), 'utf8'), wranglerBefore);
    console.log('✔ PASS 12: Disposable SQLite restore test & guided productionSetup orchestrator verified');

    workerSqlite.close();
    console.log('\n🎉 ALL FINAL CLOSURE & AUTOMATION CLI TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    for (const k of envKeys) {
      if (envBackup[k] === undefined) delete process.env[k];
      else process.env[k] = envBackup[k];
    }
    for (const f of [tmpExpressDb, tmpWorkerDb]) {
      try {
        if (fs.existsSync(f)) fs.unlinkSync(f);
      } catch {}
    }
    try {
      fs.rmSync(tmpAutoDir, { recursive: true, force: true });
    } catch {}
  }
}

runTests().catch((err) => {
  console.error('❌ Test suite failed:', err);
  process.exit(1);
});
