import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const tmpExpressDbPath = `/tmp/test_gmail_oauth_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_gmail_oauth_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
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

function decodeMimeRaw(rawB64Url: string): string {
  const b64 = String(rawB64Url || '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(b64, 'base64').toString('utf8');
}

async function runTests() {
  console.log('\n=== RUNNING FREE GMAIL OAUTH SENDER, API JSON-404, AUDIT FILTER & D3 RISK CLUSTER TESTS ===\n');

  const envBackup = {
    GMAIL_CLIENT_ID: process.env.GMAIL_CLIENT_ID,
    GMAIL_CLIENT_SECRET: process.env.GMAIL_CLIENT_SECRET,
    GMAIL_REDIRECT_URI: process.env.GMAIL_REDIRECT_URI,
    GMAIL_REFRESH_TOKEN: process.env.GMAIL_REFRESH_TOKEN,
    GMAIL_TOKEN_ENCRYPTION_KEY: process.env.GMAIL_TOKEN_ENCRYPTION_KEY,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    EMAIL_FROM: process.env.EMAIL_FROM,
    APP_URL: process.env.APP_URL
  };

  delete process.env.GMAIL_CLIENT_ID;
  delete process.env.GMAIL_CLIENT_SECRET;
  delete process.env.GMAIL_REDIRECT_URI;
  delete process.env.GMAIL_REFRESH_TOKEN;
  delete process.env.GMAIL_TOKEN_ENCRYPTION_KEY;
  delete process.env.RESEND_API_KEY;
  delete process.env.EMAIL_FROM;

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
  const {
    ADMIN_DESIGNATED_GMAIL_SENDER,
    RECOMMENDED_GMAIL_REDIRECT_URIS,
    decryptGmailSecret,
    encryptGmailSecret,
    resolveGmailEncryptionKeyRing,
    rotateEncryptedGmailSecret
  } = await import('../src/utils/gmailOAuthCrypto.ts');
  const { parseApiJsonSafe } = await import('../src/utils/safeApiJson.ts');
  const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
  const { AuditLogStream } = await import('../src/components/AuditLogStream.tsx');
  const { UserRiskDistributionD3Chart, computeActiveUserRiskBuckets } = await import('../src/components/UserRiskDistributionD3Chart.tsx');
  const { AdminCommandCenter } = await import('../src/components/AdminCommandCenter.tsx');
  const { Header } = await import('../src/components/Header.tsx');
  const { SystemHealthDashboard } = await import('../src/components/SystemHealthDashboard.tsx');
  const { ThreatHeatmap } = await import('../src/components/ThreatHeatmap.tsx');
  const { computeExponentialBackoffDelay, formatReconnectCountdownLabel } = await import('../src/hooks/useRealtimeMonitor.ts');
  const worker = (await import('../src/worker.ts')).default;

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    policyRepository.updatePolicy({ requireAdminApprovalForNewLogins: false });

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use('/api', (req: any, res: any) => {
      res.status(404).json({
        success: false,
        error: `API endpoint not found: ${req.method} ${req.originalUrl || req.url}`,
        errorCode: 'API_ROUTE_NOT_FOUND'
      });
    });
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // Mock Google OAuth, Gmail API, and Resend HTTP calls cleanly
    let mockOAuthMode:
      | 'valid_admin'
      | 'wrong_account'
      | 'unverified_email'
      | 'missing_scope'
      | 'different_sub'
      | 'refresh_expired'
      | 'refresh_revoked' = 'valid_admin';
    let tokenRefreshCount = 0;
    const revokedTokens: string[] = [];
    const sentGmailMessages: Array<{ to: string; subject: string; mime: string }> = [];
    const sentResendMessages: Array<{ to: string; subject: string }> = [];

    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;

      if (url === 'https://oauth2.googleapis.com/token') {
        const bodyStr = String(init?.body || '');
        const params = new URLSearchParams(bodyStr);
        const grantType = params.get('grant_type');

        if (grantType === 'authorization_code') {
          const grantedScope =
            mockOAuthMode === 'missing_scope'
              ? 'https://www.googleapis.com/auth/userinfo.email'
              : 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email';
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: 'ya29.server-access-initial',
                refresh_token: '1//0g-server-refresh-secret-token',
                expires_in: 3600,
                scope: grantedScope,
                token_type: 'Bearer'
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }

        if (grantType === 'refresh_token') {
          tokenRefreshCount += 1;
          if (mockOAuthMode === 'refresh_expired') {
            return Promise.resolve(
              new Response(
                JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been expired.' }),
                { status: 400, headers: { 'Content-Type': 'application/json' } }
              )
            );
          }
          if (mockOAuthMode === 'refresh_revoked') {
            return Promise.resolve(
              new Response(
                JSON.stringify({ error: 'unauthorized_client', error_description: 'Access was revoked by user.' }),
                { status: 403, headers: { 'Content-Type': 'application/json' } }
              )
            );
          }
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: `ya29.refreshed-access-${tokenRefreshCount}`,
                expires_in: 3600,
                token_type: 'Bearer'
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
      }

      if (url === 'https://www.googleapis.com/oauth2/v2/userinfo') {
        if (mockOAuthMode === 'wrong_account') {
          return Promise.resolve(
            new Response(
              JSON.stringify({ id: 'sub_wrong_1', email: 'intruder@gmail.com', verified_email: true }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
        if (mockOAuthMode === 'unverified_email') {
          return Promise.resolve(
            new Response(
              JSON.stringify({ id: 'sub_unverified', email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: false }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
        if (mockOAuthMode === 'different_sub') {
          return Promise.resolve(
            new Response(
              JSON.stringify({ id: 'sub_hijacked_999', email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: true }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({ id: 'sub_admin_255', email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: true }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }

      if (url === 'https://oauth2.googleapis.com/revoke') {
        const params = new URLSearchParams(String(init?.body || ''));
        revokedTokens.push(params.get('token') || '');
        return Promise.resolve(new Response('', { status: 200 }));
      }

      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        const parsed = JSON.parse(init?.body || '{}');
        const mime = decodeMimeRaw(parsed.raw);
        const toMatch = mime.match(/^To:\s*(.+)$/m);
        const subjMatch = mime.match(/^Subject:\s*(.+)$/m);
        sentGmailMessages.push({
          to: toMatch ? toMatch[1].trim().toLowerCase() : '',
          subject: subjMatch ? subjMatch[1].trim() : '',
          mime
        });
        return Promise.resolve(
          new Response(JSON.stringify({ id: `gmail_server_msg_${sentGmailMessages.length}` }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          })
        );
      }

      if (url === 'https://api.resend.com/domains') {
        return Promise.resolve(
          new Response(
            JSON.stringify({ data: [{ name: 'verified-secops.example', status: 'verified' }] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }

      if (url === 'https://api.resend.com/emails') {
        const body = JSON.parse(init?.body || '{}');
        const toArr = Array.isArray(body.to) ? body.to : [body.to];
        sentResendMessages.push({ to: String(toArr[0] || '').toLowerCase(), subject: String(body.subject || '') });
        return Promise.resolve(
          new Response(JSON.stringify({ id: `resend_msg_${sentResendMessages.length}` }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          })
        );
      }

      return originalFetch(input, init);
    }) as any;

    const createSessionJwtForUser = (username: string) => {
      const u = userRepository.findByUsername(username)!;
      const token = signJwt({
        sub: u.id,
        username: u.username,
        role: u.role,
        jti: `jti_${crypto.randomBytes(8).toString('hex')}`,
        expiresInSeconds: 3600
      });
      db.prepare(
        `INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked)
         VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)`
      ).bind(`sess_${crypto.randomBytes(6).toString('hex')}`, token, u.username, u.role).run();
      return { u, token };
    };

    const adminPassword = 'AdminPassword!2026';
    if (!userRepository.findByUsername('secops_admin')) {
      userRepository.create({
        username: 'secops_admin',
        password: adminPassword,
        role: 'Super Administrator',
        base_risk_score: 5,
        status: 'APPROVED'
      });
    } else {
      userRepository.updatePassword('secops_admin', adminPassword);
    }
    const devUser = userRepository.create({
      username: 'DevTester01',
      password: 'DevPassword!2026',
      role: 'Developer',
      base_risk_score: 30,
      status: 'APPROVED'
    });
    const { token: adminToken } = createSessionJwtForUser('secops_admin');
    const { token: devToken } = createSessionJwtForUser('DevTester01');

    // =========================================================================
    // TEST 1: Missing Client Secrets Fail-Closed & RBAC on Gmail OAuth Endpoints
    // =========================================================================
    const unconfiguredConnect = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const unconfiguredJson: any = await unconfiguredConnect.json();
    assert.strictEqual(unconfiguredConnect.status, 503);
    assert.strictEqual(unconfiguredJson.errorCode, 'GMAIL_OAUTH_CLIENT_UNCONFIGURED');

    for (const [method, endpoint] of [
      ['GET', '/api/system/email-config/gmail/status'],
      ['POST', '/api/system/email-config/gmail/connect'],
      ['POST', '/api/system/email-config/gmail/disconnect']
    ] as const) {
      const rbacRes = await originalFetch(`${baseUrl}${endpoint}`, {
        method,
        headers: { Authorization: `Bearer ${devToken}`, 'Content-Type': 'application/json' },
        ...(method === 'POST' ? { body: JSON.stringify({}) } : {})
      });
      assert.strictEqual(rbacRes.status, 403, `Non-admin must get 403 on ${method} ${endpoint}`);
    }
    console.log('✔ PASS 1: Fail-closed missing OAuth env (503) & Admin RBAC enforcement (403) verified');

    // =========================================================================
    // TEST 1B: Placeholder Client ID, Malformed Redirect URI & Unverified Refresh Token Guard
    // =========================================================================
    process.env.GMAIL_CLIENT_ID = 'serverless';
    process.env.GMAIL_CLIENT_SECRET = 'test-client-secret-value';
    process.env.GMAIL_REFRESH_TOKEN = '1//unverified-pre-callback-env-token';
    process.env.GMAIL_REDIRECT_URI = '12345';
    delete process.env.GOOGLE_OAUTH_REDIRECT_URI;
    process.env.EMAIL_FROM = ADMIN_DESIGNATED_GMAIL_SENDER;

    const placeholderProviderRes = await originalFetch(`${baseUrl}/api/auth/email/provider-status`);
    const placeholderProviderJson: any = await placeholderProviderRes.json();
    assert.strictEqual(placeholderProviderRes.status, 200);
    assert.strictEqual(placeholderProviderJson.providerStatus.gmailServerOAuthConfigured, false);
    assert.strictEqual(placeholderProviderJson.providerStatus.oauthClientId, null);
    assert.strictEqual(placeholderProviderJson.providerStatus.gmailSender.connectionState, 'NOT_CONFIGURED');
    assert.strictEqual(placeholderProviderJson.providerStatus.gmailSender.connected, false);
    assert.strictEqual(placeholderProviderJson.providerStatus.gmailSender.clientIdValidFormat, false);
    assert.strictEqual(placeholderProviderJson.providerStatus.gmailSender.emailFromMatchesDesignatedSender, true);
    assert.ok(placeholderProviderJson.providerStatus.gmailSender.callbackUrl.endsWith('/api/oauth/gmail/callback'));
    assert.notStrictEqual(placeholderProviderJson.providerStatus.gmailSender.callbackUrl, '12345');

    const invalidClientIdRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(invalidClientIdRes.status, 503);
    assert.strictEqual(((await invalidClientIdRes.json()) as any).errorCode, 'GMAIL_OAUTH_CLIENT_ID_INVALID');

    delete process.env.GMAIL_REFRESH_TOKEN;
    delete process.env.GMAIL_REDIRECT_URI;
    delete process.env.EMAIL_FROM;

    // =========================================================================
    // TEST 2: CSRF State Validation, Cancellation, Account Mismatch, & Encryption
    // =========================================================================
    process.env.GMAIL_CLIENT_ID = 'test-client-id.apps.googleusercontent.com';
    process.env.GMAIL_CLIENT_SECRET = 'test-client-secret-value';

    // Fail-closed: missing or non-32-byte encryption key must reject with 503
    delete process.env.GMAIL_TOKEN_ENCRYPTION_KEY;
    const missingKeyRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(missingKeyRes.status, 503);
    assert.strictEqual(((await missingKeyRes.json()) as any).errorCode, 'GMAIL_ENCRYPTION_KEY_MISSING');

    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = 'short-invalid-36-char-key-2026-test!';
    const badLenRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(badLenRes.status, 503);
    assert.strictEqual(((await badLenRes.json()) as any).errorCode, 'GMAIL_ENCRYPTION_KEY_INVALID_LENGTH');

    // Valid exact 32-byte AES-256-GCM key (64 hex characters)
    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    const connectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const connectJson: any = await connectRes.json();
    assert.strictEqual(connectRes.status, 200);
    assert.ok(connectJson.authorizationUrl.includes('accounts.google.com/o/oauth2/v2/auth'));
    assert.ok(connectJson.authorizationUrl.includes('access_type=offline'));
    assert.ok(connectJson.authorizationUrl.includes('prompt=consent'));
    assert.ok(connectJson.authorizationUrl.includes(encodeURIComponent('https://www.googleapis.com/auth/gmail.send')));
    assert.strictEqual(connectJson.gmailSender.connectionState, 'OAUTH_PENDING');

    const parsedAuthUrl = new URL(connectJson.authorizationUrl);
    const firstState = parsedAuthUrl.searchParams.get('state')!;
    const extractBindingCookie = (res: Response): string => {
      const setCookie = res.headers.get('set-cookie') || '';
      const m = setCookie.match(/gmail_oauth_binding=([^;]+)/);
      assert.ok(m && m[1], 'Connect endpoint must set HttpOnly gmail_oauth_binding cookie');
      return `gmail_oauth_binding=${m[1]}`;
    };
    const firstCookie = extractBindingCookie(connectRes);
    assert.ok(firstState && firstState.length >= 20);

    // A. Missing & Unknown state rejected
    const missingStateRes = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=abc`);
    assert.strictEqual(missingStateRes.status, 400);
    const badStateRes = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=abc&state=nonexistent_state_token_12345`);
    assert.strictEqual(badStateRes.status, 400);

    // B. Access denied cancellation consumes state & stores no creds
    const cancelRes = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callback?error=access_denied&error_description=User+cancelled&state=${encodeURIComponent(firstState)}`,
      { headers: { Cookie: firstCookie } }
    );
    assert.strictEqual(cancelRes.status, 400);
    const cancelHtml = await cancelRes.text();
    assert.ok(cancelHtml.includes('GMAIL_OAUTH_RESULT'));
    assert.strictEqual(db.prepare('SELECT * FROM gmail_sender_credentials').all().results.length, 0);

    // C. Replaying consumed state fails (409)
    const replayCancelRes = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callback?code=fake&state=${encodeURIComponent(firstState)}`,
      { headers: { Cookie: firstCookie } }
    );
    assert.strictEqual(replayCancelRes.status, 409);

    // D. Expired state rejected (410)
    const expConnectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const expCookie = extractBindingCookie(expConnectRes);
    const expState = new URL((await expConnectRes.json() as any).authorizationUrl).searchParams.get('state')!;
    db.prepare('UPDATE gmail_oauth_states SET expires_at = ? WHERE state = ?')
      .bind(new Date(Date.now() - 60_000).toISOString(), expState)
      .run();
    const expCbRes = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=ok&state=${encodeURIComponent(expState)}`, {
      headers: { Cookie: expCookie }
    });
    assert.strictEqual(expCbRes.status, 410);

    // E. Wrong Google account rejected (403) + revoked + zero DB storage
    mockOAuthMode = 'wrong_account';
    const mismatchConnect = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const mismatchCookie = extractBindingCookie(mismatchConnect);
    const mismatchState = new URL((await mismatchConnect.json() as any).authorizationUrl).searchParams.get('state')!;
    const mismatchCb = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=auth_code_wrong&state=${encodeURIComponent(mismatchState)}`, {
      headers: { Cookie: mismatchCookie }
    });
    assert.strictEqual(mismatchCb.status, 403);
    assert.strictEqual(revokedTokens.length, 1, 'Mismatch grant must trigger Google token revoke');
    assert.strictEqual(db.prepare('SELECT * FROM gmail_sender_credentials').all().results.length, 0);

    // F. Valid designated sender saidineshreddyp255@gmail.com succeeds & encrypts tokens at rest
    mockOAuthMode = 'valid_admin';
    const validConnect = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const validCookie = extractBindingCookie(validConnect);
    const validState = new URL((await validConnect.json() as any).authorizationUrl).searchParams.get('state')!;
    const validCb = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=auth_code_valid&state=${encodeURIComponent(validState)}`, {
      headers: { Cookie: validCookie }
    });
    assert.strictEqual(validCb.status, 200);
    const validHtml = await validCb.text();
    assert.ok(validHtml.includes('GMAIL_OAUTH_RESULT'));
    assert.ok(validHtml.includes(ADMIN_DESIGNATED_GMAIL_SENDER));

    const credRow = db.prepare("SELECT * FROM gmail_sender_credentials WHERE id = 'primary'").first<any>();
    assert.ok(credRow);
    assert.strictEqual(credRow.sender_email, ADMIN_DESIGNATED_GMAIL_SENDER);
    assert.strictEqual(credRow.connection_status, 'CONNECTED');
    assert.strictEqual(credRow.cipher_version, 'aes-256-gcm-v2');
    assert.ok(!credRow.encrypted_refresh_token.includes('1//0g-server-refresh-secret-token'), 'Refresh token must be AES-GCM encrypted');
    assert.ok(!credRow.encrypted_access_token.includes('ya29.server-access-initial'), 'Access token must be AES-GCM encrypted');
    assert.ok(!validHtml.includes("postMessage(result, '*')"), 'Callback popup must never use wildcard postMessage origin');

    // E2. Missing gmail.send scope rejected (403) + revoked
    mockOAuthMode = 'missing_scope';
    const noScopeConn = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const noScopeCookie = extractBindingCookie(noScopeConn);
    const noScopeState = new URL(((await noScopeConn.json()) as any).authorizationUrl).searchParams.get('state')!;
    const noScopeCb = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=auth_code_noscope&state=${encodeURIComponent(noScopeState)}`, {
      headers: { Cookie: noScopeCookie }
    });
    assert.strictEqual(noScopeCb.status, 403);
    assert.ok((await noScopeCb.text()).includes('GMAIL_SCOPE_NOT_GRANTED'));

    // E3. google_sub change rejected (403) + revoked
    mockOAuthMode = 'different_sub';
    const subConn = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const subCookie = extractBindingCookie(subConn);
    const subState = new URL(((await subConn.json()) as any).authorizationUrl).searchParams.get('state')!;
    const subCb = await originalFetch(`${baseUrl}/api/oauth/gmail/callback?code=auth_code_sub&state=${encodeURIComponent(subState)}`, {
      headers: { Cookie: subCookie }
    });
    assert.strictEqual(subCb.status, 403);
    assert.ok((await subCb.text()).includes('GMAIL_SUB_MISMATCH'));
    mockOAuthMode = 'valid_admin';

    // E4. Non-secops_admin Admin role cannot connect or disconnect Gmail sender
    const secAdminUser = userRepository.create({
      username: 'SecondarySecAdmin',
      password: 'SecAdminPassword!2026',
      role: 'Admin',
      base_risk_score: 10,
      status: 'APPROVED'
    });
    const { token: secAdminToken } = createSessionJwtForUser(secAdminUser.username);
    const secAdminConnectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${secAdminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(secAdminConnectRes.status, 403);
    assert.strictEqual(((await secAdminConnectRes.json()) as any).errorCode, 'ADMIN_DESIGNATED_PRINCIPAL_ONLY');

    // E5. AES-256-GCM tamper detection & non-destructive key rotation (k1 -> k2)
    const ringV1 = resolveGmailEncryptionKeyRing({
      GMAIL_TOKEN_ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      GMAIL_TOKEN_ENCRYPTION_KEY_ID: 'k1'
    });
    const cipherK1 = await encryptGmailSecret('refresh-token-secret-xyz', ringV1);
    const tamperedParts = cipherK1.split(':');
    tamperedParts[3] = tamperedParts[3].slice(0, -2) + (tamperedParts[3].endsWith('AA') ? 'BB' : 'AA');
    await assert.rejects(
      () => decryptGmailSecret(tamperedParts.join(':'), ringV1),
      (err: any) => err?.code === 'GMAIL_CIPHER_TAMPERED'
    );

    const ringV2 = resolveGmailEncryptionKeyRing({
      GMAIL_TOKEN_ENCRYPTION_KEY: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
      GMAIL_TOKEN_ENCRYPTION_KEY_ID: 'k2',
      GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS: 'k1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    });
    assert.strictEqual(await decryptGmailSecret(cipherK1, ringV2), 'refresh-token-secret-xyz');
    const rotatedRes = await rotateEncryptedGmailSecret(cipherK1, ringV2);
    assert.strictEqual(rotatedRes.rotated, true);
    assert.ok(rotatedRes.ciphertext.startsWith('v2:k2:'));
    assert.strictEqual(await decryptGmailSecret(rotatedRes.ciphertext, ringV2), 'refresh-token-secret-xyz');

    // Verify status endpoint NEVER leaks raw tokens
    const statusRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/status`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    const statusText = await statusRes.text();
    const statusJson = JSON.parse(statusText);
    assert.strictEqual(statusRes.status, 200);
    assert.strictEqual(statusJson.gmailSender.connected, true);
    assert.strictEqual(statusJson.gmailSender.connectionState, 'CONNECTED');
    assert.ok(!statusText.includes('1//0g-server-refresh-secret-token'));
    assert.ok(!statusText.includes('ya29.server-access-initial'));
    console.log('✔ PASS 2: CSRF state, cancel, expiry, scope/sub checks, tamper & key rotation, RBAC & AES-256-GCM passed');

    // =========================================================================
    // TEST 3: Provider Precedence (Server Gmail OAuth > Resend), Admin 10m Link,
    //         User OTP Isolation, Approval/Rejection Emails & Token Refresh
    // =========================================================================
    process.env.RESEND_API_KEY = 're_test_live_mock_key';
    process.env.EMAIL_FROM = 'security@verified-secops.example';

    // Admin direct 10m verification link uses Server Gmail OAuth even when Resend is configured
    const adminDirectRes = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER, currentPassword: adminPassword })
    });
    const adminDirectJson: any = await adminDirectRes.json();
    assert.strictEqual(adminDirectRes.status, 200);
    assert.strictEqual(adminDirectJson.verificationEmailSent, true);
    assert.strictEqual(adminDirectJson.provider, 'gmail_oauth2_server');
    assert.strictEqual(sentResendMessages.length, 0, 'Connected Server Gmail OAuth must take priority over Resend');
    assert.strictEqual(sentGmailMessages[sentGmailMessages.length - 1].to, ADMIN_DESIGNATED_GMAIL_SENDER);

    // User personal email request + ownership verify + admin approval notification
    const reqChangeRes = await originalFetch(`${baseUrl}/api/auth/email/change-request`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${devToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'devtester.personal@gmail.com' })
    });
    const reqChangeJson: any = await reqChangeRes.json();
    assert.strictEqual(reqChangeRes.status, 200);
    assert.strictEqual(reqChangeJson.verificationEmailSent, true);

    const ownershipEmail = sentGmailMessages[sentGmailMessages.length - 1];
    assert.strictEqual(ownershipEmail.to, 'devtester.personal@gmail.com');
    const tokMatch = ownershipEmail.mime.match(/verifyEmailToken=([^\s&]+)/);
    assert.ok(tokMatch && tokMatch[1]);

    const verifyOwnRes = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: decodeURIComponent(tokMatch[1]) })
    });
    assert.strictEqual(verifyOwnRes.status, 200);

    // Admin approves -> notification email must go solely to devtester.personal@gmail.com
    const approveRes = await originalFetch(`${baseUrl}/api/system/email-requests/${encodeURIComponent(reqChangeJson.request.id)}/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const approveJson: any = await approveRes.json();
    assert.strictEqual(approveRes.status, 200);
    assert.strictEqual(approveJson.notificationEmailSent, true);
    assert.strictEqual(sentGmailMessages[sentGmailMessages.length - 1].to, 'devtester.personal@gmail.com');

    // User login Email MFA OTP must be sent only to devtester.personal@gmail.com (never admin inbox)
    // Also force cached access token expiry to test automatic refresh_token rotation!
    db.prepare("UPDATE gmail_sender_credentials SET access_token_expires_at = ? WHERE id = 'primary'")
      .bind(new Date(Date.now() - 120_000).toISOString())
      .run();

    const devLoginRes = await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: devUser.username, password: 'DevPassword!2026' })
    });
    const devLoginJson: any = await devLoginRes.json();
    assert.strictEqual(devLoginRes.status, 200);
    assert.strictEqual(devLoginJson.mfaRequired, true);
    assert.strictEqual(devLoginJson.providerStatus.configuredProvider, 'gmail_oauth2_server');

    const sendOtpRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: devLoginJson.mfaSessionId,
        username: devUser.username,
        idempotencyKey: 'idem_gmail_oauth_refresh_1'
      })
    });
    const sendOtpJson: any = await sendOtpRes.json();
    assert.strictEqual(sendOtpRes.status, 200);
    assert.strictEqual(sendOtpJson.provider, 'gmail_oauth2_server');
    assert.strictEqual(sendOtpJson.deliveryStatus, 'SENT');
    assert.strictEqual(sendOtpJson.deliveryLifecycleState, 'PROVIDER_ACCEPTED');
    assert.strictEqual(tokenRefreshCount, 1, 'Expired access token must trigger automatic refresh_token grant');
    assert.strictEqual(sentGmailMessages[sentGmailMessages.length - 1].to, 'devtester.personal@gmail.com');

    // Check status reflects PROVIDER_ACCEPTED (not false DELIVERY_CONFIRMED)
    const afterSendStatus = await (
      await originalFetch(`${baseUrl}/api/system/email-config/gmail/status`, {
        headers: { Authorization: `Bearer ${adminToken}` }
      })
    ).json() as any;
    assert.strictEqual(afterSendStatus.gmailSender.lastDeliveryState, 'PROVIDER_ACCEPTED');
    assert.strictEqual(afterSendStatus.gmailSender.lastDeliveryLabel, 'Provider accepted');
    console.log('✔ PASS 3: Provider priority, token refresh, Admin 10m activation, approval email & recipient isolation passed');

    // =========================================================================
    // TEST 4: TOKEN_EXPIRED, ACCESS_REVOKED, Disconnect -> Resend Fallback -> 503
    // =========================================================================
    const startFreshDevChallenge = async () => {
      const r = await originalFetch(`${baseUrl}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: devUser.username, password: 'DevPassword!2026' })
      });
      const j: any = await r.json();
      assert.strictEqual(r.status, 200);
      assert.ok(j.mfaSessionId);
      return String(j.mfaSessionId);
    };

    mockOAuthMode = 'refresh_expired';
    db.prepare("UPDATE gmail_sender_credentials SET access_token_expires_at = ? WHERE id = 'primary'")
      .bind(new Date(Date.now() - 120_000).toISOString())
      .run();
    delete process.env.RESEND_API_KEY;
    delete process.env.EMAIL_FROM;

    const expiredChallengeId = await startFreshDevChallenge();
    const expiredSendRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: expiredChallengeId,
        username: devUser.username,
        idempotencyKey: 'idem_gmail_oauth_expired_2'
      })
    });
    assert.strictEqual(expiredSendRes.status, 401);
    const expiredStatus: any = await (
      await originalFetch(`${baseUrl}/api/system/email-config/gmail/status`, {
        headers: { Authorization: `Bearer ${adminToken}` }
      })
    ).json();
    assert.strictEqual(expiredStatus.gmailSender.connectionState, 'TOKEN_EXPIRED');
    assert.strictEqual(expiredStatus.gmailSender.connectionLabel, 'Token expired');

    // Disconnect wipes DB and resets to NOT_CONFIGURED
    const discRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/disconnect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const discJson: any = await discRes.json();
    assert.strictEqual(discRes.status, 200);
    assert.strictEqual(discJson.gmailSender.connectionState, 'NOT_CONFIGURED');
    assert.strictEqual(db.prepare('SELECT * FROM gmail_sender_credentials').all().results.length, 0);

    // With Gmail disconnected and no Resend, Email OTP fails closed with 503
    const noProvChallengeId = await startFreshDevChallenge();
    const noProviderRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: noProvChallengeId,
        username: devUser.username,
        idempotencyKey: 'idem_no_provider_3'
      })
    });
    assert.strictEqual(noProviderRes.status, 503);

    // With Resend restored and Gmail disconnected, Resend serves as fallback
    process.env.RESEND_API_KEY = 're_test_live_mock_key';
    process.env.EMAIL_FROM = 'security@verified-secops.example';
    const resendChallengeId = await startFreshDevChallenge();
    const resendFallbackRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: resendChallengeId,
        username: devUser.username,
        idempotencyKey: 'idem_resend_fallback_4'
      })
    });
    const resendFallbackJson: any = await resendFallbackRes.json();
    assert.strictEqual(resendFallbackRes.status, 200);
    assert.strictEqual(resendFallbackJson.provider, 'resend');
    assert.strictEqual(sentResendMessages[0].to, 'devtester.personal@gmail.com');
    console.log('✔ PASS 4: Token expiry, disconnect wipe, fail-closed 503 & Resend fallback verified');

    // =========================================================================
    // TEST 5: Express & Worker Multi-Segment /api/* JSON 404 + parseApiJsonSafe
    // =========================================================================
    const exp404 = await originalFetch(`${baseUrl}/api/unknown/nested/route/404`);
    assert.strictEqual(exp404.status, 404);
    assert.ok((exp404.headers.get('content-type') || '').includes('application/json'));
    const exp404Json: any = await exp404.json();
    assert.strictEqual(exp404Json.errorCode, 'API_ROUTE_NOT_FOUND');

    const htmlFallbackResp = new Response('<!doctype html><html><body>SPA</body></html>', {
      status: 200,
      headers: { 'Content-Type': 'text/html' }
    });
    const safeHtmlParsed = await parseApiJsonSafe(htmlFallbackResp);
    assert.strictEqual(safeHtmlParsed.ok, false);
    assert.strictEqual(safeHtmlParsed.isHtmlFallback, true);
    assert.ok(safeHtmlParsed.error?.includes('HTML'));
    console.log('✔ PASS 5: JSON 404 on unmatched /api/* routes & parseApiJsonSafe HTML guard verified');

    // =========================================================================
    // TEST 6: Cloudflare Worker OAuth Parity & JSON 404
    // =========================================================================
    const workerSqlite = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const workerD1 = createAsyncD1Adapter(workerSqlite);
    const workerEnv: any = {
      DB: workerD1,
      JWT_SECRET: CONFIG.JWT_SECRET,
      GMAIL_CLIENT_ID: 'worker-client-id.apps.googleusercontent.com',
      GMAIL_CLIENT_SECRET: 'worker-client-secret-value',
      GMAIL_TOKEN_ENCRYPTION_KEY: 'worker-aes-gcm-key-material-2026',
      APP_URL: 'https://worker-test.example'
    };

    const wHealthRes = await worker.fetch(new Request('https://worker-test.example/api/system/health'), workerEnv, {} as any);
    assert.strictEqual(wHealthRes.status, 200);
    const wUnauthRes = await worker.fetch(new Request('https://worker-test.example/api/system/email-config/gmail/status'), workerEnv, {} as any);
    assert.strictEqual(wUnauthRes.status, 401);
    const wAdminUser = workerSqlite.prepare("SELECT * FROM users WHERE username = 'secops_admin'").first<any>();
    assert.ok(wAdminUser);

    const wAdminJwt = signJwt({
      sub: wAdminUser.id,
      username: wAdminUser.username,
      role: wAdminUser.role,
      jti: 'w_jti_1',
      expiresInSeconds: 3600
    });
    workerSqlite
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind('w_sess_1', wAdminJwt, wAdminUser.username, wAdminUser.role)
      .run();

    // Worker /api/* unknown route returns JSON 404 API_ROUTE_NOT_FOUND (matching Express parity), while operational routes require auth (401)
    const w404Unauth = await worker.fetch(new Request('https://worker-test.example/api/does/not/exist'), workerEnv, {} as any);
    assert.strictEqual(w404Unauth.status, 404);
    assert.ok((w404Unauth.headers.get('content-type') || '').includes('application/json'));
    const w404UnauthJson: any = await w404Unauth.json();
    assert.strictEqual(w404UnauthJson.errorCode, 'API_ROUTE_NOT_FOUND');

    const wOpUnauth = await worker.fetch(new Request('https://worker-test.example/api/getDashboardMetrics', { method: 'POST', body: '{}' }), workerEnv, {} as any);
    assert.strictEqual(wOpUnauth.status, 401);
    assert.ok((wOpUnauth.headers.get('content-type') || '').includes('application/json'));

    const w404Sys = await worker.fetch(
      new Request('https://worker-test.example/api/system/does/not/exist', {
        headers: { Authorization: `Bearer ${wAdminJwt}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(w404Sys.status, 404);
    assert.ok((w404Sys.headers.get('content-type') || '').includes('application/json'));

    const w404OAuth = await worker.fetch(
      new Request('https://worker-test.example/api/oauth/unknown/callback'),
      workerEnv,
      {} as any
    );
    assert.strictEqual(w404OAuth.status, 404);
    assert.ok((w404OAuth.headers.get('content-type') || '').includes('application/json'));

    // Worker placeholder GMAIL_CLIENT_ID & unverified GMAIL_REFRESH_TOKEN must fail closed
    const badWorkerEnv = {
      ...workerEnv,
      GMAIL_CLIENT_ID: 'serverless',
      GMAIL_REFRESH_TOKEN: '1//unverified-token',
      GMAIL_REDIRECT_URI: '12345',
      EMAIL_FROM: ADMIN_DESIGNATED_GMAIL_SENDER
    };
    const wBadProvider = await worker.fetch(
      new Request('https://worker-test.example/api/auth/email/provider-status'),
      badWorkerEnv,
      {} as any
    );
    const wBadProviderJson: any = await wBadProvider.json();
    assert.strictEqual(wBadProvider.status, 200);
    assert.strictEqual(wBadProviderJson.providerStatus.gmailSender.connectionState, 'NOT_CONFIGURED');
    assert.strictEqual(wBadProviderJson.providerStatus.gmailSender.connected, false);
    assert.strictEqual(wBadProviderJson.providerStatus.gmailSender.clientIdValidFormat, false);
    assert.strictEqual(wBadProviderJson.providerStatus.gmailSender.emailFromMatchesDesignatedSender, true);
    assert.ok(wBadProviderJson.providerStatus.gmailSender.callbackUrl.endsWith('/api/oauth/gmail/callback'));
    const wInvalidClientRes = await worker.fetch(
      new Request('https://worker-test.example/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      badWorkerEnv,
      {} as any
    );
    assert.strictEqual(wInvalidClientRes.status, 503);
    assert.strictEqual(((await wInvalidClientRes.json()) as any).errorCode, 'GMAIL_OAUTH_CLIENT_ID_INVALID');

    // Worker OAuth Connect + Callback + Encrypted DB storage
    mockOAuthMode = 'valid_admin';
    const wConn = await worker.fetch(
      new Request('https://worker-test.example/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wConn.status, 200);
    const wConnJson: any = await wConn.json();
    const wState = new URL(wConnJson.authorizationUrl).searchParams.get('state')!;
    const wCookieMatch = (wConn.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/);
    assert.ok(wCookieMatch && wCookieMatch[1], 'Worker /connect must issue HttpOnly gmail_oauth_binding cookie');

    const wCb = await worker.fetch(
      new Request(`https://worker-test.example/api/oauth/gmail/callback?code=w_code&state=${encodeURIComponent(wState)}`, {
        headers: { Cookie: `gmail_oauth_binding=${wCookieMatch[1]}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wCb.status, 200);
    const wCred = workerSqlite.prepare("SELECT * FROM gmail_sender_credentials WHERE id = 'primary'").first<any>();
    assert.strictEqual(wCred.connection_status, 'CONNECTED');
    assert.strictEqual(wCred.sender_email, ADMIN_DESIGNATED_GMAIL_SENDER);
    assert.ok(!wCred.encrypted_refresh_token.includes('1//0g-server-refresh-secret-token'));

    // Worker SSE handshake parity check
    const wSseRes = await worker.fetch(
      new Request('https://worker-test.example/api/v1/realtime/stream'),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wSseRes.status, 200);
    assert.ok((wSseRes.headers.get('content-type') || '').includes('text/event-stream'));
    const wSseText = await wSseRes.text();
    assert.ok(wSseText.includes('"type":"CONNECTED"'), 'Worker SSE must emit CONNECTED event');
    assert.ok(wSseText.includes('id: '), 'Worker SSE must emit monotonic id line');

    // Worker Disconnect
    const wDisc = await worker.fetch(
      new Request('https://worker-test.example/api/system/email-config/gmail/disconnect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wAdminJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wDisc.status, 200);
    assert.strictEqual(workerSqlite.prepare('SELECT * FROM gmail_sender_credentials').all().results.length, 0);
    workerSqlite.close();
    console.log('✔ PASS 6: Cloudflare Worker OAuth connect/callback/encryption/disconnect, SSE & JSON 404 parity verified');

    // =========================================================================
    // TEST 7: AuditLogStream Filters, D3 Risk Distribution Chart, & AdminCommandCenter UI
    // =========================================================================
    const sampleUsers: any[] = [
      { id: 'u1', username: 'secops_admin', role: 'Admin', base_risk_score: 5, status: 'APPROVED' },
      { id: 'u2', username: 'LowRiskDev', role: 'Developer', base_risk_score: 18, status: 'APPROVED' },
      { id: 'u3', username: 'ModRiskUser', role: 'Developer', base_risk_score: 38, status: 'APPROVED' },
      { id: 'u4', username: 'HighRiskCluster1', role: 'Developer', base_risk_score: 88, status: 'APPROVED' },
      { id: 'u5', username: 'PendingIgnored', role: 'Developer', base_risk_score: 95, status: 'PENDING_APPROVAL' }
    ];
    const sampleLogs: any[] = [
      {
        id: 1,
        timestamp: '2026-11-30T10:00:00Z',
        username: 'secops_admin',
        requested_function: '/api/system/health',
        calculated_risk: 5,
        status: 'ALLOWED',
        reason: 'Nominal check',
        verification_latency_ms: 1.2
      },
      {
        id: 2,
        timestamp: '2026-11-30T10:01:00Z',
        username: 'HighRiskCluster1',
        requested_function: '/api/admin/nuke',
        calculated_risk: 92,
        status: 'BLOCKED',
        reason: 'Risk threshold exceeded',
        verification_latency_ms: 2.1
      }
    ];

    const riskSummary = computeActiveUserRiskBuckets(sampleUsers, sampleLogs, 75);
    assert.strictEqual(riskSummary.activeUsers.length, 4, 'Pending users must be excluded from active risk distribution');
    assert.strictEqual(riskSummary.buckets.find((b) => b.id === 'nominal')?.count, 2);
    assert.strictEqual(riskSummary.buckets.find((b) => b.id === 'moderate')?.count, 1);
    assert.strictEqual(riskSummary.buckets.find((b) => b.id === 'critical')?.count, 1);
    assert.strictEqual(riskSummary.buckets.find((b) => b.id === 'critical')?.members[0].username, 'HighRiskCluster1');

    const auditHtml = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(AuditLogStream, {
          logs: sampleLogs,
          onRefresh: () => undefined,
          isRefreshing: false
        })
      )
    );
    assert.ok(auditHtml.includes('data-testid="audit-filter-username"'), 'AuditLogStream must render username filter input');
    assert.ok(auditHtml.includes('data-testid="audit-filter-status-all"'), 'AuditLogStream must render ALL status button');
    assert.ok(auditHtml.includes('data-testid="audit-filter-status-allowed"'), 'AuditLogStream must render ALLOWED status button');
    assert.ok(auditHtml.includes('data-testid="audit-filter-status-blocked"'), 'AuditLogStream must render BLOCKED status button');

    const d3Html = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(UserRiskDistributionD3Chart, {
          users: sampleUsers,
          logs: sampleLogs,
          maxThreshold: 75
        })
      )
    );
    assert.ok(d3Html.includes('data-testid="d3-user-risk-distribution-card"'));
    assert.ok(d3Html.includes('data-testid="d3-user-risk-distribution-svg"'));
    assert.ok(d3Html.includes('d3-risk-bar'));
    assert.ok(d3Html.includes('HighRiskCluster1'));

    const adminHtml = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(AdminCommandCenter, {
          users: sampleUsers,
          logs: sampleLogs,
          rules: [],
          currentSession: {
            user: sampleUsers[0],
            token: adminToken,
            loginTime: '10:00:00',
            expiresInSeconds: 3600
          },
          onSwitchSession: async () => undefined,
          onUpdatePolicyConfig: async () => undefined,
          onResetDatabase: async () => undefined,
          onClearLogs: async () => undefined,
          onRefreshData: async () => undefined,
          onAddTerminalLog: () => undefined,
          onDirectInvoke: async () => undefined
        })
      )
    );
    assert.ok(adminHtml.includes('data-testid="server-gmail-oauth-panel"'));
    assert.ok(adminHtml.includes('data-testid="btn-connect-server-gmail-oauth"'));
    assert.ok(adminHtml.includes(RECOMMENDED_GMAIL_REDIRECT_URIS[0]));
    assert.ok(adminHtml.includes(RECOMMENDED_GMAIL_REDIRECT_URIS[1]));

    // Verify exponential backoff progression and active ±20% default jitter for useRealtimeMonitor SSE recovery
    assert.strictEqual(computeExponentialBackoffDelay(1, { jitterRatio: 0 }), 2500);
    assert.strictEqual(computeExponentialBackoffDelay(2, { jitterRatio: 0 }), 5000);
    assert.strictEqual(computeExponentialBackoffDelay(3, { jitterRatio: 0 }), 10000);
    assert.strictEqual(computeExponentialBackoffDelay(4, { jitterRatio: 0 }), 20000);
    assert.strictEqual(computeExponentialBackoffDelay(5, { jitterRatio: 0 }), 30000);
    assert.strictEqual(computeExponentialBackoffDelay(9, { jitterRatio: 0 }), 30000);
    const defaultAttempt1 = computeExponentialBackoffDelay(1);
    assert.ok(defaultAttempt1 >= 2000 && defaultAttempt1 <= 3000, `Default attempt 1 delay with ±20% jitter (${defaultAttempt1}ms) must stay in [2000, 3000]`);
    const defaultJitterLow = computeExponentialBackoffDelay(1, { randomFn: () => 0 });
    const defaultJitterHigh = computeExponentialBackoffDelay(1, { randomFn: () => 1 });
    assert.strictEqual(defaultJitterLow, 2000);
    assert.strictEqual(defaultJitterHigh, 3000);
    const jitterMin = computeExponentialBackoffDelay(2, { jitterRatio: 0.25, randomFn: () => 0 });
    const jitterMax = computeExponentialBackoffDelay(2, { jitterRatio: 0.25, randomFn: () => 1 });
    assert.strictEqual(jitterMin, 3750);
    assert.strictEqual(jitterMax, 6250);

    // Verify Reconnecting in X seconds countdown formatter and UI rendering across Header, SystemHealthDashboard, & ThreatHeatmap
    assert.strictEqual(formatReconnectCountdownLabel(4, 1), 'Reconnecting in 4 seconds');
    assert.strictEqual(formatReconnectCountdownLabel(1, 1), 'Reconnecting in 1 second');
    assert.strictEqual(formatReconnectCountdownLabel(5, 2), 'Reconnecting in 5 seconds (attempt 2)');
    assert.strictEqual(formatReconnectCountdownLabel(null, 1), null);

    const backoffSnapshot = {
      connectionStatus: 'POLLING_FALLBACK' as const,
      lastServerTime: '2026-12-01T10:00:00Z',
      streamEventsCount: 3,
      reconnectAttempts: 1,
      nextRetryDelayMs: 4000,
      nextRetryInSeconds: 4,
      isOnline: true,
      reconnectNow: () => undefined,
      isLive: false
    };
    const headerCountdownHtml = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(Header, {
          onReset: () => undefined,
          onClearLogs: () => undefined,
          isResetting: false,
          onOpenDbModal: () => undefined,
          onOpenCloudGuide: () => undefined,
          currentSession: null,
          onOpenAuthModal: () => undefined,
          activeTab: 'overview',
          onSelectTab: () => undefined,
          onOpenSidebar: () => undefined,
          connectionStatus: 'syncing',
          realtimeTelemetry: backoffSnapshot
        })
      )
    );
    assert.ok(headerCountdownHtml.includes('Reconnecting in 4 seconds'), 'Header must render backoff countdown');
    assert.ok(headerCountdownHtml.includes('data-testid="btn-header-reconnect-now"'), 'Header must render manual Retry Now control');

    const healthCountdownHtml = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(SystemHealthDashboard, {
          users: sampleUsers,
          logs: sampleLogs,
          policyConfig: {
            maxRiskThreshold: 75,
            enforceMarkovChain: true,
            adaptiveRateLimit: true,
            blockUnknownRoles: true
          } as any,
          realtimeTelemetry: backoffSnapshot
        })
      )
    );
    assert.ok(healthCountdownHtml.includes('Reconnecting in 4 seconds'), 'SystemHealthDashboard must render backoff countdown');
    assert.ok(healthCountdownHtml.includes('data-testid="btn-system-health-reconnect-now"'));

    const heatmapCountdownHtml = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(ThreatHeatmap, {
          logs: sampleLogs,
          maxThreshold: 75,
          realtimeTelemetry: backoffSnapshot
        })
      )
    );
    assert.ok(heatmapCountdownHtml.includes('Reconnecting in 4 seconds'), 'ThreatHeatmap must render backoff countdown');
    assert.ok(heatmapCountdownHtml.includes('data-testid="btn-heatmap-reconnect-now"'));

    console.log('✔ PASS 7: AuditLogStream filters, D3 Risk Distribution chart, AdminCommandCenter OAuth UI, SSE backoff & UI countdowns verified');

    console.log('\n🎉 ALL FREE GMAIL OAUTH, API JSON-404, AUDIT FILTER & D3 RISK CLUSTER TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    for (const [k, v] of Object.entries(envBackup)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    for (const p of [tmpExpressDbPath, tmpWorkerDbPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore cleanup errors
      }
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Test suite failed:', err);
  process.exit(1);
});
