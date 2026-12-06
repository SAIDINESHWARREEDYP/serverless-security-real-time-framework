import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const tmpExpressDbPath = `/tmp/test_email_gov_repair_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_email_gov_repair_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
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

async function runTests() {
  console.log('\n=== RUNNING FINAL EMAIL AUTHENTICATION GOVERNANCE & GMAIL OAUTH REPAIR REGRESSION SUITE ===\n');

  const envKeys = [
    'GMAIL_CLIENT_ID',
    'GMAIL_CLIENT_SECRET',
    'GMAIL_REDIRECT_URI',
    'GOOGLE_OAUTH_REDIRECT_URI',
    'GMAIL_REFRESH_TOKEN',
    'GMAIL_TOKEN_ENCRYPTION_KEY',
    'RESEND_API_KEY',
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
  const {
    ADMIN_DESIGNATED_GMAIL_SENDER,
    RECOMMENDED_GMAIL_REDIRECT_URIS,
    decryptGmailSecret,
    isGmailCallbackPathWithOptionalSuffix,
    normalizeExactGmailRedirectUri,
    redactSensitiveAuthText,
    resolveGmailEncryptionKeyRing,
    sanitizeOAuthAuthorizationCode,
    validateConfiguredGmailRedirectUri,
    validateFinalGmailCallbackUrl
  } = await import('../src/utils/gmailOAuthCrypto.ts');
  const { parseApiJsonSafe } = await import('../src/utils/safeApiJson.ts');
  const { ThemeProvider } = await import('../src/context/ThemeContext.tsx');
  const { AdminCommandCenter } = await import('../src/components/AdminCommandCenter.tsx');
  const { SystemHealthDashboard } = await import('../src/components/SystemHealthDashboard.tsx');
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

    let mockOAuthMode: 'valid_admin' | 'wrong_account' | 'missing_scope' = 'valid_admin';
    const sentGmailSubjects: string[] = [];
    const sentGmailRecipients: string[] = [];

    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;

      if (url === 'https://oauth2.googleapis.com/token') {
        const params = new URLSearchParams(String(init?.body || ''));
        const grantType = params.get('grant_type');
        if (grantType === 'authorization_code') {
          const scope =
            mockOAuthMode === 'missing_scope'
              ? 'https://www.googleapis.com/auth/userinfo.email'
              : 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email';
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: 'ya29.repair-access-secret-123',
                refresh_token: '1//0g-repair-refresh-secret-456',
                expires_in: 3600,
                scope,
                token_type: 'Bearer'
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
        if (grantType === 'refresh_token') {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: 'ya29.repair-refreshed-access-789',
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
              JSON.stringify({ id: 'sub_wrong_user', email: 'other.person@gmail.com', verified_email: true }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            )
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({ id: 'sub_admin_repair_255', email: ADMIN_DESIGNATED_GMAIL_SENDER, verified_email: true }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }

      if (url === 'https://oauth2.googleapis.com/revoke') {
        return Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }

      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        const body = JSON.parse(String(init?.body || '{}'));
        const mime = Buffer.from(String(body.raw || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
        const toMatch = mime.match(/^To:\s*(.+)$/im);
        const subjMatch = mime.match(/^Subject:\s*(.+)$/im);
        if (toMatch) sentGmailRecipients.push(toMatch[1].trim());
        if (subjMatch) sentGmailSubjects.push(subjMatch[1].trim());
        return Promise.resolve(
          new Response(
            JSON.stringify({ id: `gmail_repair_${Date.now()}`, threadId: 'thr_repair_1' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )
        );
      }

      return Promise.reject(new Error(`Unexpected outbound fetch during test: ${url}`));
    }) as typeof fetch;

    const adminUser = userRepository.findByUsername('secops_admin')!;
    assert.ok(adminUser, 'Seeded secops_admin user must exist');
    userRepository.updatePassword('secops_admin', 'AdminPassword!123');

    const adminToken = signJwt({
      sub: adminUser.id,
      username: adminUser.username,
      role: adminUser.role,
      jti: 'repair_admin_jti',
      expiresInSeconds: 3600
    });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)"
    )
      .bind('repair_admin_sess', adminToken, adminUser.username, adminUser.role)
      .run();

    // Seed an active regular developer with an approved personal email
    const devUser = userRepository.create({
      username: 'RepairDevUser01',
      role: 'Developer',
      password: 'RepairDevPass!2026',
      base_risk_score: 25,
      status: 'APPROVED'
    });
    assert.ok(devUser);
    db.prepare(
      `UPDATE users
       SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1, auth_email_approval_expires_at = datetime('now', '+21 days'), mfa_enabled = 1
       WHERE id = ?`
    )
      .bind('dev.personal.box@gmail.com', devUser.id)
      .run();

    // =========================================================================
    // 1. FAIL-CLOSED PROVIDER STATUS (NEVER MISREPORT 'resend' WHEN INCOMPLETE)
    // =========================================================================
    process.env.RESEND_API_KEY = 're_test_incomplete_key';
    delete process.env.EMAIL_FROM; // Missing EMAIL_FROM -> must NOT report provider: 'resend'

    const incompleteProvRes = await originalFetch(`${baseUrl}/api/auth/email/provider-status`);
    assert.strictEqual(incompleteProvRes.status, 200);
    const incompleteProvJson: any = await incompleteProvRes.json();
    assert.strictEqual(incompleteProvJson.providerStatus.configured, false);
    assert.notStrictEqual(incompleteProvJson.providerStatus.configuredProvider, 'resend');
    assert.strictEqual(incompleteProvJson.providerStatus.resendConfigured, true);
    assert.strictEqual(incompleteProvJson.providerStatus.emailFromConfigured, false);
    assert.strictEqual(incompleteProvJson.providerStatus.gmailSender.connected, false);
    assert.strictEqual(incompleteProvJson.providerStatus.gmailSender.connectionState, 'NOT_CONFIGURED');

    delete process.env.RESEND_API_KEY;
    console.log('✔ PASS 1: Unconfigured & incomplete Resend states fail closed without misreporting provider "resend"');

    // =========================================================================
    // 2. REDIRECT URI VALIDATION (ACCEPT DEV/PRE, REJECT CONCATENATED "Copy" / QUERY / HASH)
    // =========================================================================
    for (const allowedUri of RECOMMENDED_GMAIL_REDIRECT_URIS) {
      const okCheck = validateConfiguredGmailRedirectUri({ GOOGLE_OAUTH_REDIRECT_URI: allowedUri });
      assert.strictEqual(okCheck.valid, true, `Expected valid redirect URI: ${allowedUri}`);
      assert.strictEqual(okCheck.uri, allowedUri);
    }

    const badUris = [
      `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}Copy`,
      `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}/`,
      `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}?foo=1`,
      `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}#frag`,
      `https://user:pass@ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback`,
      `https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback extra`,
      `javascript:alert(1)`
    ];
    for (const bad of badUris) {
      const resCheck = validateConfiguredGmailRedirectUri({ GOOGLE_OAUTH_REDIRECT_URI: bad });
      assert.strictEqual(resCheck.valid, false, `Expected invalid redirect URI to fail closed: ${bad}`);
    }
    console.log('✔ PASS 2: Redirect URI validator accepts exact callback routes and rejects Copy/query/hash/userinfo corruption');

    // =========================================================================
    // 3. MALFORMED REDIRECT URI, BAD ENCRYPTION KEY & BAD CLIENT ID FAIL CLOSED
    // =========================================================================
    process.env.GMAIL_CLIENT_ID = 'valid-repair-client.apps.googleusercontent.com';
    process.env.GMAIL_CLIENT_SECRET = 'GOCSPX-super-secret-value-for-test';
    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = 'short-bad-key';
    process.env.EMAIL_FROM = ADMIN_DESIGNATED_GMAIL_SENDER;
    process.env.GOOGLE_OAUTH_REDIRECT_URI = `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}Copy`;

    const badKeyConnectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(badKeyConnectRes.status, 503);
    const badKeyJson: any = await badKeyConnectRes.json();
    assert.strictEqual(badKeyJson.errorCode, 'GMAIL_ENCRYPTION_KEY_INVALID_LENGTH');
    assert.ok(!JSON.stringify(badKeyJson).includes('short-bad-key'));
    assert.ok(!JSON.stringify(badKeyJson).includes('GOCSPX-super-secret-value-for-test'));

    // Fix key to valid 32-byte value, leave malformed Redirect URI -> must fail with GMAIL_REDIRECT_URI_INVALID
    process.env.GMAIL_TOKEN_ENCRYPTION_KEY = 'repair-exact-32-byte-aes-gcm-key';
    const badUriConnectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(badUriConnectRes.status, 503);
    const badUriJson: any = await badUriConnectRes.json();
    assert.strictEqual(badUriJson.errorCode, 'GMAIL_REDIRECT_URI_INVALID');

    // Callback must also fail closed with 400 GMAIL_REDIRECT_URI_INVALID when state is valid but server redirect URI is malformed
    process.env.GOOGLE_OAUTH_REDIRECT_URI = RECOMMENDED_GMAIL_REDIRECT_URIS[0];
    const tmpConnectRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const tmpConnectJson: any = await tmpConnectRes.json();
    const tmpState = new URL(tmpConnectJson.authorizationUrl).searchParams.get('state')!;
    const tmpCookie = `gmail_oauth_binding=${(tmpConnectRes.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1]}`;
    process.env.GOOGLE_OAUTH_REDIRECT_URI = `${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}Copy`;

    const badUriCbRes = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callback?code=abc&state=${encodeURIComponent(tmpState)}`,
      { headers: { Cookie: tmpCookie } }
    );
    assert.strictEqual(badUriCbRes.status, 400);
    const badUriCbText = await badUriCbRes.text();
    assert.ok(badUriCbText.includes('GMAIL_REDIRECT_URI_INVALID'));

    // Restore valid configured redirect URI
    process.env.GOOGLE_OAUTH_REDIRECT_URI = RECOMMENDED_GMAIL_REDIRECT_URIS[0];
    console.log('✔ PASS 3: Bad encryption key & malformed redirect URI fail closed without leaking secrets');

    // =========================================================================
    // 4. TRAILING SLASH NORMALIZATION, JSON 404 FOR UNMATCHED /api/* & HTML GUARD
    // =========================================================================
    const reqTrailingRes = await originalFetch(`${baseUrl}/api/system/email-requests/`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(reqTrailingRes.status, 200);
    const reqTrailingJson: any = await reqTrailingRes.json();
    assert.strictEqual(reqTrailingJson.success, true);

    const logsTrailingRes = await originalFetch(`${baseUrl}/api/system/email-delivery-logs/`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(logsTrailingRes.status, 200);

    const missingSysRes = await originalFetch(`${baseUrl}/api/system/nonexistent-endpoint`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(missingSysRes.status, 404);
    assert.ok((missingSysRes.headers.get('content-type') || '').includes('application/json'));
    const missingSysJson: any = await missingSysRes.json();
    assert.strictEqual(missingSysJson.errorCode, 'API_ROUTE_NOT_FOUND');

    const htmlFallback = await parseApiJsonSafe(
      new Response('<!doctype html><html><body>Vite SPA</body></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html' }
      })
    );
    assert.strictEqual(htmlFallback.ok, false);
    assert.strictEqual(htmlFallback.isHtmlFallback, true);
    assert.ok(htmlFallback.error?.includes('HTML'));
    console.log('✔ PASS 4: Trailing slashes normalized, unmatched /api/* returns JSON 404, and parseApiJsonSafe catches HTML HTTP 200');

    // =========================================================================
    // 5. REDACTION OF TOKENS/SECRETS/OTPS + SAFE DELIVERY LOG SERIALIZATION
    // =========================================================================
    const rawSecretMsg =
      'Bearer ya29.secret_tok_999 refresh 1//0g_secret_refresh resend re_abc123secret client GOCSPX-secret987 otp 482910';
    const scrubbed = redactSensitiveAuthText(rawSecretMsg);
    assert.ok(!scrubbed.includes('ya29.secret_tok_999'));
    assert.ok(!scrubbed.includes('1//0g_secret_refresh'));
    assert.ok(!scrubbed.includes('re_abc123secret'));
    assert.ok(!scrubbed.includes('GOCSPX-secret987'));
    assert.ok(!scrubbed.includes('482910'));

    db.prepare(
      `INSERT INTO email_delivery_records (id, user_id, username, recipient_email, purpose, provider, delivery_status, error_detail, created_at)
       VALUES (?, ?, ?, ?, 'LOGIN_OTP', 'gmail_oauth2_server', 'FAILED', ?, ?)`
    )
      .bind(`edl_rep_${Date.now()}`, devUser.id, devUser.username, 'dev.personal.box@gmail.com', rawSecretMsg, new Date().toISOString())
      .run();
    const deliveryApiRes = await originalFetch(`${baseUrl}/api/system/email-delivery-logs`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(deliveryApiRes.status, 200);
    const deliveryApiJson: any = await deliveryApiRes.json();
    assert.ok(Array.isArray(deliveryApiJson.records) && deliveryApiJson.records.length >= 1);
    const firstRec = deliveryApiJson.records[0];
    assert.strictEqual(firstRec.recipient_email, undefined, 'Raw recipient_email must not be serialized in HTTP delivery log response');
    assert.ok(firstRec.masked_email && firstRec.masked_email.includes('••••'));
    assert.ok(!firstRec.masked_email.includes('dev.personal.box'));
    assert.strictEqual(firstRec.masked_email, firstRec.recipient_masked);
    assert.ok(!String(firstRec.error_detail || '').includes('ya29.secret_tok_999'));
    assert.ok(!String(firstRec.error_detail || '').includes('482910'));
    console.log('✔ PASS 5: Sensitive tokens/OTPs redacted and delivery logs emit masked_email/recipient_masked without raw PII');

    // =========================================================================
    // 6. ADMIN RATE LIMITING (429 + AUDIT EVENT), FAIL-CLOSED UNCONFIGURED 503 & FULL OAUTH FLOW
    // =========================================================================
    // When no OAuth connection and no Resend exist, admin verification dispatches fail closed with 503 EMAIL_PROVIDER_UNCONFIGURED
    // Wait: let's trigger 3 failed attempts to hit rate limit on the 4th!
    for (let i = 1; i <= 3; i++) {
      const r = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
      });
      assert.strictEqual(r.status, 503, `Attempt ${i} should fail closed with 503 when no sender is connected`);
    }
    const rateLimitedRes = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
    });
    assert.strictEqual(rateLimitedRes.status, 429, '4th repeated admin email verification request within 60s must return 429');
    const rateLimitedJson: any = await rateLimitedRes.json();
    assert.strictEqual(rateLimitedJson.errorCode, 'ADMIN_VERIFICATION_RATE_LIMITED');
    assert.ok(typeof rateLimitedJson.retryAfterSeconds === 'number' && rateLimitedJson.retryAfterSeconds >= 1);

    const rateAuditRow = db
      .prepare("SELECT * FROM audit_events WHERE event_type = 'ADMIN_EMAIL_RATE_LIMITED' OR reason LIKE '%rate limit%' ORDER BY id DESC LIMIT 1")
      .first<any>();
    assert.ok(rateAuditRow, 'Rate-limited admin email request must emit an audit record');

    // Connect Gmail OAuth server sender with full callback + wrong-account/scope checks
    const connectInitRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(connectInitRes.status, 200);
    const connectInitJson: any = await connectInitRes.json();
    const stateParam = new URL(connectInitJson.authorizationUrl).searchParams.get('state')!;
    const setCookieHeader = connectInitRes.headers.get('set-cookie') || '';
    const bindingMatch = setCookieHeader.match(/gmail_oauth_binding=([^;]+)/);
    assert.ok(bindingMatch, 'gmail_oauth_binding cookie must be issued');
    const bindingCookie = `gmail_oauth_binding=${bindingMatch![1]}`;

    // Wrong account must fail closed
    mockOAuthMode = 'wrong_account';
    const wrongAcctCb = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callback?code=code_wrong&state=${encodeURIComponent(stateParam)}`,
      { headers: { Cookie: bindingCookie } }
    );
    assert.strictEqual(wrongAcctCb.status, 403);

    // Valid account connects cleanly and encrypts refresh token with AES-256-GCM
    const connect2Res = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const connect2Json: any = await connect2Res.json();
    const state2 = new URL(connect2Json.authorizationUrl).searchParams.get('state')!;
    const cookie2 = `gmail_oauth_binding=${(connect2Res.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1]}`;
    mockOAuthMode = 'valid_admin';
    const validCb = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callback?code=code_ok&state=${encodeURIComponent(state2)}`,
      { headers: { Cookie: cookie2 } }
    );
    assert.strictEqual(validCb.status, 200);

    const credRow = db.prepare('SELECT * FROM gmail_sender_credentials').first<any>();
    assert.ok(credRow && credRow.sender_email === ADMIN_DESIGNATED_GMAIL_SENDER);
    assert.ok(credRow.encrypted_refresh_token.startsWith('v2:'));
    const decryptedRefresh = await decryptGmailSecret(
      credRow.encrypted_refresh_token,
      resolveGmailEncryptionKeyRing(process.env)
    );
    assert.strictEqual(decryptedRefresh, '1//0g-repair-refresh-secret-456');

    // Ordinary user MFA OTP must be sent exclusively to user's personal email, never to secops_admin's designated email
    const loginRes = await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: devUser.username, password: 'RepairDevPass!2026' })
    });
    const loginJson: any = await loginRes.json();
    assert.strictEqual(loginJson.mfaRequired, true);

    const otpSendRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: loginJson.mfaSessionId,
        username: devUser.username,
        idempotencyKey: `idem_repair_otp_${Date.now()}`
      })
    });
    assert.strictEqual(otpSendRes.status, 200);
    assert.ok(sentGmailRecipients.includes('dev.personal.box@gmail.com'));
    assert.ok(!sentGmailRecipients.includes(ADMIN_DESIGNATED_GMAIL_SENDER));

    // Clear recent admin requests in DB and test direct-activate 10-minute link + single-use consumption + change invalidation
    db.prepare("DELETE FROM email_association_requests WHERE request_type = 'ADMIN_CONFIG'").run();
    const directRes = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER, currentPassword: 'AdminPassword!123' })
    });
    assert.strictEqual(directRes.status, 200);
    const directJson: any = await directRes.json();
    assert.strictEqual(directJson.expiresInSeconds, 600);

    // Confirm single-use token verification & reject second replay
    const changeReq = db
      .prepare("SELECT * FROM email_association_requests WHERE request_type = 'ADMIN_CONFIG' ORDER BY requested_at DESC LIMIT 1")
      .first<any>();
    const challengeRow = db
      .prepare('SELECT * FROM email_ownership_challenges WHERE request_id = ? ORDER BY created_at DESC LIMIT 1')
      .bind(changeReq.id)
      .first<any>();
    assert.ok(challengeRow && challengeRow.token_hash && challengeRow.token_hash.length === 64);

    const verifyTokenRaw = crypto.randomBytes(32).toString('base64url');
    const verifyHash = crypto.createHash('sha256').update(verifyTokenRaw).digest('hex');
    db.prepare('UPDATE email_ownership_challenges SET token_hash = ? WHERE id = ?').bind(verifyHash, challengeRow.id).run();
    const firstConsume = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership?token=${encodeURIComponent(verifyTokenRaw)}`);
    assert.strictEqual(firstConsume.status, 200);
    const secondConsume = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership?token=${encodeURIComponent(verifyTokenRaw)}`);
    assert.strictEqual(secondConsume.status, 409);

    // Changing designated email resets admin verified flag to unverified
    const changeAdminEmailRes = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alternate.secops@gmail.com' })
    });
    assert.strictEqual(changeAdminEmailRes.status, 200);
    const adminAfterChange = db.prepare("SELECT * FROM admin_email_config WHERE id = 'primary'").first<any>();
    assert.strictEqual(adminAfterChange.ownership_verified, 0);

    // Restore designated email for clean state
    await originalFetch(`${baseUrl}/api/system/email-config/gmail/disconnect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    console.log('✔ PASS 6: Rate limits, fail-closed unconfigured 503, AES-256-GCM OAuth flow, user OTP isolation & CAS single-use verification verified');

    // =========================================================================
    // 7. CLOUDFLARE WORKER PARITY (TRAILING SLASH, RATE LIMIT 429, MASKED LOGS, BAD REDIRECT URI)
    // =========================================================================
    const workerSqlite = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const workerEnv: any = {
      DB: createAsyncD1Adapter(workerSqlite),
      JWT_SECRET: CONFIG.JWT_SECRET,
      GMAIL_CLIENT_ID: 'worker-repair-client.apps.googleusercontent.com',
      GMAIL_CLIENT_SECRET: 'GOCSPX-worker-secret-value',
      GMAIL_TOKEN_ENCRYPTION_KEY: 'worker-exact-32-byte-aes-gcm-key',
      GOOGLE_OAUTH_REDIRECT_URI: `${RECOMMENDED_GMAIL_REDIRECT_URIS[1]}Copy`,
      EMAIL_FROM: ADMIN_DESIGNATED_GMAIL_SENDER,
      APP_URL: 'https://worker-repair.example'
    };
    const wAdmin = workerSqlite.prepare("SELECT * FROM users WHERE username = 'secops_admin'").first<any>();
    const wJwt = signJwt({ sub: wAdmin.id, username: wAdmin.username, role: wAdmin.role, jti: 'w_rep_1', expiresInSeconds: 3600 });
    workerSqlite
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind('w_rep_sess', wJwt, wAdmin.username, wAdmin.role)
      .run();

    // Bad redirect URI fails closed in Worker
    const wBadUriRes = await worker.fetch(
      new Request('https://worker-repair.example/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wJwt}`, 'Content-Type': 'application/json' },
        body: '{}'
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wBadUriRes.status, 503);
    const wBadUriJson: any = await wBadUriRes.json();
    assert.strictEqual(wBadUriJson.errorCode, 'GMAIL_REDIRECT_URI_INVALID');

    // Trailing slash works & unknown routes return JSON 404
    const wTrailReq = await worker.fetch(
      new Request('https://worker-repair.example/api/system/email-requests/', {
        headers: { Authorization: `Bearer ${wJwt}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wTrailReq.status, 200);

    const wMissingAuthRoute = await worker.fetch(
      new Request('https://worker-repair.example/api/auth/unknown-subroute', {
        headers: { Authorization: `Bearer ${wJwt}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wMissingAuthRoute.status, 404);
    assert.ok((wMissingAuthRoute.headers.get('content-type') || '').includes('application/json'));

    // Worker 429 rate limiting on /api/system/email-config/admin
    for (let i = 1; i <= 3; i++) {
      const r = await worker.fetch(
        new Request('https://worker-repair.example/api/system/email-config/admin', {
          method: 'POST',
          headers: { Authorization: `Bearer ${wJwt}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
        }),
        workerEnv,
        {} as any
      );
      assert.strictEqual(r.status, 503);
    }
    const wRateLimitRes = await worker.fetch(
      new Request('https://worker-repair.example/api/system/email-config/admin', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: ADMIN_DESIGNATED_GMAIL_SENDER })
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wRateLimitRes.status, 429);
    const wRateLimitJson: any = await wRateLimitRes.json();
    assert.strictEqual(wRateLimitJson.errorCode, 'ADMIN_VERIFICATION_RATE_LIMITED');

    // Worker delivery logs scrub raw recipient_email & secrets
    workerSqlite
      .prepare(
        `INSERT INTO email_delivery_records (id, user_id, username, recipient_email, purpose, provider, delivery_status, error_detail, created_at)
         VALUES ('wlog_1', ?, ?, 'secret.user@gmail.com', 'LOGIN_OTP', 'gmail_oauth2_server', 'FAILED', 'Bearer ya29.worker_leak 654321', ?)`
      )
      .bind(wAdmin.id, wAdmin.username, new Date().toISOString())
      .run();
    const wLogsRes = await worker.fetch(
      new Request('https://worker-repair.example/api/system/email-delivery-logs', {
        headers: { Authorization: `Bearer ${wJwt}` }
      }),
      workerEnv,
      {} as any
    );
    assert.strictEqual(wLogsRes.status, 200);
    const wLogsJson: any = await wLogsRes.json();
    assert.strictEqual(wLogsJson.records[0].recipient_email, undefined);
    assert.ok(wLogsJson.records[0].masked_email.includes('••••'));
    assert.ok(!wLogsJson.records[0].masked_email.includes('secret.user'));
    assert.strictEqual(wLogsJson.records[0].masked_email, wLogsJson.records[0].recipient_masked);
    assert.ok(!String(wLogsJson.records[0].error_detail || '').includes('ya29.worker_leak'));
    assert.ok(!String(wLogsJson.records[0].error_detail || '').includes('654321'));

    workerSqlite.close();
    console.log('✔ PASS 7: Worker parity verified (trailing slash, JSON 404, 503 bad redirect URI, 429 rate limit, sanitized delivery logs)');

    // =========================================================================
    // 8. UI COMPONENT MARKUP INVARIANTS (PROVIDER BADGE, CLEAN COPY CODE ELEMENT, SYSTEM HEALTH DISCONNECTED)
    // =========================================================================
    const adminMarkup = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(AdminCommandCenter, {
          users: [
            {
              id: adminUser.id,
              username: adminUser.username,
              role: 'Admin',
              base_risk_score: 5,
              status: 'APPROVED'
            } as any
          ],
          logs: [],
          rules: [],
          currentSession: {
            user: { id: adminUser.id, username: adminUser.username, role: 'Admin', base_risk_score: 5, status: 'APPROVED' } as any,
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
    assert.ok(adminMarkup.includes('data-testid="admin-email-provider-badge"'));
    assert.ok(adminMarkup.includes('Provider: Not configured'), 'Unconfigured provider badge must display Provider: Not configured');
    assert.ok(!adminMarkup.includes('Provider: resend'), 'Unconfigured state must never render Provider: resend');

    // Ensure <code data-testid="gmail-redirect-uri-text"> contains pure URI with zero "Copy" concatenation
    const codeMatches = [...adminMarkup.matchAll(/<code[^>]*data-testid="gmail-redirect-uri-text"[^>]*>([^<]+)<\/code>/g)];
    assert.strictEqual(codeMatches.length, 2, 'Must render both dev and pre callback URIs in isolated <code> elements');
    for (const m of codeMatches) {
      assert.ok(m[1].endsWith('/api/oauth/gmail/callback'), `URI code element must end cleanly with /callback, got ${m[1]}`);
      assert.ok(!m[1].includes('Copy'), `URI code element must not contain button text Copy, got ${m[1]}`);
    }

    const healthMarkup = renderToStaticMarkup(
      React.createElement(
        ThemeProvider,
        null,
        React.createElement(SystemHealthDashboard, {
          users: [],
          logs: [],
          policyConfig: {
            maxRiskThreshold: 75,
            enforceMarkovChain: true,
            adaptiveRateLimit: true,
            blockUnknownRoles: true
          } as any
        })
      )
    );
    assert.ok(healthMarkup.includes('Gmail Integration'));
    assert.ok(healthMarkup.includes('DISCONNECTED'), 'SystemHealthDashboard must fail closed to DISCONNECTED initially');
    console.log('✔ PASS 8: UI invariants verified (Provider: Not configured, clean URI copy element, SystemHealthDashboard DISCONNECTED)');

    // =========================================================================
    // 9. EXACT COPY URL NORMALIZATION, CALLBACK SUFFIX & CODE TRIMMING, STRICT JSON API GUARD
    // =========================================================================
    assert.strictEqual(
      normalizeExactGmailRedirectUri(`${RECOMMENDED_GMAIL_REDIRECT_URIS[0]}Copy`),
      RECOMMENDED_GMAIL_REDIRECT_URIS[0]
    );
    assert.strictEqual(
      normalizeExactGmailRedirectUri(`  ${RECOMMENDED_GMAIL_REDIRECT_URIS[1]}/Copied  `),
      RECOMMENDED_GMAIL_REDIRECT_URIS[1]
    );
    assert.strictEqual(normalizeExactGmailRedirectUri('https://example.com/wrong/path'), null);
    assert.strictEqual(isGmailCallbackPathWithOptionalSuffix('/api/oauth/gmail/callbackCopy'), true);
    assert.strictEqual(isGmailCallbackPathWithOptionalSuffix('/api/oauth/gmail/callback%20Copy/'), true);
    assert.strictEqual(isGmailCallbackPathWithOptionalSuffix('/api/oauth/other'), false);
    assert.strictEqual(validateFinalGmailCallbackUrl(RECOMMENDED_GMAIL_REDIRECT_URIS[0]).valid, true);
    assert.strictEqual(sanitizeOAuthAuthorizationCode('  4/0A_valid_auth_code Copy \n').code, '4/0A_valid_auth_code');
    assert.strictEqual(sanitizeOAuthAuthorizationCode('4/0A invalid space').valid, false);

    // Express & Worker accept inadvertent /callbackCopy + whitespace-padded code with valid state & cookie
    process.env.GOOGLE_OAUTH_REDIRECT_URI = RECOMMENDED_GMAIL_REDIRECT_URIS[0];
    const connectCopyRes = await originalFetch(`${baseUrl}/api/system/email-config/gmail/connect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.strictEqual(connectCopyRes.status, 200);
    const connectCopyJson: any = await connectCopyRes.json();
    const stateCopy = new URL(connectCopyJson.authorizationUrl).searchParams.get('state')!;
    const cookieCopy = `gmail_oauth_binding=${(connectCopyRes.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1]}`;
    mockOAuthMode = 'valid_admin';
    const cbSuffixRes = await originalFetch(
      `${baseUrl}/api/oauth/gmail/callbackCopy?code=${encodeURIComponent('  4/0A_trimmed_code Copy ')}&state=${encodeURIComponent(stateCopy)}`,
      { headers: { Cookie: cookieCopy } }
    );
    assert.strictEqual(cbSuffixRes.status, 200);
    await originalFetch(`${baseUrl}/api/system/email-config/gmail/disconnect`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });

    // Invalid status filter & /api/system/email-requests strict JSON headers on Express + Worker
    const badStatusExpress = await originalFetch(`${baseUrl}/api/system/email-requests?status=BOGUS`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(badStatusExpress.status, 400);
    assert.ok((badStatusExpress.headers.get('content-type') || '').includes('application/json'));

    const validQueueExpress = await originalFetch(`${baseUrl}/api/system/email-requests?status=ALL`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.strictEqual(validQueueExpress.status, 200);
    assert.ok((validQueueExpress.headers.get('content-type') || '').includes('application/json'));
    const validQueueJson: any = await validQueueExpress.json();
    assert.strictEqual(validQueueJson.success, true);
    assert.ok(Array.isArray(validQueueJson.requests));

    // Worker /api/oauth/gmail/callbackCopy + invalid queue filter JSON check
    const workerSqlite2 = new PersistentSecurityDatabase(tmpWorkerDbPath + '_cb');
    const workerEnv2: any = {
      DB: createAsyncD1Adapter(workerSqlite2),
      JWT_SECRET: CONFIG.JWT_SECRET,
      GMAIL_CLIENT_ID: 'worker-repair-client.apps.googleusercontent.com',
      GMAIL_CLIENT_SECRET: 'GOCSPX-worker-secret-value',
      GMAIL_TOKEN_ENCRYPTION_KEY: 'worker-exact-32-byte-aes-gcm-key',
      GOOGLE_OAUTH_REDIRECT_URI: RECOMMENDED_GMAIL_REDIRECT_URIS[1],
      EMAIL_FROM: ADMIN_DESIGNATED_GMAIL_SENDER,
      APP_URL: 'https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app'
    };
    const wAdmin2 = workerSqlite2.prepare("SELECT * FROM users WHERE username = 'secops_admin'").first<any>();
    const wJwt2 = signJwt({ sub: wAdmin2.id, username: wAdmin2.username, role: wAdmin2.role, jti: 'w_rep_2', expiresInSeconds: 3600 });
    workerSqlite2
      .prepare("INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)")
      .bind('w_rep_sess2', wJwt2, wAdmin2.username, wAdmin2.role)
      .run();

    const wConn2 = await worker.fetch(
      new Request('https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${wJwt2}`, 'Content-Type': 'application/json' },
        body: '{}'
      }),
      workerEnv2,
      {} as any
    );
    const wConn2Json: any = await wConn2.json();
    const wState2 = new URL(wConn2Json.authorizationUrl).searchParams.get('state')!;
    const wCookie2 = `gmail_oauth_binding=${(wConn2.headers.get('set-cookie') || '').match(/gmail_oauth_binding=([^;]+)/)![1]}`;
    const wCbSuffix = await worker.fetch(
      new Request(
        `https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callbackCopy?code=${encodeURIComponent('  4/0A_w_trimmed ')}&state=${encodeURIComponent(wState2)}`,
        { headers: { Cookie: wCookie2 } }
      ),
      workerEnv2,
      {} as any
    );
    assert.strictEqual(wCbSuffix.status, 200);

    const wBadQueue = await worker.fetch(
      new Request('https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/system/email-requests?status=INVALID', {
        headers: { Authorization: `Bearer ${wJwt2}` }
      }),
      workerEnv2,
      {} as any
    );
    assert.strictEqual(wBadQueue.status, 400);
    assert.ok((wBadQueue.headers.get('content-type') || '').includes('application/json'));
    workerSqlite2.close();
    try { fs.unlinkSync(tmpWorkerDbPath + '_cb'); } catch {}

    // Non-OPS Developer scoped security alerts verification
    const devJwt = signJwt({ sub: devUser.id, username: devUser.username, role: devUser.role, jti: 'dev_alert_jti', expiresInSeconds: 3600 });
    db.prepare(
      "INSERT INTO active_sessions (id, token, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, datetime('now'), datetime('now', '+1 hour'), 0)"
    ).bind('dev_alert_sess', devJwt, devUser.username, devUser.role).run();
    const devAlertsRes = await originalFetch(`${baseUrl}/api/v1/security/alerts`, {
      headers: { Authorization: `Bearer ${devJwt}` }
    });
    assert.strictEqual(devAlertsRes.status, 200);
    const devAlertsJson: any = await devAlertsRes.json();
    assert.strictEqual(devAlertsJson.scopedToCaller, true);
    assert.ok(
      (devAlertsJson.alerts || []).every((a: any) => String(a.username || '').toLowerCase() === devUser.username.toLowerCase()),
      'Non-OPS alerts query must only return caller-owned alerts'
    );
    console.log('✔ PASS 9: Exact copy normalization, callback suffix & code trimming, strict JSON /api/* responses, and non-OPS alert scoping verified');

    console.log('\n🎉 ALL EMAIL GOVERNANCE & GMAIL OAUTH REPAIR TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    for (const k of envKeys) {
      if (envBackup[k] === undefined) delete process.env[k];
      else process.env[k] = envBackup[k];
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
