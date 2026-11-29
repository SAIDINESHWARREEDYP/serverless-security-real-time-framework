import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpExpressDbPath = `/tmp/test_email_gov_express_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
const tmpWorkerDbPath = `/tmp/test_email_gov_worker_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`;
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

function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

function decodeMimeRaw(rawB64Url: string): string {
  const b64 = String(rawB64Url || '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(b64, 'base64').toString('utf8');
}

async function runTests() {
  console.log('\n=== RUNNING ADMIN-CONTROLLED INDIVIDUAL EMAIL MFA & GOVERNANCE TEST SUITE ===\n');

  const expressMod = await import('express');
  const express = expressMod.default;
  const { db, PersistentSecurityDatabase } = await import('../server/db.ts');
  const { requestIdMiddleware } = await import('../server/middleware/requestId.ts');
  const { errorHandlerMiddleware } = await import('../server/middleware/errorHandler.ts');
  const { default: rootRouter } = await import('../server/routes/index.ts');
  const { userRepository } = await import('../server/repositories/user.repository.ts');
  const { policyRepository } = await import('../server/repositories/policy.repository.ts');
  const { hashPassword, signJwt } = await import('../server/utils/crypto.ts');
  const { generateTotpToken, verifyTotpToken } = await import('../src/utils/mfa.ts');
  const { ADMIN_DESIGNATED_EMAIL } = await import('../server/services/emailDelivery.service.ts');
  const worker = (await import('../src/worker.ts')).default;

  const originalFetch = globalThis.fetch;
  let server: http.Server | null = null;

  try {
    // Allow new registrations to login directly for MFA testing while keeping admin email approval gate strict
    policyRepository.updatePolicy({ requireAdminApprovalForNewLogins: false });

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(requestIdMiddleware);
    app.use('/api', rootRouter);
    app.use(errorHandlerMiddleware);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    // Track captured emails instead of real network calls
    const sentEmails: Array<{ to: string; mime: string }> = [];
    let mockGmailShouldFail = false;

    globalThis.fetch = ((input: any, init?: any) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
        if (mockGmailShouldFail) {
          return Promise.resolve(
            new Response(JSON.stringify({ error: { code: 401, message: 'Invalid Credentials' } }), { status: 401 })
          );
        }
        const parsed = JSON.parse(init?.body || '{}');
        const mime = decodeMimeRaw(parsed.raw);
        const toMatch = mime.match(/^To:\s*(.+)$/m);
        const toAddr = toMatch ? toMatch[1].trim().toLowerCase() : '';
        sentEmails.push({ to: toAddr, mime });
        return Promise.resolve(new Response(JSON.stringify({ id: `gmail_msg_${sentEmails.length}` }), { status: 200 }));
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

    // Seed primary secops_admin + secondary admin for dual-control tests + ordinary developer
    const adminPwd = 'AdminStrong!2026';
    if (!userRepository.findByUsername('secops_admin')) {
      userRepository.create({
        username: 'secops_admin',
        password: adminPwd,
        role: 'Super Administrator',
        base_risk_score: 5,
        status: 'APPROVED'
      });
    }
    const { u: adminUser, token: adminToken } = createSessionJwtForUser('secops_admin');

    const alicePwd = 'AliceStrong!2026';
    const bobPwd = 'BobStrong!2026';

    // =========================================================================
    // TEST 1: Admin Designated Email Exclusivity, Ownership Verification & RBAC
    // =========================================================================
    const cfgRes = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    const cfgJson: any = await cfgRes.json();
    assert.strictEqual(cfgRes.status, 200);
    assert.strictEqual(cfgJson.config.configuredEmail, ADMIN_DESIGNATED_EMAIL);
    assert.strictEqual(cfgJson.config.ownershipVerified, false, 'Admin email must NOT be active until verified');

    // Verify ordinary registration attempting to claim admin designated email is rejected (403)
    const claimAdminEmailRes = await originalFetch(`${baseUrl}/api/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'AttackerClaim',
        password: alicePwd,
        authEmail: ADMIN_DESIGNATED_EMAIL
      })
    });
    assert.strictEqual(claimAdminEmailRes.status, 403, 'Ordinary users must NOT claim saidineshreddyp255@gmail.com');

    // Verify Admin triggers ownership verification and completes it
    const adminVerifySendRes = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
        'X-Gmail-Access-Token': 'ya29.admin-sender-token'
      },
      body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL })
    });
    const adminVerifySendJson: any = await adminVerifySendRes.json();
    assert.strictEqual(adminVerifySendRes.status, 200);
    assert.strictEqual(adminVerifySendJson.verificationEmailSent, true);

    const adminEmailSent = sentEmails[sentEmails.length - 1];
    assert.strictEqual(adminEmailSent.to, ADMIN_DESIGNATED_EMAIL);
    const adminTokMatch = adminEmailSent.mime.match(/verifyEmailToken=([^\s&]+)/);
    assert.ok(adminTokMatch && adminTokMatch[1], 'Verification link token must be present in dispatched email');
    const adminRawToken = decodeURIComponent(adminTokMatch[1]);

    // Check DB only stores hash, NOT raw token
    const storedChallenge = db.prepare('SELECT token_hash FROM email_ownership_challenges ORDER BY created_at DESC LIMIT 1').first<any>();
    assert.strictEqual(storedChallenge.token_hash, sha256Hex(adminRawToken));
    assert.ok(!JSON.stringify(storedChallenge).includes(adminRawToken), 'Raw token must never be persisted');

    const adminVerifyComplete = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: adminRawToken })
    });
    const adminVerifyJson: any = await adminVerifyComplete.json();
    assert.strictEqual(adminVerifyComplete.status, 200);
    assert.strictEqual(adminVerifyJson.requestType, 'ADMIN_CONFIG');

    // Replay verification link must fail (409)
    const adminVerifyReplay = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: adminRawToken })
    });
    assert.strictEqual(adminVerifyReplay.status, 409, 'Verification link must be strictly single-use');
    console.log('✔ PASS 1: Admin designated email exclusivity, ownership token hash & single-use verification passed');

    // =========================================================================
    // TEST 2: Optional Registration Email + Two-Gate Verification & Admin Approval
    // =========================================================================
    // A. Register WITHOUT optional authEmail -> emailMfaAvailable must stay false
    const noEmailReg = await (await originalFetch(`${baseUrl}/api/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'NoEmailUser', password: bobPwd })
    })).json();
    assert.strictEqual(noEmailReg.success, true);

    const noEmailLogin = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'NoEmailUser', password: bobPwd })
    })).json();
    assert.strictEqual(noEmailLogin.emailMfaAvailable, false);
    assert.ok(!noEmailLogin.methods.includes('email_otp'));
    assert.strictEqual(noEmailLogin.emailMasked, null);

    // Non-admin RBAC blocked from /api/system/email-config/admin and /api/system/email-requests
    const { token: bobToken } = createSessionJwtForUser('NoEmailUser');
    const nonAdminCfgRes = await originalFetch(`${baseUrl}/api/system/email-config/admin`, {
      headers: { Authorization: `Bearer ${bobToken}` }
    });
    assert.strictEqual(nonAdminCfgRes.status, 403, 'Non-admin cannot access admin email config');

    // B. Register WITH optional authEmail -> pending, unverified & unapproved
    const aliceEmail = `alice_${Date.now()}@example.com`;
    const aliceReg: any = await (await originalFetch(`${baseUrl}/api/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Gmail-Access-Token': 'ya29.reg-sender-token'
      },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd, authEmail: aliceEmail })
    })).json();
    assert.strictEqual(aliceReg.success, true);
    assert.strictEqual(aliceReg.emailAssociation.requested, true);
    assert.strictEqual(aliceReg.emailAssociation.approvalStatus, 'PENDING');
    assert.strictEqual(aliceReg.emailAssociation.verificationEmailSent, true);

    // Duplicate email claim must fail (409)
    const dupRegRes = await originalFetch(`${baseUrl}/api/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'DupUserCheck', password: alicePwd, authEmail: aliceEmail.toUpperCase() })
    });
    assert.strictEqual(dupRegRes.status, 409, 'Duplicate pending email must be rejected');

    // Retrieve Alice's request ID
    const reqListJson: any = await (await originalFetch(`${baseUrl}/api/system/email-requests?status=PENDING`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    })).json();
    const aliceReq = reqListJson.requests.find((r: any) => r.username === 'AliceDev');
    assert.ok(aliceReq, 'Pending request for AliceDev must exist');

    // Admin CANNOT approve before ownership verification (400)
    const approveBeforeVerifyRes = await originalFetch(`${baseUrl}/api/system/email-requests/${aliceReq.id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({})
    });
    assert.strictEqual(approveBeforeVerifyRes.status, 400, 'Cannot approve unverified email association request');

    // Verify expired ownership token fails (410) and invalid fails (404)
    const invalidVerifyRes = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'nonexistent_token_1234567890' })
    });
    assert.strictEqual(invalidVerifyRes.status, 404);

    // Verify Alice's ownership link -> still requires Admin approval before Email MFA works!
    const aliceEmailMsg = sentEmails.find((m) => m.to === aliceEmail)!;
    assert.ok(aliceEmailMsg, 'Verification email must have been dispatched to Alice');
    const aliceRawToken = decodeURIComponent(aliceEmailMsg.mime.match(/verifyEmailToken=([^\s&]+)/)![1]);

    const aliceVerifyOut: any = await (await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: aliceRawToken })
    })).json();
    assert.strictEqual(aliceVerifyOut.success, true);
    assert.strictEqual(aliceVerifyOut.requiresAdminApproval, true);

    // Alice logs in BEFORE Admin approval -> Email MFA STILL unavailable!
    const aliceLoginPreApprove: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();
    assert.strictEqual(aliceLoginPreApprove.emailMfaAvailable, false);
    const sendPreApproveRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.test_sender_token_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLoginPreApprove.mfaChallengeId, username: 'AliceDev' })
    });
    assert.strictEqual(sendPreApproveRes.status, 403, 'Cannot send Email OTP prior to admin approval');

    // Self-approval test: if an admin submits their own email change, approving own request is blocked (403)
    const adminChangeReqRes: any = await (await originalFetch(`${baseUrl}/api/auth/email/change-request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
        'X-Gmail-Access-Token': 'ya29.test_sender_token_value'
      },
      body: JSON.stringify({ email: `admin_alt_${Date.now()}@example.com` })
    })).json();
    assert.strictEqual(adminChangeReqRes.success, true);
    const selfApproveRes = await originalFetch(`${baseUrl}/api/system/email-requests/${adminChangeReqRes.request.id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({})
    });
    assert.strictEqual(selfApproveRes.status, 403, 'Admin self-approval must be blocked with HTTP 403');
    // Reject that admin change request cleanly so admin email remains saidineshreddyp255@gmail.com
    const selfRejectRes = await originalFetch(`${baseUrl}/api/system/email-requests/${adminChangeReqRes.request.id}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ reason: 'Preserve designated admin email' })
    });
    assert.strictEqual(selfRejectRes.status, 200);
    assert.strictEqual(userRepository.findById(adminUser.id)!.auth_email, ADMIN_DESIGNATED_EMAIL);

    // Admin approves Alice's verified request
    const approveAliceRes = await originalFetch(`${baseUrl}/api/system/email-requests/${aliceReq.id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({})
    });
    assert.strictEqual(approveAliceRes.status, 200);

    // Re-approving an already approved request fails (409)
    const reApproveRes = await originalFetch(`${baseUrl}/api/system/email-requests/${aliceReq.id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({})
    });
    assert.strictEqual(reApproveRes.status, 409);
    console.log('✔ PASS 2: Optional email + two-gate verification/approval, duplicate block & self-approval block passed');

    // =========================================================================
    // TEST 3: Individual Login Email OTP Dispatch, Fail-Closed Provider, Cooldown, Single-Use Verify & Email Change Invalidation
    // =========================================================================
    const aliceLogin: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();
    assert.strictEqual(aliceLogin.emailMfaAvailable, true);
    assert.ok(aliceLogin.methods.includes('email_otp'));
    assert.ok(!String(aliceLogin.emailMasked).includes('saidineshreddyp255'));

    // Fail-closed when no provider token or env configured
    const noProviderSend = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_fail1' })
    });
    assert.strictEqual(noProviderSend.status, 503, 'Unconfigured provider must fail closed (503)');

    // Fail-closed when upstream Gmail rejects token (401)
    mockGmailShouldFail = true;
    const upstreamFailSend = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.invalid_token_sentinel_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_fail2' })
    });
    assert.strictEqual(upstreamFailSend.status, 401);
    mockGmailShouldFail = false;

    // Successful send via authenticated backend endpoint
    const countBefore = sentEmails.length;
    const okSendRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.alice_otp_sender_token_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_alice_1' })
    });
    const okSendJson: any = await okSendRes.json();
    assert.strictEqual(okSendRes.status, 200);
    assert.strictEqual(okSendJson.deliveryStatus, 'SENT');
    assert.strictEqual(sentEmails.length, countBefore + 1);
    const otpEmail = sentEmails[sentEmails.length - 1];
    assert.strictEqual(otpEmail.to, aliceEmail, 'OTP must route ONLY to Alice email, never admin email');
    const otpCode = otpEmail.mime.match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];
    assert.ok(!JSON.stringify(okSendJson).includes(otpCode), 'OTP must NEVER leak in send response');

    // Idempotent replay with same idempotencyKey does NOT send duplicate email
    const idempRes: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.alice_otp_sender_token_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_alice_1' })
    })).json();
    assert.strictEqual(idempRes.idempotentReplay, true);
    assert.strictEqual(sentEmails.length, countBefore + 1);

    // Cooldown enforced on different idempotencyKey within 20s (429)
    const cooldownRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.alice_otp_sender_token_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_alice_2' })
    });
    assert.strictEqual(cooldownRes.status, 429, 'Resend within 20s cooldown must be rate limited');

    // Check email_delivery_records contains NO plaintext OTP
    const deliveryLogsJson: any = await (await originalFetch(`${baseUrl}/api/system/email-delivery-logs`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    })).json();
    assert.ok(!JSON.stringify(deliveryLogsJson).includes(otpCode), 'Delivery logs must never expose OTP');

    // Verify wrong OTP fails (401) without issuing JWT
    const wrongOtpRes = await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', code: '000000', method: 'email_otp' })
    });
    assert.strictEqual(wrongOtpRes.status, 401);

    // Verify valid OTP succeeds and issues JWT
    const goodOtpRes: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', code: otpCode, method: 'email_otp' })
    })).json();
    assert.strictEqual(goodOtpRes.success, true);
    assert.ok(goodOtpRes.token);
    const aliceToken = goodOtpRes.token;

    // Replay same challenge / OTP fails
    const replayOtpRes = await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin.mfaChallengeId, username: 'AliceDev', code: otpCode, method: 'email_otp' })
    });
    assert.strictEqual(replayOtpRes.status, 401);

    // Email change request revokes active email_mfa_challenges and preserves active email until approved
    const aliceLogin2: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();
    await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.alice_otp_sender_token_value' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin2.mfaChallengeId, username: 'AliceDev', idempotencyKey: 'k_alice_rev1' })
    });
    const otp2 = sentEmails[sentEmails.length - 1].mime.match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];

    const aliceChangeRes: any = await (await originalFetch(`${baseUrl}/api/auth/email/change-request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${aliceToken}`,
        'X-Gmail-Access-Token': 'ya29.alice_chg_sender_token_value'
      },
      body: JSON.stringify({ email: `alice_new_${Date.now()}@example.com` })
    })).json();
    assert.strictEqual(aliceChangeRes.success, true);

    // Outstanding Email OTP issued before email change MUST be invalidated!
    const revokedOtpVerify = await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: aliceLogin2.mfaChallengeId, username: 'AliceDev', code: otp2, method: 'email_otp' })
    });
    assert.strictEqual(revokedOtpVerify.status, 401, 'Email change must invalidate outstanding Email OTP challenges');
    console.log('✔ PASS 3: Individual Email OTP fail-closed, idempotency, cooldown, single-use & change invalidation passed');

    // =========================================================================
    // TEST 4: Protected TOTP Enrollment, Confirmation, Replay Protection & Removal (Never Emailed)
    // =========================================================================
    const emailsBeforeTotp = sentEmails.length;
    // Wrong password rejected
    const badPwdTotp = await originalFetch(`${baseUrl}/api/auth/mfa/totp/enroll-start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ currentPassword: 'WrongPassword!' })
    });
    assert.strictEqual(badPwdTotp.status, 401);

    const startTotpJson: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/totp/enroll-start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ currentPassword: alicePwd })
    })).json();
    assert.strictEqual(startTotpJson.success, true);
    assert.ok(startTotpJson.secret && startTotpJson.provisioningUri.startsWith('otpauth://totp/'));

    const liveTotpCode = generateTotpToken(startTotpJson.secret);
    const confirmTotpJson: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/totp/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ enrollmentId: startTotpJson.enrollmentId, code: liveTotpCode })
    })).json();
    assert.strictEqual(confirmTotpJson.success, true);
    assert.strictEqual(confirmTotpJson.user.totp_enrolled, true);
    assert.strictEqual(sentEmails.length, emailsBeforeTotp, 'TOTP secret/QR must NEVER trigger any emails');

    // Replay same enrollment confirm rejected (404)
    const replayConfirm = await originalFetch(`${baseUrl}/api/auth/mfa/totp/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ enrollmentId: startTotpJson.enrollmentId, code: liveTotpCode })
    });
    assert.strictEqual(replayConfirm.status, 404);

    // TOTP factor removal requires password reauthentication
    const removeTotpJson: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/totp/remove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ currentPassword: alicePwd })
    })).json();
    assert.strictEqual(removeTotpJson.success, true);
    assert.strictEqual(removeTotpJson.user.totp_enrolled, false);
    console.log('✔ PASS 4: Protected TOTP enroll-start -> confirm -> remove without emailing passed');

    // =========================================================================
    // TEST 5: Recovery Codes Password Reauth + Hash-Only DB + Concurrent Single-Use CAS
    // =========================================================================
    const emailsBeforeRec = sentEmails.length;
    const regenFail = await originalFetch(`${baseUrl}/api/auth/mfa/recovery/regenerate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ currentPassword: 'Wrong!' })
    });
    assert.strictEqual(regenFail.status, 401);

    const regenOk: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/recovery/regenerate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ currentPassword: alicePwd })
    })).json();
    assert.strictEqual(regenOk.success, true);
    assert.strictEqual(regenOk.recoveryCodes.length, 7);
    assert.strictEqual(regenOk.codesCount, 7);
    assert.strictEqual(regenOk.expiresInHours, 24);
    assert.ok(typeof regenOk.expiresAt === 'string' && new Date(regenOk.expiresAt).getTime() > Date.now());
    assert.strictEqual(sentEmails.length, emailsBeforeRec, 'Recovery codes must NEVER be emailed');

    // DB stores hashes only, not plaintext codes
    const aliceDbRow = userRepository.findByUsername('AliceDev')!;
    const storedBackupJson = JSON.stringify(aliceDbRow.mfa_backup_codes);
    assert.ok(!storedBackupJson.includes(regenOk.recoveryCodes[0]), 'Plaintext recovery codes must NEVER be persisted');

    // Concurrent single-use consumption across two Factor-1 challenges using the exact same recovery code
    const c1: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();
    const c2: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();

    const codeToRace = regenOk.recoveryCodes[0];
    const [race1, race2] = await Promise.all([
      originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: c1.mfaChallengeId, username: 'AliceDev', code: codeToRace, method: 'backup_code' })
      }),
      originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: c2.mfaChallengeId, username: 'AliceDev', code: codeToRace, method: 'backup_code' })
      })
    ]);
    const rStatuses = [race1.status, race2.status].sort();
    assert.deepStrictEqual(rStatuses, [200, 401], 'Single recovery code used concurrently must succeed at most once');

    // Simulate 24h TTL expiration -> remaining recovery code must be rejected with 401
    db.prepare('UPDATE users SET mfa_backup_codes_expires_at = ? WHERE username = ?')
      .bind('2020-01-01T00:00:00.000Z', 'AliceDev')
      .run();
    const cExp: any = await (await originalFetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'AliceDev', password: alicePwd })
    })).json();
    const expVerify = await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: cExp.mfaChallengeId, username: 'AliceDev', code: regenOk.recoveryCodes[1], method: 'backup_code' })
    });
    assert.strictEqual(expVerify.status, 401, 'Expired recovery codes (>24h) must be rejected');
    console.log('✔ PASS 5: Recovery code reauth (7 codes / 24h TTL), hashed-only persistence, expiry rejection & single-use concurrency CAS passed');

    // =========================================================================
    // TEST 6: Cloudflare Worker Full Governance Parity Check
    // =========================================================================
    const workerDb = new PersistentSecurityDatabase(tmpWorkerDbPath);
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };
    const workerEnv = {
      ENVIRONMENT: 'development',
      ZERO_TRUST_ORIGIN: 'https://serverless-securityverification.ai.studio',
      JWT_SECRET: 'worker_governance_test_jwt_secret_minimum_32_chars_2026',
      DB: createAsyncD1Adapter(workerDb)
    };

    try {
      workerDb.prepare('UPDATE policies SET require_admin_approval = 0').run();
      const { salt: wAdmSalt, hash: wAdmHash } = hashPassword(adminPwd);
      const { plaintextCodes: admCodes, hashedCodes: admHashed } = await (async () => {
        const gen = await import('../src/utils/mfa.ts');
        return gen.generateRecoveryCodes(4);
      })();
      workerDb.prepare(
        `UPDATE users SET password_salt = ?, password_hash = ?, mfa_backup_codes = ?, mfa_enabled = 1, mfa_enrolled = 1, status = 'APPROVED'
         WHERE LOWER(username) = 'secops_admin'`
      ).bind(wAdmSalt, wAdmHash, JSON.stringify(admHashed)).run();

      // Admin designated email claim blocked on Worker registration
      const wClaimAdmin = await worker.fetch(new Request('http://localhost/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'w_attacker', password: alicePwd, authEmail: ADMIN_DESIGNATED_EMAIL })
      }), workerEnv, ctx);
      assert.strictEqual(wClaimAdmin.status, 403, 'Worker must reserve admin designated email');

      // User registers with optional authEmail on Worker
      const wUserEmail = `worker_gov_${Date.now()}@example.com`;
      const wReg: any = await (await worker.fetch(new Request('http://localhost/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Gmail-Access-Token': 'ya29.worker_reg_sender_token_value' },
        body: JSON.stringify({ username: 'w_alice', password: alicePwd, authEmail: wUserEmail })
      }), workerEnv, ctx)).json();
      assert.strictEqual(wReg.emailAssociation.approvalStatus, 'PENDING');

      const wOwnEmail = sentEmails.find((m) => m.to === wUserEmail)!;
      const wOwnToken = decodeURIComponent(wOwnEmail.mime.match(/verifyEmailToken=([^\s&]+)/)![1]);
      const wVerifyOwn: any = await (await worker.fetch(new Request('http://localhost/api/auth/email/verify-ownership', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: wOwnToken })
      }), workerEnv, ctx)).json();
      assert.strictEqual(wVerifyOwn.requiresAdminApproval, true);

      // Sign Worker Admin JWT via login + single-use recovery code flow
      const wAdmLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
      }), workerEnv, ctx)).json();
      assert.ok(wAdmLogin.mfaChallengeId, `wAdmLogin failed: ${JSON.stringify(wAdmLogin)}`);
      const wAdmMfa: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: wAdmLogin.mfaChallengeId, username: 'secops_admin', code: admCodes[0], method: 'backup_code' })
      }), workerEnv, ctx)).json();
      assert.ok(wAdmMfa.token, `wAdmMfa failed: ${JSON.stringify(wAdmMfa)}`);
      const wAdminToken = wAdmMfa.token;

      // Worker Admin lists & approves w_alice request
      const wReqs: any = await (await worker.fetch(new Request('http://localhost/api/system/email-requests?status=PENDING', {
        headers: { Authorization: `Bearer ${wAdminToken}` }
      }), workerEnv, ctx)).json();
      assert.ok(Array.isArray(wReqs.requests), `wReqs failed: ${JSON.stringify(wReqs)}`);
      const wAliceReq = wReqs.requests.find((r: any) => r.username === 'w_alice');
      assert.ok(wAliceReq);

      const wApprove = await worker.fetch(new Request(`http://localhost/api/system/email-requests/${wAliceReq.id}/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
        body: JSON.stringify({})
      }), workerEnv, ctx);
      assert.strictEqual(wApprove.status, 200);

      // Now w_alice has Email MFA available on Worker
      const wAliceLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'w_alice', password: alicePwd })
      }), workerEnv, ctx)).json();
      assert.strictEqual(wAliceLogin.emailMfaAvailable, true);

      const wLogsRes = await worker.fetch(new Request('http://localhost/api/system/email-delivery-logs', {
        headers: { Authorization: `Bearer ${wAdminToken}` }
      }), workerEnv, ctx);
      const wLogsJson: any = await wLogsRes.json();
      assert.strictEqual(wLogsRes.status, 200);
      assert.ok(Array.isArray(wLogsJson.records) && wLogsJson.records.length >= 1, 'Worker delivery logs must persist records cleanly');
      console.log('✔ PASS 6: Cloudflare Worker admin governance, two-gate email approval & MFA parity passed');

      // =========================================================================
      // TEST 7: Express Server-Side Resend Delivery, Domain Verification & Admin vs User OTP Routing
      // =========================================================================
      const prevResendKey = process.env.RESEND_API_KEY;
      const prevEmailFrom = process.env.EMAIL_FROM;
      const resendPayloads: Array<{ url: string; headers: Record<string, string>; body: any }> = [];
      let resendDomainStatus: 'verified' | 'pending' | 'missing' | 'send_only' | 'revoked' = 'verified';
      let resendSendBehavior: 'ok' | 'rate_limit' | 'revoked' = 'ok';
      let resendCounter = 0;

      globalThis.fetch = ((input: any, init?: any) => {
        const url = typeof input === 'string' ? input : input.url;
        if (url === 'https://api.resend.com/domains') {
          if (resendDomainStatus === 'revoked') {
            return Promise.resolve(new Response(JSON.stringify({ message: 'API key is invalid' }), { status: 401 }));
          }
          if (resendDomainStatus === 'send_only') {
            return Promise.resolve(
              new Response(JSON.stringify({ message: 'This API key is restricted to only send emails' }), { status: 401 })
            );
          }
          if (resendDomainStatus === 'missing') {
            return Promise.resolve(new Response(JSON.stringify({ data: [] }), { status: 200 }));
          }
          return Promise.resolve(
            new Response(
              JSON.stringify({
                data: [{ name: 'secops-zerotrust.io', status: resendDomainStatus }]
              }),
              { status: 200 }
            )
          );
        }
        if (url === 'https://api.resend.com/emails') {
          const parsedBody = JSON.parse(init?.body || '{}');
          const hdrs: Record<string, string> = {};
          const rawHeaders = init?.headers || {};
          for (const [k, v] of Object.entries(rawHeaders)) {
            hdrs[k.toLowerCase()] = String(v);
          }
          if (resendSendBehavior === 'revoked') {
            return Promise.resolve(new Response(JSON.stringify({ message: 'Invalid API key' }), { status: 401 }));
          }
          if (resendSendBehavior === 'rate_limit') {
            return Promise.resolve(
              new Response(JSON.stringify({ message: 'Too many requests' }), {
                status: 429,
                headers: { 'Retry-After': '17' }
              })
            );
          }
          resendCounter += 1;
          const msgId = `re_live_mock_${resendCounter}`;
          resendPayloads.push({ url, headers: hdrs, body: parsedBody });
          return Promise.resolve(new Response(JSON.stringify({ id: msgId }), { status: 200 }));
        }
        return originalFetch(input, init);
      }) as any;

      try {
        // 7A: Reject onboarding@resend.dev fallback & unverified domains fail-closed
        process.env.RESEND_API_KEY = 're_test_key_fallback_block_1';
        process.env.EMAIL_FROM = 'ZeroTrust <onboarding@resend.dev>';
        const badFromStatus: any = (await (await originalFetch(`${baseUrl}/api/auth/email/provider-status`)).json()).providerStatus;
        assert.strictEqual(badFromStatus.configured, false);
        assert.strictEqual(badFromStatus.domainVerified, false);
        assert.strictEqual(badFromStatus.domainVerificationStatus, 'missing_email_from');

        // 7B: Unverified custom domain -> 502 / configured=false
        process.env.RESEND_API_KEY = 're_test_key_unverified_2';
        process.env.EMAIL_FROM = 'ZeroTrust Security <auth@secops-zerotrust.io>';
        resendDomainStatus = 'pending';
        const pendingDomStatus: any = (await (await originalFetch(`${baseUrl}/api/auth/email/provider-status`)).json()).providerStatus;
        assert.strictEqual(pendingDomStatus.configured, false);
        assert.strictEqual(pendingDomStatus.domainVerified, false);
        assert.strictEqual(pendingDomStatus.domainVerificationStatus, 'unverified');

        // 7C: Send-only restricted Resend key is accepted when custom EMAIL_FROM domain is valid
        process.env.RESEND_API_KEY = 're_test_key_send_only_3';
        resendDomainStatus = 'send_only';
        const sendOnlyStatus: any = (await (await originalFetch(`${baseUrl}/api/auth/email/provider-status`)).json()).providerStatus;
        assert.strictEqual(sendOnlyStatus.configured, true);
        assert.strictEqual(sendOnlyStatus.configuredProvider, 'resend');
        assert.strictEqual(sendOnlyStatus.domainVerificationStatus, 'send_only_key');

        // 7D: Full verified domain key
        process.env.RESEND_API_KEY = 're_test_key_verified_4';
        process.env.EMAIL_FROM = 'ZeroTrust Security <auth@secops-zerotrust.io>';
        resendDomainStatus = 'verified';
        const verifiedStatus: any = (await (await originalFetch(`${baseUrl}/api/auth/email/provider-status`)).json()).providerStatus;
        assert.strictEqual(verifiedStatus.configured, true);
        assert.strictEqual(verifiedStatus.configuredProvider, 'resend');
        assert.strictEqual(verifiedStatus.sendingDomain, 'secops-zerotrust.io');
        assert.strictEqual(verifiedStatus.domainVerified, true);

        // 7E: Test 1 on Express — Administrator logs in -> Resend OTP arrives strictly at saidineshreddyp255@gmail.com
        const admPassSalt = hashPassword(adminPwd);
        db.prepare('UPDATE users SET password_salt = ?, password_hash = ?, status = ? WHERE id = ?')
          .bind(admPassSalt.salt, admPassSalt.hash, 'APPROVED', adminUser.id)
          .run();

        const adminLoginRes: any = await (await originalFetch(`${baseUrl}/api/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
        })).json();
        assert.ok(adminLoginRes.mfaChallengeId, 'Admin password login must yield MFA challenge');
        assert.strictEqual(adminLoginRes.emailMfaAvailable, true);

        // Upstream 429 rate-limit surfaces retryAfterSeconds cleanly
        resendSendBehavior = 'rate_limit';
        const rateLimitSend = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: adminLoginRes.mfaChallengeId, username: 'secops_admin', idempotencyKey: 're_rl_1' })
        });
        const rateLimitJson: any = await rateLimitSend.json();
        assert.strictEqual(rateLimitSend.status, 429);
        assert.strictEqual(rateLimitJson.retryAfterSeconds, 17);
        resendSendBehavior = 'ok';

        const adminOtpSendRes = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: adminLoginRes.mfaChallengeId, username: 'secops_admin', idempotencyKey: 're_adm_send_1' })
        });
        const adminOtpSendJson: any = await adminOtpSendRes.json();
        assert.strictEqual(adminOtpSendRes.status, 200);
        assert.strictEqual(adminOtpSendJson.provider, 'resend');
        assert.strictEqual(adminOtpSendJson.deliveryStatus, 'SENT');
        assert.ok(String(adminOtpSendJson.providerMessageId).startsWith('re_live_mock_'));

        const lastAdminResend = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(lastAdminResend.body.to, [ADMIN_DESIGNATED_EMAIL], 'Admin OTP must go exclusively to saidineshreddyp255@gmail.com');
        assert.strictEqual(lastAdminResend.body.from, 'ZeroTrust Security <auth@secops-zerotrust.io>');
        assert.strictEqual(lastAdminResend.headers['idempotency-key'], 're_adm_send_1');
        const admOtpCode = String(lastAdminResend.body.text).match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];
        assert.ok(!JSON.stringify(adminOtpSendJson).includes(admOtpCode), 'OTP plaintext must NEVER be returned to frontend');

        // Verify stored email_delivery_records holds provider_message_id without OTP plaintext
        const storedAdmDelivery = db.prepare('SELECT provider, provider_message_id, recipient_email, idempotency_key FROM email_delivery_records WHERE provider_message_id = ?')
          .bind(adminOtpSendJson.providerMessageId)
          .first<any>();
        assert.strictEqual(storedAdmDelivery.provider, 'resend');
        assert.strictEqual(storedAdmDelivery.recipient_email, ADMIN_DESIGNATED_EMAIL);
        assert.strictEqual(storedAdmDelivery.idempotency_key, 're_adm_send_1');

        const admVerifyRes: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: adminLoginRes.mfaChallengeId, username: 'secops_admin', code: admOtpCode, method: 'email_otp' })
        })).json();
        assert.strictEqual(admVerifyRes.success, true);
        assert.ok(admVerifyRes.token, 'Admin Email OTP via Resend must issue valid JWT');

        // 7F: Test 2 on Express — Admin provisions regular user via POST /api/system/users with mixed-case Authentication Email
        const regularPwd = 'RegularResend!2026';
        const rawMixedEmail = `  Resend.Dev.${Date.now()}@SecOps-Client.IO  `;
        const expectedNormEmail = rawMixedEmail.trim().toLowerCase();
        const sysCreateRes = await originalFetch(`${baseUrl}/api/system/users`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({
            username: 'ResendDevUser',
            password: regularPwd,
            role: 'Developer',
            authEmail: rawMixedEmail
          })
        });
        const sysCreateJson: any = await sysCreateRes.json();
        assert.strictEqual(sysCreateRes.status, 200);
        assert.strictEqual(sysCreateJson.emailAssociation.requested, true);
        assert.strictEqual(sysCreateJson.emailAssociation.requestedEmail, expectedNormEmail);
        assert.strictEqual(sysCreateJson.emailAssociation.approvalStatus, 'PENDING');
        assert.strictEqual(sysCreateJson.emailAssociation.verificationEmailSent, true);

        const ownershipPayload = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(ownershipPayload.body.to, [expectedNormEmail]);
        const ownershipTok = decodeURIComponent(String(ownershipPayload.body.text).match(/verifyEmailToken=([^\s&]+)/)![1]);

        const verifyUserOwnRes: any = await (await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: ownershipTok })
        })).json();
        assert.strictEqual(verifyUserOwnRes.success, true);

        const reqsAfterCreate: any = await (await originalFetch(`${baseUrl}/api/system/email-requests?status=PENDING`, {
          headers: { Authorization: `Bearer ${adminToken}` }
        })).json();
        const regDevReq = reqsAfterCreate.requests.find((r: any) => r.username === 'ResendDevUser');
        assert.ok(regDevReq);
        assert.strictEqual((await originalFetch(`${baseUrl}/api/system/email-requests/${regDevReq.id}/approve`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({})
        })).status, 200);

        // Regular approved user logs in -> Resend sends OTP strictly to user's own email, NOT saidineshreddyp255@gmail.com
        const regLogin: any = await (await originalFetch(`${baseUrl}/api/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'ResendDevUser', password: regularPwd })
        })).json();
        assert.strictEqual(regLogin.emailMfaAvailable, true);

        const regSendRes: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: regLogin.mfaChallengeId, username: 'ResendDevUser', idempotencyKey: 're_user_send_1' })
        })).json();
        assert.strictEqual(regSendRes.deliveryStatus, 'SENT');
        assert.strictEqual(regSendRes.provider, 'resend');

        const userOtpEmail = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(userOtpEmail.body.to, [expectedNormEmail], 'Regular user OTP must go strictly to their own approved email');
        assert.ok(!JSON.stringify(userOtpEmail.body.to).includes(ADMIN_DESIGNATED_EMAIL), 'Admin email must NEVER receive regular user OTPs');
        const regOtpCode = String(userOtpEmail.body.text).match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];

        const regVerifyRes: any = await (await originalFetch(`${baseUrl}/api/auth/mfa/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: regLogin.mfaChallengeId, username: 'ResendDevUser', code: regOtpCode, method: 'email_otp' })
        })).json();
        assert.strictEqual(regVerifyRes.success, true);
        assert.ok(regVerifyRes.token, 'Regular approved user Email OTP via Resend must issue valid JWT');

        // 7G: Express /api/auth/mfa/recovery/notify-admin sends non-secret recovery status strictly to saidineshreddyp255@gmail.com
        const unauthNotify = await originalFetch(`${baseUrl}/api/auth/mfa/recovery/notify-admin`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: 'Should fail without JWT' })
        });
        assert.strictEqual(unauthNotify.status, 401, 'notify-admin must require authentication');

        const notifyOkRes = await originalFetch(`${baseUrl}/api/auth/mfa/recovery/notify-admin`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regVerifyRes.token}` },
          body: JSON.stringify({ reason: 'Rotated 7 recovery codes for 24h compliance audit' })
        });
        const notifyOkJson: any = await notifyOkRes.json();
        assert.strictEqual(notifyOkRes.status, 200);
        assert.strictEqual(notifyOkJson.deliveryStatus, 'SENT');
        assert.ok(String(notifyOkJson.adminEmailMasked || '').endsWith('@gmail.com'));
        const notifyEmailPayload = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(notifyEmailPayload.body.to, [ADMIN_DESIGNATED_EMAIL]);
        assert.ok(String(notifyEmailPayload.body.text).includes('NEVER transmitted via email'));

        // Cooldown guard (429) on rapid repeat notify-admin
        const notifyCooldown = await originalFetch(`${baseUrl}/api/auth/mfa/recovery/notify-admin`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regVerifyRes.token}` },
          body: JSON.stringify({ reason: 'Rapid repeat click' })
        });
        assert.strictEqual(notifyCooldown.status, 429);
        console.log('✔ PASS 7: Express Resend verified-domain validation, POST /api/system/users authEmail, Admin OTP, Regular User OTP & notify-admin passed');

        // =========================================================================
        // TEST 8: Cloudflare Worker Server-Side Resend Delivery Parity
        // =========================================================================
        const workerResendEnvBad = {
          ...workerEnv,
          RESEND_API_KEY: 're_worker_bad_from_key_1',
          EMAIL_FROM: 'ZeroTrust <onboarding@resend.dev>'
        };
        const wBadFrom: any = (await (await worker.fetch(new Request('http://localhost/api/auth/email/provider-status'), workerResendEnvBad, ctx)).json()).providerStatus;
        assert.strictEqual(wBadFrom.configured, false);
        assert.strictEqual(wBadFrom.domainVerified, false);

        const workerResendEnv = {
          ...workerEnv,
          RESEND_API_KEY: 're_worker_verified_key_2',
          EMAIL_FROM: 'ZeroTrust Security <auth@secops-zerotrust.io>'
        };
        const wGoodStatus: any = (await (await worker.fetch(new Request('http://localhost/api/auth/email/provider-status'), workerResendEnv, ctx)).json()).providerStatus;
        assert.strictEqual(wGoodStatus.configured, true);
        assert.strictEqual(wGoodStatus.configuredProvider, 'resend');
        assert.strictEqual(wGoodStatus.domainVerified, true);

        // Worker Test 1: Admin logs in -> Resend sends OTP to saidineshreddyp255@gmail.com
        workerDb.prepare(
          `UPDATE users SET auth_email = ?, auth_email_verified = 1, auth_email_approved = 1 WHERE LOWER(username) = 'secops_admin'`
        ).bind(ADMIN_DESIGNATED_EMAIL).run();

        const wAdmResendLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'secops_admin', password: adminPwd })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wAdmResendLogin.emailMfaAvailable, true);

        const wAdmResendSend: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/email/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wAdmResendLogin.mfaChallengeId, username: 'secops_admin', idempotencyKey: 'w_re_adm_1' })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wAdmResendSend.deliveryStatus, 'SENT');
        assert.strictEqual(wAdmResendSend.provider, 'resend');
        const wAdmEmailPayload = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(wAdmEmailPayload.body.to, [ADMIN_DESIGNATED_EMAIL]);
        const wAdmOtp = String(wAdmEmailPayload.body.text).match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];
        const wAdmVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wAdmResendLogin.mfaChallengeId, username: 'secops_admin', code: wAdmOtp, method: 'email_otp' })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wAdmVerify.success, true);

        // Worker Test 2: Admin provisions regular user via POST /api/system/users -> verify -> approve -> Resend OTP to user's own email
        const wUserMixedEmail = `  W.Resend.${Date.now()}@SecOps-Client.IO `;
        const wUserExpectedEmail = wUserMixedEmail.trim().toLowerCase();
        const wSysCreateRes = await worker.fetch(new Request('http://localhost/api/system/users', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
          body: JSON.stringify({ username: 'w_resend_dev', password: regularPwd, role: 'Developer', authEmail: wUserMixedEmail })
        }), workerResendEnv, ctx);
        const wSysCreateJson: any = await wSysCreateRes.json();
        assert.strictEqual(wSysCreateRes.status, 200);
        assert.strictEqual(wSysCreateJson.emailAssociation.requestedEmail, wUserExpectedEmail);
        assert.strictEqual(wSysCreateJson.emailAssociation.approvalStatus, 'PENDING');

        const wOwnMail = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(wOwnMail.body.to, [wUserExpectedEmail]);
        const wUserOwnTok = decodeURIComponent(String(wOwnMail.body.text).match(/verifyEmailToken=([^\s&]+)/)![1]);
        await worker.fetch(new Request('http://localhost/api/auth/email/verify-ownership', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: wUserOwnTok })
        }), workerResendEnv, ctx);

        const wPendingReqs: any = await (await worker.fetch(new Request('http://localhost/api/system/email-requests?status=PENDING', {
          headers: { Authorization: `Bearer ${wAdminToken}` }
        }), workerResendEnv, ctx)).json();
        const wDevReq = wPendingReqs.requests.find((r: any) => r.username === 'w_resend_dev');
        assert.ok(wDevReq);
        assert.strictEqual((await worker.fetch(new Request(`http://localhost/api/system/email-requests/${wDevReq.id}/approve`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
          body: JSON.stringify({})
        }), workerResendEnv, ctx)).status, 200);

        const wUserLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'w_resend_dev', password: regularPwd })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wUserLogin.emailMfaAvailable, true);

        const wUserSend: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/email/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wUserLogin.mfaChallengeId, username: 'w_resend_dev', idempotencyKey: 'w_re_user_1' })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wUserSend.deliveryStatus, 'SENT');
        const wUserOtpMail = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(wUserOtpMail.body.to, [wUserExpectedEmail]);
        assert.ok(!JSON.stringify(wUserOtpMail.body.to).includes(ADMIN_DESIGNATED_EMAIL));
        const wUserOtp = String(wUserOtpMail.body.text).match(/Login Verification Code \(Single-Use\):\s*(\d{6})/)![1];
        const wUserVerify: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wUserLogin.mfaChallengeId, username: 'w_resend_dev', code: wUserOtp, method: 'email_otp' })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wUserVerify.success, true);
        assert.ok(wUserVerify.token);

        // Worker 7-code 24h regeneration + expired code rejection + notify-admin parity
        const wRegenRes: any = await (await worker.fetch(new Request('http://localhost/api/auth/mfa/recovery/regenerate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wUserVerify.token}` },
          body: JSON.stringify({ currentPassword: regularPwd })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wRegenRes.success, true);
        assert.strictEqual(wRegenRes.recoveryCodes.length, 7);
        assert.strictEqual(wRegenRes.expiresInHours, 24);
        assert.ok(typeof wRegenRes.expiresAt === 'string');

        const wNotifyRes = await worker.fetch(new Request('http://localhost/api/auth/mfa/recovery/notify-admin', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wUserVerify.token}` },
          body: JSON.stringify({ reason: 'Worker 7-code 24h recovery rotation check' })
        }), workerResendEnv, ctx);
        const wNotifyJson: any = await wNotifyRes.json();
        assert.strictEqual(wNotifyRes.status, 200);
        assert.strictEqual(wNotifyJson.deliveryStatus, 'SENT');
        assert.ok(String(wNotifyJson.adminEmailMasked || '').endsWith('@gmail.com'));
        const wNotifyPayload = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(wNotifyPayload.body.to, [ADMIN_DESIGNATED_EMAIL]);

        workerDb.prepare('UPDATE users SET mfa_backup_codes_expires_at = ? WHERE username = ?')
          .bind('2020-01-01T00:00:00.000Z', 'w_resend_dev')
          .run();
        const wExpLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'w_resend_dev', password: regularPwd })
        }), workerResendEnv, ctx)).json();
        const wExpVerify = await worker.fetch(new Request('http://localhost/api/auth/mfa/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wExpLogin.mfaChallengeId, username: 'w_resend_dev', code: wRegenRes.recoveryCodes[0], method: 'backup_code' })
        }), workerResendEnv, ctx);
        assert.strictEqual(wExpVerify.status, 401, 'Worker must reject expired recovery codes (>24h)');
        console.log('✔ PASS 8: Cloudflare Worker Resend delivery, 7-code 24h recovery TTL & notify-admin parity passed');

        // =========================================================================
        // TEST 9: Admin Step-Up 10-Min Direct Verification, 21-Day UTC Permission & Recovery Overview (Express + Worker)
        // =========================================================================
        // 9A. Non-admin cannot call /api/system/email-config/admin/direct-activate (403)
        const nonAdminDirectExp = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regVerifyRes.token}` },
          body: JSON.stringify({ email: 'attacker@example.com' })
        });
        assert.strictEqual(nonAdminDirectExp.status, 403, 'Non-admin must be blocked from direct admin email activation');

        // 9B. Admin direct-activate requires step-up auth, fails closed (503) if email unconfigured, and dispatches 10-minute link when configured
        const noStepUpExp = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL })
        });
        assert.strictEqual(noStepUpExp.status, 401, 'Admin direct-activate without step-up password or fresh DO session must return 401');

        // Clear env briefly to confirm 503 fail-closed even after step-up passes
        const savedKeyTmp = process.env.RESEND_API_KEY;
        const savedFromTmp = process.env.EMAIL_FROM;
        delete process.env.RESEND_API_KEY;
        delete process.env.EMAIL_FROM;
        const unconfiguredDirectExp = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL, currentPassword: adminPwd })
        });
        assert.strictEqual(unconfiguredDirectExp.status, 503, 'Unconfigured email provider must fail closed (503) on Express direct-activate');
        process.env.RESEND_API_KEY = savedKeyTmp;
        process.env.EMAIL_FROM = savedFromTmp;

        // With live Resend + step-up password -> dispatches 10-minute link (must NOT synchronously set ownershipVerified on changed email before link click)
        const adminDirectExpRes = await originalFetch(`${baseUrl}/api/system/email-config/admin/direct-activate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL, currentPassword: adminPwd })
        });
        const adminDirectExpJson: any = await adminDirectExpRes.json();
        assert.strictEqual(adminDirectExpRes.status, 200);
        assert.strictEqual(adminDirectExpJson.success, true);
        assert.strictEqual(adminDirectExpJson.verificationEmailSent, true);
        assert.strictEqual(adminDirectExpJson.expiresInSeconds, 600);
        assert.strictEqual(adminDirectExpJson.config.configuredEmail, ADMIN_DESIGNATED_EMAIL);
        const directLinkMail = resendPayloads[resendPayloads.length - 1];
        assert.deepStrictEqual(directLinkMail.body.to, [ADMIN_DESIGNATED_EMAIL]);
        const directTok = decodeURIComponent(String(directLinkMail.body.text).match(/verifyEmailToken=([^\s&]+)/)![1]);
        const directVerifyComplete = await originalFetch(`${baseUrl}/api/auth/email/verify-ownership`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: directTok })
        });
        assert.strictEqual(directVerifyComplete.status, 200);

        // 9C. Mandatory 21-day UTC permission expiry blocks OTP send/verify -> user requests renewal -> Admin renews +21d -> restored
        db.prepare('UPDATE users SET auth_email_approval_expires_at = ? WHERE username = ?')
          .bind('2020-01-01T00:00:00.000Z', 'ResendDevUser')
          .run();

        const expiredLoginExp: any = await (await originalFetch(`${baseUrl}/api/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'ResendDevUser', password: regularPwd })
        })).json();
        assert.strictEqual(expiredLoginExp.emailMfaAvailable, false, 'Expired 21-day email permission must disable Email MFA');
        assert.strictEqual(expiredLoginExp.authEmailMonthlyExpired, true);

        const blockedOtpExp = await originalFetch(`${baseUrl}/api/auth/mfa/email/send`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: expiredLoginExp.mfaChallengeId, username: 'ResendDevUser', idempotencyKey: 'exp_block_1' })
        });
        assert.strictEqual(blockedOtpExp.status, 403, 'Expired 21-day permission must block OTP dispatch (403)');

        const userRenewReqExp = await originalFetch(`${baseUrl}/api/auth/email/request-monthly-renewal`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regVerifyRes.token}` },
          body: JSON.stringify({ reason: '21-day verification continuation' })
        });
        const userRenewReqJson: any = await userRenewReqExp.json();
        assert.strictEqual(userRenewReqExp.status, 200);
        assert.strictEqual(userRenewReqJson.request.effective_request_type, 'MONTHLY_RENEWAL');

        // Self-renewal by ordinary user is blocked (403)
        const selfRenewBlocked = await originalFetch(`${baseUrl}/api/system/users/ResendDevUser/renew-email-permission`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${regVerifyRes.token}` }
        });
        assert.strictEqual(selfRenewBlocked.status, 403, 'Ordinary user cannot approve their own 21-day renewal');

        // Admin grants +21d permission
        const adminRenewExp = await originalFetch(`${baseUrl}/api/system/users/ResendDevUser/renew-email-permission`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` }
        });
        const adminRenewExpJson: any = await adminRenewExp.json();
        assert.strictEqual(adminRenewExp.status, 200);
        assert.strictEqual(adminRenewExpJson.success, true);
        const renewExpMs = new Date(adminRenewExpJson.expiresAt).getTime();
        assert.ok(renewExpMs > Date.now() + 20 * 24 * 60 * 60 * 1000 && renewExpMs <= Date.now() + 22 * 24 * 60 * 60 * 1000, 'Renewed window must be 21 days UTC');
        assert.strictEqual(adminRenewExpJson.user?.authEmailApprovalExpiresAt, adminRenewExpJson.expiresAt);

        const restoredLoginExp: any = await (await originalFetch(`${baseUrl}/api/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'ResendDevUser', password: regularPwd })
        })).json();
        assert.strictEqual(restoredLoginExp.emailMfaAvailable, true, 'Admin +21d renewal must restore Email MFA');
        assert.strictEqual(restoredLoginExp.authEmailMonthlyExpired, false);

        // 9D. Admin Recovery Codes Overview & 7-code 24h Generate on Express
        const expRecOverviewRes = await originalFetch(`${baseUrl}/api/system/recovery-codes/overview`, {
          headers: { Authorization: `Bearer ${adminToken}` }
        });
        const expRecOverviewJson: any = await expRecOverviewRes.json();
        assert.strictEqual(expRecOverviewRes.status, 200);
        assert.ok(Array.isArray(expRecOverviewJson.principals) && expRecOverviewJson.principals.some((e: any) => e.username === 'ResendDevUser'));

        const expAdminGenRes = await originalFetch(`${baseUrl}/api/system/users/ResendDevUser/recovery-codes`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${adminToken}` }
        });
        const expAdminGenJson: any = await expAdminGenRes.json();
        assert.strictEqual(expAdminGenRes.status, 200);
        assert.strictEqual(expAdminGenJson.plaintextCodes.length, 7);
        assert.strictEqual(expAdminGenJson.expiresInHours, 24);

        // 9E. Worker parity: direct-activate step-up + 10m link, 21-day expiry + renewal + recovery overview
        const wNonAdminDirect = await worker.fetch(new Request('http://localhost/api/system/email-config/admin/direct-activate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wUserVerify.token}` },
          body: JSON.stringify({ email: 'attacker@example.com' })
        }), workerResendEnv, ctx);
        assert.strictEqual(wNonAdminDirect.status, 403);

        const wNoStepUp = await worker.fetch(new Request('http://localhost/api/system/email-config/admin/direct-activate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL })
        }), workerResendEnv, ctx);
        assert.strictEqual(wNoStepUp.status, 401);

        const wUnconfDirect = await worker.fetch(new Request('http://localhost/api/system/email-config/admin/direct-activate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL, currentPassword: adminPwd })
        }), workerEnv, ctx);
        assert.strictEqual(wUnconfDirect.status, 503);

        const wDirectAdm = await worker.fetch(new Request('http://localhost/api/system/email-config/admin/direct-activate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wAdminToken}` },
          body: JSON.stringify({ email: ADMIN_DESIGNATED_EMAIL, currentPassword: adminPwd })
        }), workerResendEnv, ctx);
        const wDirectAdmJson: any = await wDirectAdm.json();
        assert.strictEqual(wDirectAdm.status, 200);
        assert.strictEqual(wDirectAdmJson.verificationEmailSent, true);
        assert.strictEqual(wDirectAdmJson.expiresInSeconds, 600);
        const wDirectTok = decodeURIComponent(String(resendPayloads[resendPayloads.length - 1].body.text).match(/verifyEmailToken=([^\s&]+)/)![1]);
        const wDirectVerifyRes = await worker.fetch(new Request('http://localhost/api/auth/email/verify-ownership', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: wDirectTok })
        }), workerResendEnv, ctx);
        assert.strictEqual(wDirectVerifyRes.status, 200);

        workerDb.prepare('UPDATE users SET auth_email_approval_expires_at = ? WHERE username = ?')
          .bind('2020-01-01T00:00:00.000Z', 'w_resend_dev')
          .run();
        const wExpEmailLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'w_resend_dev', password: regularPwd })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wExpEmailLogin.emailMfaAvailable, false);
        assert.strictEqual(wExpEmailLogin.authEmailMonthlyExpired, true);

        const wBlockedSend = await worker.fetch(new Request('http://localhost/api/auth/mfa/email/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaChallengeId: wExpEmailLogin.mfaChallengeId, username: 'w_resend_dev', idempotencyKey: 'w_exp_block' })
        }), workerResendEnv, ctx);
        assert.strictEqual(wBlockedSend.status, 403);

        const wUserRenewReq = await worker.fetch(new Request('http://localhost/api/auth/email/request-monthly-renewal', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${wUserVerify.token}` },
          body: JSON.stringify({ reason: 'Worker 21d renewal' })
        }), workerResendEnv, ctx);
        assert.strictEqual(wUserRenewReq.status, 200);

        const wAdminRenew = await worker.fetch(new Request('http://localhost/api/system/users/w_resend_dev/renew-email-permission', {
          method: 'POST',
          headers: { Authorization: `Bearer ${wAdminToken}` }
        }), workerResendEnv, ctx);
        assert.strictEqual(wAdminRenew.status, 200);

        const wRestoredLogin: any = await (await worker.fetch(new Request('http://localhost/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'w_resend_dev', password: regularPwd })
        }), workerResendEnv, ctx)).json();
        assert.strictEqual(wRestoredLogin.emailMfaAvailable, true);
        assert.strictEqual(wRestoredLogin.authEmailMonthlyExpired, false);

        const wRecOverviewRes = await worker.fetch(new Request('http://localhost/api/system/recovery-codes/overview', {
          headers: { Authorization: `Bearer ${wAdminToken}` }
        }), workerResendEnv, ctx);
        const wRecOverviewJson: any = await wRecOverviewRes.json();
        assert.strictEqual(wRecOverviewRes.status, 200);
        assert.ok(Array.isArray(wRecOverviewJson.principals) && wRecOverviewJson.principals.some((e: any) => e.username === 'w_resend_dev'));
        console.log('✔ PASS 9: Admin Step-Up 10m Link Activation, Mandatory 21-Day UTC Renewal & Recovery Overview passed on Express & Worker');
      } finally {
        if (prevResendKey === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = prevResendKey;
        if (prevEmailFrom === undefined) delete process.env.EMAIL_FROM;
        else process.env.EMAIL_FROM = prevEmailFrom;
      }
    } finally {
      workerDb.close();
    }

    console.log('\n🎉 ALL ADMIN-CONTROLLED INDIVIDUAL EMAIL MFA & GOVERNANCE TESTS PASSED!\n');
  } finally {
    globalThis.fetch = originalFetch;
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    try { db.close(); } catch {}
    for (const p of [tmpExpressDbPath, `${tmpExpressDbPath}-wal`, `${tmpExpressDbPath}-shm`, tmpWorkerDbPath, `${tmpWorkerDbPath}-wal`, `${tmpWorkerDbPath}-shm`]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch {}
    }
  }
}

runTests().catch((err) => {
  console.error('❌ Email MFA governance test failed:', err);
  process.exit(1);
});
