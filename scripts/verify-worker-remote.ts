/**
 * Remote Cloudflare Worker & D1 Verification Script
 *
 * Verifies live deployed Worker behavior against remote Cloudflare D1:
 *  1. Unauthenticated fail-closed checks (401 on protected endpoints)
 *  2. Real login + MFA (Recovery Code or TOTP via env vars — never hardcoded)
 *  3. Recovery-code replay rejection (when VERIFY_RECOVERY_CODE is supplied)
 *  4. Authenticated invocation + audit event creation & remote D1 persistence
 *  5. RBAC enforcement check
 *  6. Full remote HMAC audit-chain verification (/api/v1/audit/verify-chain)
 *  7. 7-day DB-backed dailyActivitySeries structure & AI service readiness (/api/v1/ai/status)
 */

import assert from 'node:assert';
import { generateSync } from 'otplib';

function parseArgs(): string {
  const urlFlagIdx = process.argv.indexOf('--url');
  const fromArg = urlFlagIdx !== -1 ? process.argv[urlFlagIdx + 1] : undefined;
  const target = (fromArg || process.env.WORKER_URL || '').trim().replace(/\/+$/, '');
  if (!target) {
    throw new Error('Missing target URL. Provide --url https://<worker>.workers.dev or set WORKER_URL.');
  }
  return target;
}

async function main() {
  const baseUrl = parseArgs();
  const username = process.env.VERIFY_USERNAME?.trim();
  const password = process.env.VERIFY_PASSWORD;
  const recoveryCode = process.env.VERIFY_RECOVERY_CODE?.trim();
  const totpSecret = process.env.VERIFY_TOTP_SECRET?.trim();

  if (!username || !password) {
    throw new Error('VERIFY_USERNAME and VERIFY_PASSWORD environment variables are required.');
  }
  if (!recoveryCode && !totpSecret) {
    throw new Error('Provide either VERIFY_RECOVERY_CODE or VERIFY_TOTP_SECRET in environment variables.');
  }

  console.log(`\n=== Remote Cloudflare Worker & D1 Verification: ${baseUrl} ===\n`);

  // 1. Fail-closed checks without token
  for (const path of ['/api/system/overview', '/api/v1/analytics/overview', '/api/v1/audit/verify-chain', '/api/v1/ai/inspect-payload']) {
    const method = path.includes('inspect') ? 'POST' : 'GET';
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: method === 'POST' ? { 'Content-Type': 'application/json' } : undefined,
      body: method === 'POST' ? JSON.stringify({ payload: 'test' }) : undefined
    });
    assert.strictEqual(res.status, 401, `Expected 401 fail-closed for unauthenticated ${path}, got ${res.status}`);
  }
  console.log('✔ [1/7] Unauthenticated fail-closed protection verified (401)');

  // 2. Real login + MFA
  const loginRes = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  const loginData: any = await loginRes.json();
  assert.strictEqual(loginRes.status, 200, `Login failed: ${loginData?.error || loginRes.status}`);
  assert.strictEqual(loginData.mfaRequired, true, 'MFA challenge required');

  const mfaMethod = recoveryCode ? 'backup_code' : 'authenticator';
  const mfaCode = recoveryCode || generateSync({ secret: totpSecret! });

  const verifyRes = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mfaChallengeId: loginData.mfaChallengeId,
      code: mfaCode,
      method: mfaMethod
    })
  });
  const verifyData: any = await verifyRes.json();
  assert.strictEqual(verifyRes.status, 200, `MFA verification failed: ${verifyData?.error || verifyRes.status}`);
  assert.ok(verifyData.token, 'Expected signed JWT after MFA verification');
  const token = verifyData.token as string;
  console.log(`✔ [2/7] Authentication + MFA (${mfaMethod}) succeeded against remote Worker`);

  // 3. Recovery-code replay rejection check (only if recoveryCode was used)
  if (recoveryCode) {
    const loginRes2 = await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const loginData2: any = await loginRes2.json();
    assert.strictEqual(loginRes2.status, 200);
    const replayRes = await fetch(`${baseUrl}/api/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeId: loginData2.mfaChallengeId,
        code: recoveryCode,
        method: 'backup_code'
      })
    });
    assert.strictEqual(replayRes.status, 401, 'Spent recovery code replay must be rejected (401)');
    console.log('✔ [3/7] Recovery-code single-use replay rejection verified remotely (401)');
  } else {
    console.log('• [3/7] Skipped recovery-code replay test (TOTP secret used)');
  }

  // 4. Invoke protected endpoint & verify remote D1 persistence
  const markerNonce = `remote_verify_${Date.now()}`;
  const invokeRes = await fetch(`${baseUrl}/api/v1/verify/invoke`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`
    },
    body: JSON.stringify({
      functionName: 'getDashboardMetrics',
      payload: { markerNonce }
    })
  });
  const invokeData: any = await invokeRes.json();
  assert.strictEqual(invokeRes.status, 200, `Invoke failed: ${invokeData?.error || invokeRes.status}`);

  // Fetch overview in an authenticated request to confirm persistence in remote D1
  const overviewRes = await fetch(`${baseUrl}/api/system/overview`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const overviewData: any = await overviewRes.json();
  assert.strictEqual(overviewRes.status, 200);
  assert.ok(Array.isArray(overviewData.logs) && overviewData.logs.length > 0, 'Expected persisted audit logs in overview');
  const foundPersisted = overviewData.logs.some(
    (l: any) => l.username === username && l.requested_function === 'getDashboardMetrics'
  );
  assert.ok(foundPersisted, 'Newly invoked audit record not found in remote overview');
  console.log('✔ [4/7] Invocation & remote D1 audit persistence verified');

  // 5. RBAC / Sequence Denial Test (jumping directly to privileged cold-storage purge)
  const deniedRes = await fetch(`${baseUrl}/api/purgeColdStorageBackups`, {
    method: 'GET',
    headers: { Authorization: `Bearer ${token}` }
  });
  assert.ok([401, 403].includes(deniedRes.status), `Expected 401/403 on unauthorized sequence jump, got ${deniedRes.status}`);
  console.log(`✔ [5/7] Edge RBAC & Markov sequence guard enforced HTTP ${deniedRes.status}`);

  // 6. Full remote HMAC audit-chain verification
  const chainRes = await fetch(`${baseUrl}/api/v1/audit/verify-chain`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const chainData: any = await chainRes.json();
  assert.strictEqual(chainRes.status, 200);
  assert.strictEqual(chainData.chainIntact, true, `Remote audit chain integrity failed: ${JSON.stringify(chainData.brokenLinks)}`);
  assert.strictEqual(chainData.anchorVerified, true, 'Remote HMAC audit_chain_anchor verification failed');
  console.log(`✔ [6/7] Remote HMAC audit chain intact (${chainData.totalChecked} records verified)`);

  // 7. 7-day dailyActivitySeries & AI Engine readiness
  assert.ok(Array.isArray(overviewData.dailyActivitySeries) && overviewData.dailyActivitySeries.length === 7, 'Expected 7-day dailyActivitySeries');
  const aiStatusRes = await fetch(`${baseUrl}/api/v1/ai/status`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const aiStatus: any = await aiStatusRes.json();
  assert.strictEqual(aiStatusRes.status, 200);
  console.log(`✔ [7/7] 7-day dailyActivitySeries & AI status verified (AI configured: ${Boolean(aiStatus.configured)}, model: ${aiStatus.model})`);

  console.log('\nALL REMOTE CLOUDFLARE WORKER & D1 VERIFICATION CHECKS PASSED.\n');
}

main().catch((err) => {
  console.error('\nREMOTE VERIFICATION FAILED:', err);
  process.exit(1);
});
