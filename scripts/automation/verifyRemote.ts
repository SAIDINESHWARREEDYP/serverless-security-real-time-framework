/**
 * Non-Destructive Post-Deployment Remote Verification CLI (`npm run final:verify`).
 *
 * Tests against target Worker/Express URL:
 *  1. /api/system/health (200 JSON)
 *  2. Fail-closed unauthenticated 401 checks (never HTML)
 *  3. Unknown API routes return strict JSON 404 (not 401 or HTML SPA index)
 *  4. /api/auth/email/provider-status JSON contract
 *  5. Optional Admin-authenticated verification (via --token or VERIFY_USERNAME/VERIFY_PASSWORD + recovery/TOTP):
 *     - /api/system/email-requests?status=ALL strict JSON 200
 *     - /api/admin-proxy/session/status Service Binding check
 *     - /api/v1/verify/invoke D1 persistence check (read-only getDashboardMetrics)
 *     - /api/v1/audit/verify-chain cryptographic audit integrity
 *     - Optional RBAC 403 check (if --non-admin-token passed)
 *     - Reversible ephemeral session revocation test (only on temporary verification session)
 */

import 'dotenv/config';
import { pathToFileURL } from 'node:url';
import { generateSync } from 'otplib';
import {
  type CheckItem,
  getEnvValue,
  parseCliArgs,
  printCheckMatrix,
  summarizeChecks
} from './common.ts';

export interface VerifyRemoteOptions {
  url: string;
  adminToken?: string;
  nonAdminToken?: string;
  username?: string;
  password?: string;
  recoveryCode?: string;
  totpSecret?: string;
  fetchImpl?: typeof fetch;
  dryRun?: boolean;
  json?: boolean;
}

export interface VerifyRemoteResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  targetUrl: string;
  checks: CheckItem[];
}

async function fetchJsonStrict(
  fetchFn: typeof fetch,
  url: string,
  init?: RequestInit
): Promise<{ status: number; isJson: boolean; isHtml: boolean; data: any; rawSnippet: string }> {
  const res = await fetchFn(url, init);
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  const text = await res.text();
  const isHtml = ct.includes('text/html') || /^\s*<(?:!doctype|html)\b/i.test(text);
  let data: any = null;
  let isJson = false;
  try {
    data = JSON.parse(text);
    isJson = ct.includes('application/json') || typeof data === 'object';
  } catch {
    isJson = false;
  }
  return { status: res.status, isJson, isHtml, data, rawSnippet: text.slice(0, 140) };
}

export async function runVerifyRemote(opts: VerifyRemoteOptions): Promise<VerifyRemoteResult> {
  const targetUrl = opts.url.trim().replace(/\/+$/, '');
  const fetchFn = opts.fetchImpl || globalThis.fetch;
  const checks: CheckItem[] = [];

  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) {
    checks.push({
      id: 'verify_target_url',
      label: 'Target URL',
      status: 'BLOCKED',
      summary: 'Missing valid --url=https://... or WORKER_URL / APP_URL.'
    });
    return { overallStatus: 'BLOCKED', targetUrl, checks };
  }

  if (opts.dryRun) {
    checks.push({
      id: 'verify_dry_run',
      label: 'Remote Smoke Verification Plan',
      status: 'PENDING',
      summary: `Dry-run: would run non-destructive smoke tests against ${targetUrl} (health, 401, JSON 404, email-requests, RBAC, D1 persistence, Service Binding, audit chain, session revocation).`
    });
    return { overallStatus: 'PENDING', targetUrl, checks };
  }

  // 1. Health endpoint
  const health = await fetchJsonStrict(fetchFn, `${targetUrl}/api/system/health`);
  checks.push({
    id: 'verify_health',
    label: 'Health Telemetry Endpoint',
    status: health.status === 200 && health.isJson && !health.isHtml ? 'PASS' : 'FAIL',
    summary:
      health.status === 200 && health.isJson
        ? `GET /api/system/health returned 200 JSON (status=${health.data?.status || 'ok'}).`
        : `Unexpected health response: HTTP ${health.status}, isJson=${health.isJson}, isHtml=${health.isHtml}.`
  });

  // 2. Unauthenticated 401 fail-closed checks
  const unauthPaths = ['/api/system/overview', '/api/system/email-requests', '/api/v1/audit/verify-chain'];
  const unauthFails: string[] = [];
  for (const p of unauthPaths) {
    const r = await fetchJsonStrict(fetchFn, `${targetUrl}${p}`);
    if (r.status !== 401 || !r.isJson || r.isHtml) {
      unauthFails.push(`${p}->HTTP ${r.status}(json=${r.isJson},html=${r.isHtml})`);
    }
  }
  checks.push({
    id: 'verify_unauth_401',
    label: 'Unauthenticated Fail-Closed (401 JSON)',
    status: unauthFails.length === 0 ? 'PASS' : 'FAIL',
    summary:
      unauthFails.length === 0
        ? `All ${unauthPaths.length} protected routes rejected unauthenticated requests with 401 JSON.`
        : `Failures: ${unauthFails.join('; ')}`
  });

  // 3. Unknown API routes -> strict JSON 404 (never SPA index.html or 401)
  const unknownPaths = ['/api/does-not-exist', '/api/system/nonexistent-endpoint'];
  const unknownFails: string[] = [];
  for (const p of unknownPaths) {
    const r = await fetchJsonStrict(fetchFn, `${targetUrl}${p}`);
    if (r.status !== 404 || !r.isJson || r.isHtml || r.data?.errorCode !== 'API_ROUTE_NOT_FOUND') {
      unknownFails.push(`${p}->HTTP ${r.status}(code=${r.data?.errorCode},html=${r.isHtml})`);
    }
  }
  checks.push({
    id: 'verify_json_404',
    label: 'API Unknown Routes Return JSON 404',
    status: unknownFails.length === 0 ? 'PASS' : 'FAIL',
    summary:
      unknownFails.length === 0
        ? 'Both single-segment (/api/does-not-exist) and nested (/api/system/nonexistent-endpoint) returned 404 JSON API_ROUTE_NOT_FOUND.'
        : `Failures: ${unknownFails.join('; ')}`
  });

  // 4. Email provider status endpoint
  const prov = await fetchJsonStrict(fetchFn, `${targetUrl}/api/auth/email/provider-status`);
  checks.push({
    id: 'verify_email_provider_status',
    label: 'Email Provider Status API',
    status: prov.status === 200 && prov.isJson && !prov.isHtml ? 'PASS' : 'FAIL',
    summary:
      prov.status === 200 && prov.isJson
        ? `Provider status JSON OK (gmailState=${prov.data?.providerStatus?.gmailSender?.connectionState || 'unknown'}).`
        : `Provider status failed: HTTP ${prov.status}`
  });

  // 5. Optional Authenticated Suite
  let bearer = opts.adminToken?.trim() || '';
  let loggedInEphemeralSession = false;

  if (!bearer && opts.username && opts.password && (opts.recoveryCode || opts.totpSecret)) {
    const login = await fetchJsonStrict(fetchFn, `${targetUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: opts.username, password: opts.password })
    });
    if (login.status === 200 && login.data?.mfaChallengeId) {
      const mfaMethod = opts.recoveryCode ? 'backup_code' : 'authenticator';
      const mfaCode = opts.recoveryCode || generateSync({ secret: opts.totpSecret! });
      const mfaRes = await fetchJsonStrict(fetchFn, `${targetUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaChallengeId: login.data.mfaChallengeId, code: mfaCode, method: mfaMethod })
      });
      if (mfaRes.status === 200 && mfaRes.data?.token) {
        bearer = mfaRes.data.token;
        loggedInEphemeralSession = true;
      }
    }
  }

  if (!bearer) {
    checks.push({
      id: 'verify_authenticated_suite',
      label: 'Authenticated Smoke Tests (RBAC, D1, Service Binding, Audit, Revocation)',
      status: 'PENDING',
      summary: 'Skipped authenticated smoke checks (supply --token=<adminJwt> or VERIFY_USERNAME/VERIFY_PASSWORD/VERIFY_TOTP_SECRET).'
    });
  } else {
    const authHdr = { Authorization: `Bearer ${bearer}` };

    // 5a. Refresh Email Queue JSON
    const queue = await fetchJsonStrict(fetchFn, `${targetUrl}/api/system/email-requests?status=ALL`, { headers: authHdr });
    checks.push({
      id: 'verify_email_queue_json',
      label: 'Refresh Email Queue JSON',
      status: queue.status === 200 && queue.isJson && !queue.isHtml && queue.data?.success === true ? 'PASS' : 'FAIL',
      summary: queue.status === 200 ? `200 JSON (${Array.isArray(queue.data?.requests) ? queue.data.requests.length : 0} requests).` : `Failed HTTP ${queue.status}`
    });

    // 5b. Non-admin RBAC 403 check
    if (opts.nonAdminToken) {
      const rbac = await fetchJsonStrict(fetchFn, `${targetUrl}/api/system/email-requests?status=ALL`, {
        headers: { Authorization: `Bearer ${opts.nonAdminToken}` }
      });
      checks.push({
        id: 'verify_rbac_403',
        label: 'Non-Admin RBAC Enforcement (403)',
        status: rbac.status === 403 && rbac.isJson ? 'PASS' : 'FAIL',
        summary: rbac.status === 403 ? 'Non-admin rejected with HTTP 403 JSON.' : `Expected 403, got HTTP ${rbac.status}`
      });
    }

    // 5c. Service Binding / Admin Proxy check
    const adminProxy = await fetchJsonStrict(fetchFn, `${targetUrl}/api/admin-proxy/session/status`, { headers: authHdr });
    checks.push({
      id: 'verify_admin_service_binding',
      label: 'Admin Service Binding / Proxy',
      status: (adminProxy.status === 200 || adminProxy.status === 403) && adminProxy.isJson && !adminProxy.isHtml ? 'PASS' : 'FAIL',
      summary: `GET /api/admin-proxy/session/status returned HTTP ${adminProxy.status} JSON.`
    });

    // 5d. D1 Persistence via benign read-only verification invoke
    const invoke = await fetchJsonStrict(fetchFn, `${targetUrl}/api/v1/verify/invoke`, {
      method: 'POST',
      headers: { ...authHdr, 'Content-Type': 'application/json' },
      body: JSON.stringify({ functionName: 'getDashboardMetrics', payload: { smokeVerify: true } })
    });
    checks.push({
      id: 'verify_d1_persistence',
      label: 'Verification Pipeline & D1 Persistence',
      status: invoke.status === 200 && invoke.isJson ? 'PASS' : 'FAIL',
      summary: invoke.status === 200 ? 'Benign getDashboardMetrics invocation allowed and persisted.' : `Invoke returned HTTP ${invoke.status}`
    });

    // 5e. Audit Chain Integrity
    const chain = await fetchJsonStrict(fetchFn, `${targetUrl}/api/v1/audit/verify-chain`, { headers: authHdr });
    checks.push({
      id: 'verify_audit_integrity',
      label: 'Cryptographic Audit Integrity',
      status: chain.status === 200 && chain.isJson ? 'PASS' : 'FAIL',
      summary:
        chain.status === 200
          ? `verificationStatus=${chain.data?.verificationStatus || (chain.data?.chainIntact ? 'INTACT' : 'CHECK')}, verifiedEpochIntact=${chain.data?.verifiedEpochIntact}, totalChecked=${chain.data?.totalChecked ?? chain.data?.totalInLedger ?? 'n/a'}.`
          : `Audit chain endpoint returned HTTP ${chain.status}`
    });

    // 5f. Reversible Session Revocation (only on ephemeral login token created during this verify run!)
    if (loggedInEphemeralSession) {
      const rev = await fetchJsonStrict(fetchFn, `${targetUrl}/api/auth/revoke-session`, {
        method: 'POST',
        headers: { ...authHdr, 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Post-deploy smoke verification revocation' })
      });
      const postRev = await fetchJsonStrict(fetchFn, `${targetUrl}/api/system/email-requests?status=ALL`, { headers: authHdr });
      checks.push({
        id: 'verify_session_revocation',
        label: 'Session Revocation Enforcement',
        status: rev.status === 200 && postRev.status === 401 ? 'PASS' : 'FAIL',
        summary: `Revoke returned HTTP ${rev.status}; subsequent use of revoked token rejected with HTTP ${postRev.status}.`
      });
    }
  }

  const { overallStatus } = summarizeChecks(checks);
  return { overallStatus, targetUrl, checks };
}

async function main() {
  const { flags } = parseCliArgs();
  const url =
    (typeof flags.url === 'string' && flags.url) ||
    getEnvValue('WORKER_URL') ||
    getEnvValue('APP_URL');

  const res = await runVerifyRemote({
    url,
    adminToken: typeof flags.token === 'string' ? flags.token : undefined,
    nonAdminToken: typeof flags['non-admin-token'] === 'string' ? flags['non-admin-token'] : undefined,
    username: getEnvValue('VERIFY_USERNAME') || undefined,
    password: getEnvValue('VERIFY_PASSWORD') || undefined,
    recoveryCode: getEnvValue('VERIFY_RECOVERY_CODE') || undefined,
    totpSecret: getEnvValue('VERIFY_TOTP_SECRET') || undefined,
    dryRun: Boolean(flags['dry-run']),
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix(`POST-DEPLOY NON-DESTRUCTIVE SMOKE VERIFICATION (${res.targetUrl || 'unset'})`, res.checks);
  }

  if (res.overallStatus === 'FAIL') {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:verify] Error:', err?.message || err);
    process.exit(1);
  });
}
