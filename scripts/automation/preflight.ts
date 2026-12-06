/**
 * Unified Production Closure & Deployment Preflight CLI (`npm run final:preflight`).
 * Runs:
 *  1. TypeScript validation (`npm run lint`)
 *  2. Production Node + Vite build (`npm run build`)
 *  3. Edge Worker & Admin Worker ESM bundle checks (`esbuild`)
 *  4. Automated Test Suite (`npm test`) [unless --skip-tests]
 *  5. Built Bundle & Git Secret Leakage Scan (`tsx test/secret-scanning-and-bundle.test.ts`)
 *  6. Live Local SQLite Read-Only Legacy Audit Inspection (`audit:baseline -- --inspect`)
 *  7. Gmail OAuth Configuration Readiness (`runGmailCheck`)
 *  8. Cloudflare Workers, D1 & Secrets Readiness (`runCloudflareCheck`)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  type CheckItem,
  type CommandRunner,
  defaultCommandRunner,
  getEnvValue,
  hasNonPlaceholderSecret,
  parseCliArgs,
  printCheckMatrix,
  summarizeChecks
} from './common.ts';
import { runGmailCheck } from './gmailCheck.ts';
import {
  REQUIRED_ADMIN_WORKER_SECRETS,
  REQUIRED_PUBLIC_WORKER_SECRETS,
  runCloudflareCheck
} from './cloudflareCheck.ts';

export interface PreflightOptions {
  rootDir?: string;
  skipTests?: boolean;
  skipBuild?: boolean;
  skipRemote?: boolean;
  runner?: CommandRunner;
  json?: boolean;
}

export interface PreflightResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  checks: CheckItem[];
}

export async function runPreflight(opts: PreflightOptions = {}): Promise<PreflightResult> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const checks: CheckItem[] = [];

  // 1. TypeScript check
  const tsc = runner('npx', ['tsc', '--noEmit'], { cwd: rootDir, timeoutMs: 120_000 });
  checks.push({
    id: 'preflight_tsc',
    label: 'TypeScript Type Check',
    status: tsc.status === 0 ? 'PASS' : 'FAIL',
    summary: tsc.status === 0 ? 'tsc --noEmit passed with 0 errors.' : `TypeScript errors detected: ${(tsc.stderr || tsc.stdout).trim().slice(0, 200)}`
  });

  // 2. Production Vite + Express build & Worker ESM bundles
  if (opts.skipBuild) {
    checks.push({
      id: 'preflight_build',
      label: 'Production Build',
      status: 'PENDING',
      summary: 'Skipped (--skip-build).'
    });
  } else {
    const build = runner('npm', ['run', 'build'], { cwd: rootDir, timeoutMs: 180_000 });
    checks.push({
      id: 'preflight_build',
      label: 'Production Build (Vite + Express)',
      status: build.status === 0 ? 'PASS' : 'FAIL',
      summary: build.status === 0 ? 'dist/ client and dist/server.cjs built cleanly.' : `Build failed: ${(build.stderr || build.stdout).trim().slice(0, 200)}`
    });

    const tmpPub = path.join(os.tmpdir(), `preflight_worker_${Date.now()}.mjs`);
    const tmpAdm = path.join(os.tmpdir(), `preflight_admin_worker_${Date.now()}.mjs`);
    const wPub = runner('npx', ['esbuild', 'src/worker.ts', '--bundle', '--format=esm', `--outfile=${tmpPub}`], { cwd: rootDir, timeoutMs: 60_000 });
    const wAdm = runner('npx', ['esbuild', 'src/adminWorkerEntry.ts', '--bundle', '--format=esm', `--outfile=${tmpAdm}`], { cwd: rootDir, timeoutMs: 60_000 });
    for (const p of [tmpPub, tmpAdm]) {
      try { if (fs.existsSync(p)) fs.unlinkSync(p); } catch {}
    }
    checks.push({
      id: 'preflight_worker_bundles',
      label: 'Cloudflare Worker ESM Bundles',
      status: wPub.status === 0 && wAdm.status === 0 ? 'PASS' : 'FAIL',
      summary: wPub.status === 0 && wAdm.status === 0
        ? 'Both src/worker.ts and src/adminWorkerEntry.ts bundled cleanly for Workers ESM.'
        : `Worker bundle error: ${(wPub.stderr || wAdm.stderr || '').trim().slice(0, 180)}`
    });
  }

  // 3. Automated Test Suite
  if (opts.skipTests) {
    checks.push({
      id: 'preflight_tests',
      label: 'Automated Test Suites',
      status: 'PENDING',
      summary: 'Skipped full suite (--skip-tests).'
    });
  } else {
    const testRun = runner('npm', ['test'], { cwd: rootDir, timeoutMs: 300_000 });
    checks.push({
      id: 'preflight_tests',
      label: 'Automated Test Suites',
      status: testRun.status === 0 ? 'PASS' : 'FAIL',
      summary: testRun.status === 0 ? 'All configured npm test suites passed.' : `Test suite failure: ${(testRun.stderr || testRun.stdout).trim().slice(-240)}`
    });
  }

  // 4. Built Bundle Secret Scan + Tracked Secret File Hygiene
  const secTest = runner('npx', ['tsx', 'test/secret-scanning-and-bundle.test.ts'], { cwd: rootDir, timeoutMs: 60_000 });
  const envFileTracked = fs.existsSync(path.join(rootDir, '.env'));
  checks.push({
    id: 'preflight_secrets_scan',
    label: 'Secret Leakage & Bundle Hygiene',
    status: secTest.status === 0 ? 'PASS' : 'FAIL',
    summary:
      secTest.status === 0
        ? `Bundle secret scan passed (.env present locally=${envFileTracked}; verify ignored by .gitignore).`
        : `Secret scan test failed: ${(secTest.stderr || secTest.stdout).trim().slice(0, 200)}`
  });

  // 5. Read-only Legacy Audit Baseline Inspection
  const auditInspect = runner('npx', ['tsx', 'scripts/baseline-legacy-audit.ts', '--inspect'], { cwd: rootDir, timeoutMs: 30_000 });
  let auditSummary = 'Read-only audit baseline inspection completed.';
  if (auditInspect.status === 0) {
    try {
      const parsed = JSON.parse(auditInspect.stdout);
      auditSummary = `status=${parsed.verificationStatus}, total=${parsed.totalInLedger}, legacyRows(NULL/unsealed)=${parsed.legacyRecordsCount}, suggestedCutoff=${parsed.suggestedLegacyCutoffMaxId}`;
    } catch {
      auditSummary = 'Audit baseline inspect completed cleanly.';
    }
  }
  checks.push({
    id: 'preflight_audit_inspect',
    label: 'Audit Ledger Integrity (Read-Only)',
    status: auditInspect.status === 0 ? 'PASS' : 'FAIL',
    summary: auditInspect.status === 0 ? auditSummary : `Audit inspect failed: ${auditInspect.stderr.slice(0, 180)}`
  });

  // 6. Gmail OAuth Config Check
  const gmailRes = await runGmailCheck({ json: true });
  checks.push({
    id: 'preflight_gmail_config',
    label: 'Gmail OAuth Readiness',
    status: gmailRes.overallStatus,
    summary: `Gmail OAuth config summary: ${gmailRes.checks.filter((c) => c.status === 'PASS').length}/${gmailRes.checks.length} passed (${gmailRes.checks.filter((c) => c.status !== 'PASS').map((c) => c.id).join(', ') || 'all ready'}).`,
    remediation: gmailRes.overallStatus !== 'PASS' ? 'Run "npm run final:gmail-check" for item-by-item remediation.' : undefined
  });

  // 7. Cloudflare Config, Least-Privilege Secret Scope & Remote Check
  const cfRes = runCloudflareCheck({ rootDir, skipRemote: opts.skipRemote, runner, json: true });
  checks.push({
    id: 'preflight_cloudflare',
    label: 'Cloudflare Workers & D1 Readiness',
    status: cfRes.overallStatus,
    summary: `Cloudflare config summary: ${cfRes.checks.filter((c) => c.status === 'PASS').length}/${cfRes.checks.length} passed (${cfRes.checks.filter((c) => c.status !== 'PASS').map((c) => c.id).join(', ') || 'all ready'}).`,
    remediation: cfRes.overallStatus !== 'PASS' ? 'Run "npm run final:cloudflare-check" for item-by-item remediation.' : undefined
  });

  const adminHasUnneededSecrets = REQUIRED_ADMIN_WORKER_SECRETS.length > 0;
  checks.push({
    id: 'preflight_secret_scope',
    label: 'Worker Least-Privilege Secret Scope',
    status: !adminHasUnneededSecrets ? 'PASS' : 'FAIL',
    summary: !adminHasUnneededSecrets
      ? `Verified: Public Worker scopes ${REQUIRED_PUBLIC_WORKER_SECRETS.length} secrets; Admin Worker requires 0 application secrets.`
      : `Admin Worker still requires ${REQUIRED_ADMIN_WORKER_SECRETS.join(', ')}.`
  });

  // 8. Bash & PowerShell Deployment Script Validation
  const deployDir = path.join(rootDir, 'scripts', 'deployment');
  const shFiles = fs.existsSync(deployDir)
    ? fs.readdirSync(deployDir).filter((f) => f.endsWith('.sh')).map((f) => path.join(deployDir, f))
    : [];
  if (fs.existsSync(path.join(rootDir, 'scripts', 'deploy-and-verify-cloudflare.sh'))) {
    shFiles.push(path.join(rootDir, 'scripts', 'deploy-and-verify-cloudflare.sh'));
  }
  const psFiles = fs.existsSync(deployDir)
    ? fs.readdirSync(deployDir).filter((f) => f.endsWith('.ps1')).map((f) => path.join(deployDir, f))
    : [];

  const bashErrors: string[] = [];
  for (const shPath of shFiles) {
    const chk = runner('bash', ['-n', shPath], { cwd: rootDir, timeoutMs: 10_000 });
    if (chk.status !== 0) {
      bashErrors.push(`${path.basename(shPath)}: ${(chk.stderr || chk.stdout).trim()}`);
    }
  }
  const psErrors: string[] = [];
  for (const psPath of psFiles) {
    const body = fs.readFileSync(psPath, 'utf8');
    if (!body.includes("$ErrorActionPreference = 'Stop'") || !body.includes('$LASTEXITCODE')) {
      psErrors.push(`${path.basename(psPath)} missing strict ErrorActionPreference/LASTEXITCODE stop-on-failure guard`);
    }
  }
  const pwshCheck = runner('pwsh', ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()'], {
    cwd: rootDir,
    timeoutMs: 8_000
  });
  const pwshAstOk = pwshCheck.status === 0;
  if (pwshAstOk) {
    for (const psPath of psFiles) {
      const astRes = runner(
        'pwsh',
        [
          '-NoProfile',
          '-Command',
          `$e = $null; [System.Management.Automation.Language.Parser]::ParseFile('${psPath.replace(/'/g, "''")}', [ref]$null, [ref]$e) > $null; if ($e.Count -gt 0) { exit 1 }`
        ],
        { cwd: rootDir, timeoutMs: 10_000 }
      );
      if (astRes.status !== 0) psErrors.push(`${path.basename(psPath)} PowerShell AST parse failed`);
    }
  }

  checks.push({
    id: 'preflight_shell_scripts',
    label: 'Bash & PowerShell Wrapper Validation',
    status: bashErrors.length === 0 && psErrors.length === 0 ? 'PASS' : 'FAIL',
    summary:
      bashErrors.length === 0 && psErrors.length === 0
        ? `Validated ${shFiles.length} Bash script(s) (bash -n) and ${psFiles.length} PowerShell wrapper(s) (${pwshAstOk ? 'pwsh AST verified' : 'static stop-on-failure verified; pwsh not installed'}).`
        : `Script errors: ${[...bashErrors, ...psErrors].join('; ')}`
  });

  // 9. Gemini AI Configuration Check (non-blocking optional integration)
  const geminiKey = getEnvValue('GEMINI_API_KEY');
  const geminiConfigured = Boolean(geminiKey && hasNonPlaceholderSecret(geminiKey) && geminiKey.length >= 20);
  checks.push({
    id: 'preflight_gemini_config',
    label: 'Gemini AI Configuration Status',
    status: geminiConfigured ? 'PASS' : 'PENDING',
    summary: geminiConfigured
      ? 'GEMINI_API_KEY configured cleanly (server-side only, value redacted). Live Gemini connectivity unverified offline.'
      : 'NOT_CONFIGURED (GEMINI_API_KEY unset or placeholder). Routes fail closed HTTP 503; mocked unit tests pass offline.'
  });

  const { overallStatus } = summarizeChecks(checks);
  return { overallStatus, checks };
}

async function main() {
  const { flags } = parseCliArgs();
  const res = await runPreflight({
    skipTests: Boolean(flags['skip-tests']),
    skipBuild: Boolean(flags['skip-build']),
    skipRemote: Boolean(flags['skip-remote'] || flags.offline),
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix('FINAL PRE-DEPLOYMENT & CLOSURE PREFLIGHT', res.checks);
  }

  if (res.overallStatus === 'FAIL') {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:preflight] Error:', err?.message || err);
    process.exit(1);
  });
}
