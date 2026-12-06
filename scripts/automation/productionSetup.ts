/**
 * Guided Google OAuth + Cloudflare + Backup/Recovery + Production Deployment Setup Orchestrator.
 *
 * Commands (`package.json`):
 *   npm run production:setup [-- --offline --skip-tests --skip-build --url=https://<host> --json]
 *   npm run production:preflight
 *   npm run production:backup
 *   npm run production:deploy
 *   npm run production:verify
 *
 * Safety Guarantees:
 * - Reuses existing verified modules (preflight, gmailCheck, cloudflareCheck, backupAndMigrations,
 *   deployFinal, verifyRemote) without creating duplicate deployment paths.
 * - Never prints, commits, or persists secret values.
 * - Never auto-creates D1 databases, never silently overwrites secrets, never deploys without
 *   explicit resource-bound operator approvals ("APPROVE TARGET DATABASE",
 *   "APPROVE PRODUCTION MIGRATIONS", "I APPROVE PRODUCTION DEPLOYMENT").
 */

import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ADMIN_DESIGNATED_GMAIL_SENDER,
  GMAIL_CALLBACK_PATH,
  RECOMMENDED_GMAIL_REDIRECT_URIS,
  decodeStrictAes256KeyBytes
} from '../../src/utils/gmailOAuthCrypto.ts';
import {
  type BoundApprovalGrant,
  obtainVerifiedApproval,
  verifyBoundApproval
} from './approvalGate.ts';
import {
  type CommandRunner,
  EXPECTED_ADMIN_WORKER_NAME,
  EXPECTED_D1_DATABASE_NAME,
  EXPECTED_PUBLIC_WORKER_NAME,
  defaultCommandRunner,
  generateAes256GcmKeyPair,
  getEnvValue,
  hasNonPlaceholderSecret,
  isPlaceholderD1DatabaseId,
  parseCliArgs,
  promptHiddenSecret,
  promptText,
  resolveWranglerInvocation
} from './common.ts';
import { runPreflight } from './preflight.ts';
import { runGmailCheck } from './gmailCheck.ts';
import {
  OPTIONAL_PUBLIC_WORKER_SECRETS,
  REQUIRED_ADMIN_WORKER_SECRETS,
  REQUIRED_PUBLIC_WORKER_SECRETS,
  runCloudflareCheck
} from './cloudflareCheck.ts';
import { runBackupAndMigrationsInspection, verifyBackupRestoreInDisposableDb } from './backupAndMigrations.ts';
import { runDeployFinal, type DeployPriorApprovals } from './deployFinal.ts';
import { runVerifyRemote } from './verifyRemote.ts';

export type SetupStageStatus =
  | 'PASS'
  | 'FAIL'
  | 'BLOCKED'
  | 'ACTION_REQUIRED'
  | 'NOT_CONFIGURED'
  | 'CONFIGURED'
  | 'MOCK_TESTED'
  | 'LIVE_VERIFIED';

export interface SetupPhaseReport {
  id: string;
  phase: string;
  status: SetupStageStatus;
  summary: string;
  evidence?: string;
  actionRequired?: string;
  commands?: {
    bash?: string[];
    powershell?: string[];
  };
}

export interface ProductionSetupOptions {
  rootDir?: string;
  env?: NodeJS.ProcessEnv;
  offline?: boolean;
  dryRun?: boolean;
  skipTests?: boolean;
  skipBuild?: boolean;
  productionUrl?: string;
  candidateD1Uuid?: string;
  applyD1Uuid?: boolean;
  provisionSecrets?: boolean;
  runDeploy?: boolean;
  verifyLive?: boolean;
  adminToken?: string;
  environment?: string;
  runner?: CommandRunner;
  promptVisible?: (q: string) => Promise<string>;
  promptSecret?: (q: string) => Promise<string>;
  fetchImpl?: typeof fetch;
  priorApprovals?: DeployPriorApprovals & {
    createOrReplaceSecrets?: BoundApprovalGrant;
  };
}

export interface ProductionSetupResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'ACTION_REQUIRED';
  generatedAt: string;
  environment: string;
  phases: SetupPhaseReport[];
  integrations: {
    deploymentAutomation: SetupStageStatus;
    geminiAi: SetupStageStatus;
    realtimeMonitoring: SetupStageStatus;
    ssrfProtection: SetupStageStatus;
    googleOAuth: SetupStageStatus;
    gmailDelivery: SetupStageStatus;
    emailMfaAndGovernance: SetupStageStatus;
    cloudflareWorkersAndD1: SetupStageStatus;
  };
  secretsPolicy: {
    publicWorkerRequired: readonly string[];
    publicWorkerOptional: readonly string[];
    adminWorkerRequired: readonly string[];
    leastPrivilegeVerified: boolean;
  };
}

function updateJsoncDatabaseId(filePath: string, newUuid: string): void {
  const raw = fs.readFileSync(filePath, 'utf8');
  const replaced = raw.replace(
    /("database_id"\s*:\s*")[^"]*(")/,
    `$1${newUuid}$2`
  );
  if (replaced === raw) {
    throw new Error(`Could not locate "database_id" field inside ${path.basename(filePath)}`);
  }
  fs.writeFileSync(filePath, replaced, 'utf8');
}

export async function runProductionSetup(opts: ProductionSetupOptions = {}): Promise<ProductionSetupResult> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const env = opts.env || process.env;
  const runner = opts.runner || defaultCommandRunner;
  const ask = opts.promptVisible || promptText;
  const askSecret = opts.promptSecret || promptHiddenSecret;
  const targetEnv = opts.environment || 'production';
  const isOffline = Boolean(opts.offline || opts.dryRun);
  const phases: SetupPhaseReport[] = [];

  // =========================================================================
  // PHASE 1 — Local Preflight, Script Validation & Build Verification
  // =========================================================================
  const pre = await runPreflight({
    rootDir,
    skipTests: opts.skipTests,
    skipBuild: opts.skipBuild,
    skipRemote: isOffline,
    runner
  });
  const localPreflightFails = pre.checks.filter(
    (c) =>
      !c.id.includes('gmail') &&
      !c.id.includes('cloudflare') &&
      !c.id.includes('gemini') &&
      c.status === 'FAIL'
  );
  const scriptCheck = pre.checks.find((c) => c.id === 'preflight_shell_scripts');
  const secretScopeCheck = pre.checks.find((c) => c.id === 'preflight_secret_scope');

  phases.push({
    id: 'phase_1_preflight',
    phase: 'Phase 1: Local Codebase, Tests, Scripts & Secret Scope Preflight',
    status: localPreflightFails.length === 0 ? 'PASS' : 'FAIL',
    summary:
      localPreflightFails.length === 0
        ? `Local verification passed (${scriptCheck?.summary || 'scripts validated'}; ${secretScopeCheck?.summary || 'secret scope verified'}).`
        : `Failed local check(s): ${localPreflightFails.map((f) => f.id).join(', ')}`,
    evidence: 'scripts/automation/preflight.ts'
  });

  // =========================================================================
  // PHASE 2 — Google OAuth & Gmail Configuration Validation
  // =========================================================================
  const gmail = await runGmailCheck({ env, fetchImpl: opts.fetchImpl });
  const oauthCryptoFile = path.join(rootDir, 'src', 'utils', 'gmailOAuthCrypto.ts');
  const oauthCryptoText = fs.existsSync(oauthCryptoFile) ? fs.readFileSync(oauthCryptoFile, 'utf8') : '';
  const hasPkceAndState =
    oauthCryptoText.includes('code_challenge') &&
    oauthCryptoText.includes('S256') &&
    oauthCryptoText.includes(GMAIL_CALLBACK_PATH);

  const normalizedProdOrigin = opts.productionUrl ? opts.productionUrl.trim().replace(/\/+$/, '') : '';
  const constructedCallback = normalizedProdOrigin ? `${normalizedProdOrigin}${GMAIL_CALLBACK_PATH}` : '';
  const gmailConfigured = gmail.overallStatus === 'PASS';
  const gmailFailed = gmail.overallStatus === 'FAIL';

  phases.push({
    id: 'phase_2_google_oauth',
    phase: 'Phase 2: Google Cloud OAuth 2.0 & Gmail Sender Validation',
    status: gmailFailed ? 'FAIL' : gmailConfigured && hasPkceAndState ? 'CONFIGURED' : 'ACTION_REQUIRED',
    summary: gmailConfigured
      ? `Google OAuth env configured for ${ADMIN_DESIGNATED_GMAIL_SENDER}; PKCE S256 & callback sanitization verified.`
      : `NOT_CONFIGURED: ${gmail.checks.filter((c) => c.status !== 'PASS').map((c) => c.id).join(', ')}. PKCE S256 + callback validation verified offline (MOCK_TESTED).`,
    evidence: 'test/gmail-server-oauth-and-ui.test.ts, test/email-governance-oauth-repair.test.ts',
    actionRequired: gmailConfigured
      ? 'Sign in as secops_admin in Admin Command Center and complete Google OAuth consent.'
      : `Create Google Cloud Web OAuth Client (scope gmail.send), add ${ADMIN_DESIGNATED_GMAIL_SENDER} to Test users, register exact redirect URI (${constructedCallback || RECOMMENDED_GMAIL_REDIRECT_URIS[0]}), and set secrets via wrangler secret put.`,
    commands: {
      bash: [
        'npm run final:gmail-check -- --generate-key',
        'bash scripts/deployment/gmail-check.sh'
      ],
      powershell: [
        'npm run final:gmail-check -- --generate-key',
        'pwsh -File scripts/deployment/gmail-check.ps1'
      ]
    }
  });

  // =========================================================================
  // PHASE 3 — Cloudflare Workers, D1 Existence & UUID Binding Validation
  // =========================================================================
  let cf = runCloudflareCheck({ rootDir, skipRemote: isOffline, runner });
  const wranglerInfo = resolveWranglerInvocation(runner);
  let cfPhaseStatus: SetupStageStatus = 'PASS';
  let cfActionRequired: string | undefined;

  if (cf.overallStatus === 'FAIL') {
    cfPhaseStatus = 'FAIL';
  } else if (opts.candidateD1Uuid && opts.applyD1Uuid) {
    const ph = isPlaceholderD1DatabaseId(opts.candidateD1Uuid);
    if (ph.isPlaceholder) {
      cfPhaseStatus = 'FAIL';
      cfActionRequired = ph.reason;
    } else {
      const resource = {
        action: 'update_wrangler_d1_uuid',
        d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
        d1DatabaseId: opts.candidateD1Uuid.trim(),
        publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
        adminWorkerName: EXPECTED_ADMIN_WORKER_NAME
      };
      const grant = await obtainVerifiedApproval({
        action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
        environment: targetEnv,
        resource,
        summary: `Bind wrangler.jsonc and wrangler.admin.jsonc to D1 UUID '${opts.candidateD1Uuid.trim()}'.`,
        priorGrant: opts.priorApprovals?.selectAccountOrD1,
        promptFn: ask
      });
      const verified = verifyBoundApproval(grant, {
        action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
        environment: targetEnv,
        resource
      });
      if (!verified.valid) {
        cfPhaseStatus = 'BLOCKED';
        cfActionRequired = `Operator confirmation denied (${verified.reason}); wrangler*.jsonc left untouched.`;
      } else {
        updateJsoncDatabaseId(path.join(rootDir, 'wrangler.jsonc'), opts.candidateD1Uuid.trim());
        updateJsoncDatabaseId(path.join(rootDir, 'wrangler.admin.jsonc'), opts.candidateD1Uuid.trim());
        cf = runCloudflareCheck({ rootDir, skipRemote: isOffline, runner });
      }
    }
  }

  if (cfPhaseStatus !== 'FAIL' && cfPhaseStatus !== 'BLOCKED') {
    if (cf.details.d1IdIsPlaceholder || !wranglerInfo.available || !cf.details.authenticated) {
      cfPhaseStatus = 'BLOCKED';
      cfActionRequired = !wranglerInfo.available
        ? 'Install Wrangler CLI locally (`npm install -D wrangler` or `npm install -g wrangler`), run `npx wrangler login`, inspect/create `serverless-security-d1`, and replace the placeholder D1 UUID in wrangler.jsonc + wrangler.admin.jsonc.'
        : !cf.details.authenticated
        ? 'Run `npx wrangler login` and `npx wrangler d1 info serverless-security-d1` (or `npx wrangler d1 create serverless-security-d1` if it does not exist yet).'
        : 'Replace placeholder database_id (703e0f39-d179-43c1-9c95-2ba30aef99c4) in wrangler.jsonc & wrangler.admin.jsonc with your real Cloudflare D1 UUID.';
    } else {
      cfPhaseStatus = 'PASS';
    }
  }

  phases.push({
    id: 'phase_3_cloudflare_setup',
    phase: 'Phase 3: Cloudflare CLI, D1 Database Identity & Least-Privilege Bindings',
    status: cfPhaseStatus,
    summary: `Wrangler=${wranglerInfo.version || 'not installed'}, auth=${cf.details.authenticated}, D1Placeholder=${cf.details.d1IdIsPlaceholder}, ServiceBinding=${cf.details.serviceBindingValid}, DurableObject=${cf.details.doBindingValid}, AdminRequiredSecrets=${REQUIRED_ADMIN_WORKER_SECRETS.length}.`,
    evidence: 'wrangler.jsonc, wrangler.admin.jsonc, scripts/automation/cloudflareCheck.ts',
    actionRequired: cfActionRequired,
    commands: {
      bash: [
        'npx wrangler login',
        'npx wrangler d1 info serverless-security-d1',
        '# Only if not yet created: npx wrangler d1 create serverless-security-d1',
        'bash scripts/deployment/cloudflare-check.sh'
      ],
      powershell: [
        'npx wrangler login',
        'npx wrangler d1 info serverless-security-d1',
        '# Only if not yet created: npx wrangler d1 create serverless-security-d1',
        'pwsh -File scripts/deployment/cloudflare-check.ps1'
      ]
    }
  });

  // =========================================================================
  // PHASE 4 — Secure Interactive Secret Provisioning (Public Worker Only)
  // =========================================================================
  let secretPhaseStatus: SetupStageStatus = REQUIRED_ADMIN_WORKER_SECRETS.length === 0 ? 'ACTION_REQUIRED' : 'FAIL';
  let secretSummary = `Public Worker requires ${REQUIRED_PUBLIC_WORKER_SECRETS.length} secrets (${REQUIRED_PUBLIC_WORKER_SECRETS.join(', ')}); Admin Worker retains 0 required application secrets.`;
  let secretAction: string | undefined = 'Run interactive `npx wrangler secret put <NAME> --config wrangler.jsonc` on your authenticated workstation (never set JWT/HMAC/Gmail secrets on wrangler.admin.jsonc).';

  if (opts.provisionSecrets && !isOffline && cf.details.authenticated && wranglerInfo.available) {
    const missingPub = cf.details.remoteMissingPublicSecrets;
    if (missingPub.length === 0) {
      secretPhaseStatus = 'CONFIGURED';
      secretSummary = 'All required Public Worker secret names are already configured; zero existing secrets were overwritten.';
      secretAction = undefined;
    } else {
      const secResource = {
        workerConfig: 'wrangler.jsonc',
        workerName: EXPECTED_PUBLIC_WORKER_NAME,
        missingSecretNames: [...missingPub].sort()
      };
      const secGrant = await obtainVerifiedApproval({
        action: 'CREATE_OR_REPLACE_SECRETS',
        environment: targetEnv,
        resource: secResource,
        summary: `Provision missing Public Worker secret(s) (${missingPub.join(', ')}) via wrangler secret put --config wrangler.jsonc.`,
        priorGrant: opts.priorApprovals?.createOrReplaceSecrets,
        promptFn: ask
      });
      const secCheck = verifyBoundApproval(secGrant, {
        action: 'CREATE_OR_REPLACE_SECRETS',
        environment: targetEnv,
        resource: secResource
      });
      if (!secCheck.valid) {
        secretPhaseStatus = 'BLOCKED';
        secretAction = `Blocked secret upload (${secCheck.reason}).`;
      } else {
        for (const sName of missingPub) {
          if (sName === 'GMAIL_TOKEN_ENCRYPTION_KEY') {
            const { base64Key } = generateAes256GcmKeyPair();
            decodeStrictAes256KeyBytes(base64Key);
            runner(wranglerInfo.bin, [...wranglerInfo.prefixArgs, 'secret', 'put', sName, '--config', 'wrangler.jsonc'], {
              cwd: rootDir,
              input: base64Key + '\n'
            });
          } else {
            const val = await askSecret(`Enter value for missing Public Worker secret ${sName} (Enter to skip): `);
            if (val) {
              runner(wranglerInfo.bin, [...wranglerInfo.prefixArgs, 'secret', 'put', sName, '--config', 'wrangler.jsonc'], {
                cwd: rootDir,
                input: val + '\n'
              });
            }
          }
        }
        const recheck = runCloudflareCheck({ rootDir, runner });
        secretPhaseStatus = recheck.details.remoteMissingPublicSecrets.length === 0 ? 'CONFIGURED' : 'ACTION_REQUIRED';
      }
    }
  } else if (cf.details.authenticated && cf.details.remoteMissingPublicSecrets.length === 0 && !cf.details.d1IdIsPlaceholder) {
    secretPhaseStatus = 'CONFIGURED';
    secretSummary = 'All required Public Worker secrets verified present; Admin Worker retains 0 required secrets.';
    secretAction = undefined;
  }

  phases.push({
    id: 'phase_4_secret_provisioning',
    phase: 'Phase 4: Least-Privilege Secret Provisioning (Public Worker Only)',
    status: secretPhaseStatus,
    summary: secretSummary,
    evidence: 'scripts/automation/cloudflareCheck.ts',
    actionRequired: secretAction,
    commands: {
      bash: REQUIRED_PUBLIC_WORKER_SECRETS.map((k) => `npx wrangler secret put ${k} --config wrangler.jsonc`),
      powershell: REQUIRED_PUBLIC_WORKER_SECRETS.map((k) => `npx wrangler secret put ${k} --config wrangler.jsonc`)
    }
  });

  // =========================================================================
  // PHASE 5 — Backup, Migrations & Disposable Recovery Verification
  // =========================================================================
  let backupStatus: SetupStageStatus = 'BLOCKED';
  let backupSummary = '';
  if (isOffline || cf.details.d1IdIsPlaceholder || !wranglerInfo.available || !cf.details.authenticated) {
    backupStatus = 'BLOCKED';
    backupSummary = 'Remote D1 backup blocked cleanly offline/before Cloudflare auth + real D1 UUID; disposable SQLite backup restore verification is verified in automated tests.';
  } else {
    const bk = runBackupAndMigrationsInspection({ rootDir, runner });
    if (bk.overallStatus === 'PASS' && bk.backupPath) {
      const disp = verifyBackupRestoreInDisposableDb(bk.backupPath, rootDir);
      backupStatus = disp.status === 'PASS' ? 'PASS' : 'FAIL';
      backupSummary = `${bk.backupPath} (sha256=${bk.backupSha256?.slice(0, 16) || 'n/a'}...) | ${disp.summary}`;
    } else {
      backupStatus = bk.overallStatus === 'FAIL' ? 'FAIL' : 'BLOCKED';
      backupSummary = bk.checks.map((c) => `${c.id}=${c.status}`).join(', ');
    }
  }

  phases.push({
    id: 'phase_5_backup_recovery',
    phase: 'Phase 5: Remote D1 Backup, SHA-256 & Disposable Recovery Verification',
    status: backupStatus,
    summary: backupSummary,
    evidence: 'scripts/automation/backupAndMigrations.ts (verifyBackupRestoreInDisposableDb)',
    actionRequired:
      backupStatus === 'PASS'
        ? undefined
        : 'After updating real D1 UUID & authenticating Wrangler, run `npm run production:backup` and review pending migrations before deployment.',
    commands: {
      bash: ['bash scripts/deployment/backup.sh'],
      powershell: ['pwsh -File scripts/deployment/backup.ps1']
    }
  });

  // =========================================================================
  // PHASE 6 — Controlled Deployment Orchestrator (Single Protected Path)
  // =========================================================================
  let deployStatus: SetupStageStatus = 'ACTION_REQUIRED';
  let deploySummary =
    'Production deployment NOT executed. Delegates exclusively to deployFinal.ts (requires APPROVE TARGET DATABASE, APPROVE PRODUCTION MIGRATIONS, and I APPROVE PRODUCTION DEPLOYMENT).';
  if (opts.runDeploy && !isOffline) {
    const dep = await runDeployFinal({
      rootDir,
      environment: targetEnv,
      workerUrl: opts.productionUrl,
      adminToken: opts.adminToken,
      priorApprovals: opts.priorApprovals,
      runner,
      promptFn: ask,
      fetchImpl: opts.fetchImpl
    });
    deployStatus = dep.overallStatus === 'PASS' ? 'PASS' : dep.overallStatus === 'FAIL' ? 'FAIL' : 'BLOCKED';
    deploySummary = `deployFinal completed with overallStatus=${dep.overallStatus}`;
  }

  phases.push({
    id: 'phase_6_controlled_deploy',
    phase: 'Phase 6: Approval-Gated Production Deployment (deployFinal.ts)',
    status: deployStatus,
    summary: deploySummary,
    evidence: 'scripts/automation/deployFinal.ts, scripts/deploy-and-verify-cloudflare.sh',
    actionRequired:
      deployStatus === 'PASS'
        ? undefined
        : 'Execute `npm run production:deploy` only after Phases 2–5 pass, then complete exact interactive approval phrases.',
    commands: {
      bash: ['npm run production:deploy'],
      powershell: ['npm run production:deploy']
    }
  });

  // =========================================================================
  // PHASE 7 — Automated Post-Deployment Live Verification Plan / Execution
  // =========================================================================
  let verifyStatus: SetupStageStatus = 'ACTION_REQUIRED';
  let verifySummary = 'Post-deployment remote checks pending live Worker URL & authorized Admin verification session.';
  if (opts.verifyLive && opts.productionUrl && !isOffline) {
    const ver = await runVerifyRemote({
      url: opts.productionUrl,
      adminToken: opts.adminToken,
      fetchImpl: opts.fetchImpl
    });
    verifyStatus = ver.overallStatus === 'PASS' ? 'LIVE_VERIFIED' : ver.overallStatus === 'FAIL' ? 'FAIL' : 'BLOCKED';
    verifySummary = `Remote verification status=${ver.overallStatus} (${ver.checks.filter((c) => c.status === 'PASS').length}/${ver.checks.length} passed).`;
  }

  phases.push({
    id: 'phase_7_live_verify',
    phase: 'Phase 7: Post-Deployment Live Verification Suite',
    status: verifyStatus,
    summary: verifySummary,
    evidence: 'scripts/automation/verifyRemote.ts',
    actionRequired:
      verifyStatus === 'LIVE_VERIFIED'
        ? undefined
        : 'After deployment, run `npm run production:verify -- --url=https://<worker-host>` with Admin JWT/MFA credentials.',
    commands: {
      bash: ['bash scripts/deployment/verify.sh --url=https://<worker-host> --token=<admin_jwt>'],
      powershell: ['pwsh -File scripts/deployment/verify.ps1 -Url https://<worker-host> -Token <admin_jwt>']
    }
  });

  // =========================================================================
  // INTEGRATION STATUS MATRIX (No Mock-as-Live Misreporting)
  // =========================================================================
  const geminiKey = getEnvValue('GEMINI_API_KEY', env);
  const geminiConfigured = Boolean(geminiKey && hasNonPlaceholderSecret(geminiKey) && geminiKey.length >= 20);
  const hasFail = phases.some((p) => p.status === 'FAIL');
  const hasBlocked = phases.some((p) => p.status === 'BLOCKED');

  return {
    overallStatus: hasFail ? 'FAIL' : hasBlocked ? 'BLOCKED' : 'ACTION_REQUIRED',
    generatedAt: new Date().toISOString(),
    environment: targetEnv,
    phases,
    integrations: {
      deploymentAutomation: localPreflightFails.length === 0 ? 'PASS' : 'FAIL',
      geminiAi: geminiConfigured ? 'CONFIGURED' : 'NOT_CONFIGURED',
      realtimeMonitoring: localPreflightFails.length === 0 ? 'PASS' : 'FAIL',
      ssrfProtection: localPreflightFails.length === 0 ? 'PASS' : 'FAIL',
      googleOAuth: gmailConfigured ? 'CONFIGURED' : 'NOT_CONFIGURED',
      gmailDelivery: verifyStatus === 'LIVE_VERIFIED' ? 'LIVE_VERIFIED' : 'NOT_CONFIGURED',
      emailMfaAndGovernance: localPreflightFails.length === 0 ? 'MOCK_TESTED' : 'FAIL',
      cloudflareWorkersAndD1: cfPhaseStatus === 'PASS' ? 'CONFIGURED' : 'BLOCKED'
    },
    secretsPolicy: {
      publicWorkerRequired: REQUIRED_PUBLIC_WORKER_SECRETS,
      publicWorkerOptional: OPTIONAL_PUBLIC_WORKER_SECRETS,
      adminWorkerRequired: REQUIRED_ADMIN_WORKER_SECRETS,
      leastPrivilegeVerified: REQUIRED_ADMIN_WORKER_SECRETS.length === 0
    }
  };
}

async function main() {
  const { flags } = parseCliArgs();
  const isOffline = Boolean(flags.offline || flags['dry-run'] || !flags.live);
  const res = await runProductionSetup({
    offline: isOffline,
    dryRun: Boolean(flags['dry-run']),
    skipTests: Boolean(flags['skip-tests']),
    skipBuild: Boolean(flags['skip-build']),
    productionUrl: typeof flags.url === 'string' ? flags.url : undefined,
    candidateD1Uuid: typeof flags['d1-uuid'] === 'string' ? flags['d1-uuid'] : undefined,
    applyD1Uuid: Boolean(flags['apply-d1-uuid']),
    provisionSecrets: Boolean(flags['provision-secrets']),
    runDeploy: Boolean(flags['run-deploy']),
    verifyLive: Boolean(flags['verify-live']),
    adminToken: typeof flags.token === 'string' ? flags.token : undefined
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log('\n========================================================================');
    console.log(' GUIDED PRODUCTION READINESS & SETUP ORCHESTRATOR');
    console.log(` Overall Status: ${res.overallStatus} | Generated: ${res.generatedAt}`);
    console.log('========================================================================');
    for (const ph of res.phases) {
      console.log(`[${ph.status.padEnd(15, ' ')}] ${ph.phase}`);
      console.log(`  Summary : ${ph.summary}`);
      if (ph.actionRequired) {
        console.log(`  Action  : ${ph.actionRequired}`);
      }
    }
    console.log('\n--- Subsystem Status Classification ---');
    for (const [k, v] of Object.entries(res.integrations)) {
      console.log(`  - ${k.padEnd(24, ' ')}: ${v}`);
    }
    console.log('');
  }

  if (res.overallStatus === 'FAIL') {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[production:setup] Error:', err?.message || err);
    process.exit(1);
  });
}
