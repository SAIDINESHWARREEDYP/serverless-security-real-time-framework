/**
 * Safe 15-Step Controlled Production Deployment Orchestrator (`npm run deploy:final`).
 *
 * Enforces:
 *  - Prerequisite & preflight verification (never bypasses failed tests/typecheck/scans)
 *  - Real D1 UUID check across wrangler.jsonc & wrangler.admin.jsonc
 *  - Mandatory remote D1 backup & integrity verification before any migration/deploy
 *  - Scoped, resource-bound, non-reusable approval gates:
 *      * SELECT_CLOUDFLARE_ACCOUNT_OR_D1
 *      * APPLY_PRODUCTION_MIGRATIONS (bound to D1 UUID & migration file hashes)
 *      * MODIFY_PRODUCTION_SECURITY_SETTINGS (if security settings change)
 *      * DEPLOY_PRODUCTION_WORKERS (requires exact phrase: "I APPROVE PRODUCTION DEPLOYMENT")
 *  - Immediate pre-deploy D1 UUID revalidation right before `wrangler deploy`
 *  - Admin Worker deployed BEFORE Public Worker
 *  - Non-destructive post-deploy verification & approval-gated rollback helper
 *  - Clean --dry-run / --plan mode for offline review & testability
 */

import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  type BoundApprovalGrant,
  PRODUCTION_DEPLOY_CONFIRMATION_PHRASE,
  obtainVerifiedApproval,
  verifyBoundApproval
} from './approvalGate.ts';
import {
  type CheckItem,
  type CommandRunner,
  EXPECTED_ADMIN_WORKER_NAME,
  EXPECTED_D1_DATABASE_NAME,
  EXPECTED_PUBLIC_WORKER_NAME,
  defaultCommandRunner,
  hashFileSha256,
  isPlaceholderD1DatabaseId,
  parseCliArgs,
  parseWranglerConfig,
  printCheckMatrix,
  promptText,
  resolveWranglerInvocation,
  summarizeChecks
} from './common.ts';
import { runPreflight } from './preflight.ts';
import { runGmailCheck } from './gmailCheck.ts';
import { runCloudflareCheck } from './cloudflareCheck.ts';
import { extractRemoteD1Uuid, runBackupAndMigrationsInspection } from './backupAndMigrations.ts';
import { runVerifyRemote } from './verifyRemote.ts';

export interface DeployPriorApprovals {
  selectAccountOrD1?: BoundApprovalGrant;
  applyMigrations?: BoundApprovalGrant;
  modifySecuritySettings?: BoundApprovalGrant;
  deployWorkers?: BoundApprovalGrant;
  rollbackOrRestore?: BoundApprovalGrant;
}

export interface DeployFinalOptions {
  rootDir?: string;
  dryRun?: boolean;
  skipTests?: boolean;
  environment?: string;
  applySecuritySettingsPatch?: boolean;
  priorApprovals?: DeployPriorApprovals;
  workerUrl?: string;
  adminToken?: string;
  runner?: CommandRunner;
  promptFn?: (q: string) => Promise<string>;
  fetchImpl?: typeof fetch;
  json?: boolean;
}

export interface DeployFinalResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  steps: CheckItem[];
  deployedUrl?: string;
  backupPath?: string | null;
  backupSha256?: string | null;
  verifiedD1Uuid?: string | null;
  deploymentContextHash?: string;
}

function hashMigrationsTree(rootDir: string, migFiles: string[]): string {
  const h = crypto.createHash('sha256');
  const sorted = [...migFiles].sort();
  for (const fname of sorted) {
    const p = path.join(rootDir, 'migrations', fname);
    h.update(fname).update('\0');
    if (fs.existsSync(p)) {
      h.update(fs.readFileSync(p));
    }
    h.update('\0');
  }
  return h.digest('hex');
}

function validateAndRevalidateTargetD1(
  rootDir: string,
  runner: CommandRunner,
  wr: { available: boolean; bin: string; prefixArgs: string[] },
  expectedUuid: string
): { valid: boolean; reason?: string; d1Uuid?: string } {
  const pubCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc'));
  const admCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc'));
  if (!pubCfg.exists || pubCfg.parseError || !admCfg.exists || admCfg.parseError) {
    return { valid: false, reason: 'Wrangler config missing or invalid during pre-deploy revalidation.' };
  }
  const pubId = pubCfg.d1_databases?.[0]?.database_id?.trim() || '';
  const admId = admCfg.d1_databases?.[0]?.database_id?.trim() || '';
  if (pubId !== expectedUuid || admId !== expectedUuid || isPlaceholderD1DatabaseId(pubId).isPlaceholder) {
    return {
      valid: false,
      reason: `Pre-deploy D1 UUID revalidation failed: config drifted (pub=${pubId}, adm=${admId}, expected=${expectedUuid}).`
    };
  }
  const d1Info = runner(wr.bin, [...wr.prefixArgs, 'd1', 'info', EXPECTED_D1_DATABASE_NAME, '--json'], {
    cwd: rootDir,
    timeoutMs: 25_000
  });
  if (d1Info.status !== 0) {
    return {
      valid: false,
      reason: `Pre-deploy remote D1 identity check failed: ${(d1Info.stderr || d1Info.stdout).trim().slice(0, 160)}`
    };
  }
  const remoteUuid = extractRemoteD1Uuid(d1Info.stdout);
  if (!remoteUuid || remoteUuid.toLowerCase() !== expectedUuid.toLowerCase()) {
    return {
      valid: false,
      reason: `Pre-deploy D1 UUID mismatch! Expected '${expectedUuid}', remote wrangler d1 info returned '${remoteUuid || 'none'}'.`
    };
  }
  return { valid: true, d1Uuid: expectedUuid };
}

export async function runDeployFinal(opts: DeployFinalOptions = {}): Promise<DeployFinalResult> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const ask = opts.promptFn || promptText;
  const targetEnv = opts.environment || 'production';
  const steps: CheckItem[] = [];

  // Step 1: Verify environment & required tools
  const nodeOk = Number(process.versions.node.split('.')[0]) >= 20;
  const gitRes = runner('git', ['--version'], { cwd: rootDir, timeoutMs: 10_000 });
  const wr = resolveWranglerInvocation(runner);
  steps.push({
    id: 'step_01_tools',
    label: 'Step 1: Environment & Tools',
    status: nodeOk && gitRes.status === 0 && (wr.available || opts.dryRun) ? 'PASS' : wr.available ? 'FAIL' : 'BLOCKED',
    summary: `Node=${process.version}, git=${gitRes.status === 0 ? 'ok' : 'missing'}, wrangler=${wr.version || 'not installed'}`
  });

  // Step 2: Verify local TypeScript, build, tests, and secret scans
  const pre = await runPreflight({
    rootDir,
    skipTests: opts.skipTests,
    skipBuild: opts.dryRun,
    skipRemote: true,
    runner
  });
  const localFailures = pre.checks.filter(
    (c) => !c.id.includes('gmail') && !c.id.includes('cloudflare') && c.status === 'FAIL'
  );
  steps.push({
    id: 'step_02_preflight',
    label: 'Step 2: Local TypeScript, Build, Tests & Secret Scans',
    status: localFailures.length === 0 ? 'PASS' : 'FAIL',
    summary:
      localFailures.length === 0
        ? 'Local typecheck, build, test suite, secret scan, and audit inspection passed.'
        : `Blocked: local preflight failed (${localFailures.map((f) => f.id).join(', ')}).`
  });
  if (localFailures.length > 0) {
    return { overallStatus: 'FAIL', steps };
  }

  // Step 3: Verify Gmail OAuth secrets & redirect URI format
  const gmail = await runGmailCheck();
  steps.push({
    id: 'step_03_gmail_check',
    label: 'Step 3: Gmail OAuth & Encryption Key Validation',
    status: gmail.overallStatus === 'FAIL' ? 'FAIL' : gmail.overallStatus,
    summary: `Gmail local env status: ${gmail.overallStatus} (${gmail.checks.filter((c) => c.status !== 'PASS').map((c) => c.id).join(', ') || 'all valid'}).`
  });
  if (gmail.overallStatus === 'FAIL') {
    return { overallStatus: 'FAIL', steps };
  }

  // Step 4 & Step 5: Cloudflare Auth, Account, Worker Names, D1 UUID & Bindings
  const cf = runCloudflareCheck({ rootDir, skipRemote: opts.dryRun, runner });
  const cfAuthCheck = cf.checks.find((c) => c.id === 'wrangler_auth');
  const d1BindingCheck = cf.checks.find((c) => c.id === 'cf_d1_binding');
  steps.push({
    id: 'step_04_cf_auth',
    label: 'Step 4: Cloudflare Authentication & Account',
    status: opts.dryRun ? 'PENDING' : cfAuthCheck?.status || 'BLOCKED',
    summary: opts.dryRun ? 'Dry-run: skipped live wrangler whoami.' : cfAuthCheck?.summary || 'Wrangler auth incomplete.'
  });
  steps.push({
    id: 'step_05_d1_binding',
    label: 'Step 5: Cloudflare D1 Database & Bindings',
    status: d1BindingCheck?.status || 'BLOCKED',
    summary: d1BindingCheck?.summary || 'D1 binding check did not pass.'
  });

  if (d1BindingCheck?.status === 'FAIL' || (!opts.dryRun && (cfAuthCheck?.status !== 'PASS' || d1BindingCheck?.status !== 'PASS'))) {
    steps.push({
      id: 'step_06_stop_prereq',
      label: 'Step 6–15: Halted Before Remote Mutation',
      status: 'BLOCKED',
      summary: 'Deployment stopped safely before backup/migration/deploy because Cloudflare auth or real D1 database_id is not ready.'
    });
    return { overallStatus: d1BindingCheck?.status === 'FAIL' ? 'FAIL' : 'BLOCKED', steps };
  }

  const verifiedD1Uuid = cf.details.d1DatabaseId || '';

  // Step 5B: Explicit Bound Approval for Target Cloudflare Account & D1 Database
  if (!opts.dryRun) {
    const accountResource = {
      accountIdentity: cf.details.accountIdentity || 'unknown',
      d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
      d1DatabaseId: verifiedD1Uuid,
      adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
      publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME
    };
    const acctGrant = await obtainVerifiedApproval({
      action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
      environment: targetEnv,
      resource: accountResource,
      summary: `Confirm target Cloudflare account (${cf.details.accountIdentity}) and D1 database '${EXPECTED_D1_DATABASE_NAME}' (${verifiedD1Uuid}).`,
      priorGrant: opts.priorApprovals?.selectAccountOrD1,
      promptFn: ask
    });
    const acctCheck = verifyBoundApproval(acctGrant, {
      action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
      environment: targetEnv,
      resource: accountResource
    });
    if (!acctCheck.valid) {
      steps.push({
        id: 'step_05b_select_account_d1',
        label: 'Step 5B: Target Account & D1 Approval Gate',
        status: 'BLOCKED',
        summary: `Stopped cleanly at target account/D1 approval gate (${acctCheck.reason}).`
      });
      return { overallStatus: 'BLOCKED', steps, verifiedD1Uuid };
    }
    steps.push({
      id: 'step_05b_select_account_d1',
      label: 'Step 5B: Target Account & D1 Approval Gate',
      status: 'PASS',
      summary: `Approved target Cloudflare account & D1 (${verifiedD1Uuid}).`
    });
  }

  // Step 6 & Step 7: Export D1 backup, verify integrity & inspect pending migrations
  const backup = runBackupAndMigrationsInspection({ rootDir, runner, dryRun: opts.dryRun });
  steps.push({
    id: 'step_06_d1_backup',
    label: 'Step 6: Timestamped D1 Backup Before Changes',
    status: opts.dryRun ? 'PENDING' : backup.checks.find((c) => c.id === 'backup_export')?.status || 'BLOCKED',
    summary: backup.backupPath
      ? `Backup path: ${backup.backupPath} (${backup.backupBytes} bytes, sha256=${backup.backupSha256?.slice(0, 12) || 'n/a'})`
      : 'No backup exported.'
  });
  steps.push({
    id: 'step_07_migrations_inspect',
    label: 'Step 7: Inspect Pending D1 Migrations',
    status: opts.dryRun ? 'PENDING' : backup.checks.find((c) => c.id === 'backup_migrations_list')?.status || 'PENDING',
    summary: opts.dryRun
      ? 'Dry-run: would list pending D1 migrations cleanly.'
      : `Listed remote D1 migrations (pending=${backup.pendingMigrationFiles.length}).`
  });

  if (!opts.dryRun && (backup.overallStatus === 'FAIL' || backup.overallStatus === 'BLOCKED')) {
    return {
      overallStatus: backup.overallStatus,
      steps,
      backupPath: backup.backupPath,
      backupSha256: backup.backupSha256,
      verifiedD1Uuid
    };
  }

  // Step 8: Resource-Bound Explicit Approval before applying pending migrations
  const hasPendingMig =
    backup.pendingMigrationFiles.length > 0 ||
    /migrations to be applied|pending/i.test(backup.pendingMigrationsOutput);

  if (opts.dryRun) {
    steps.push({
      id: 'step_08_apply_migrations',
      label: 'Step 8: Confirmed D1 Migration Gate',
      status: 'PENDING',
      summary: `Dry-run: would require bound APPLY_PRODUCTION_MIGRATIONS approval before "wrangler d1 migrations apply ${EXPECTED_D1_DATABASE_NAME} --remote".`
    });
  } else if (hasPendingMig) {
    const migResource = {
      d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
      d1DatabaseId: verifiedD1Uuid,
      backupSha256: backup.backupSha256 || '',
      pendingMigrationFiles: backup.pendingMigrationFiles,
      migrationsTreeSha256: hashMigrationsTree(rootDir, backup.pendingMigrationFiles)
    };
    const migGrant = await obtainVerifiedApproval({
      action: 'APPLY_PRODUCTION_MIGRATIONS',
      environment: targetEnv,
      resource: migResource,
      summary: `Apply ${backup.pendingMigrationFiles.length || 'pending'} D1 migration(s) to '${EXPECTED_D1_DATABASE_NAME}' (${verifiedD1Uuid}).`,
      priorGrant: opts.priorApprovals?.applyMigrations,
      promptFn: ask
    });
    const migCheck = verifyBoundApproval(migGrant, {
      action: 'APPLY_PRODUCTION_MIGRATIONS',
      environment: targetEnv,
      resource: migResource
    });

    if (!migCheck.valid) {
      steps.push({
        id: 'step_08_apply_migrations',
        label: 'Step 8: Confirmed D1 Migration Gate',
        status: 'BLOCKED',
        summary: `Aborted cleanly before applying remote D1 migrations (${migCheck.reason}).`
      });
      return {
        overallStatus: 'BLOCKED',
        steps,
        backupPath: backup.backupPath,
        backupSha256: backup.backupSha256,
        verifiedD1Uuid
      };
    }

    const applyRes = runner(wr.bin, [...wr.prefixArgs, 'd1', 'migrations', 'apply', EXPECTED_D1_DATABASE_NAME, '--remote'], {
      cwd: rootDir,
      input: 'y\n',
      timeoutMs: 120_000
    });
    steps.push({
      id: 'step_08_apply_migrations',
      label: 'Step 8: Apply D1 Migrations',
      status: applyRes.status === 0 ? 'PASS' : 'FAIL',
      summary:
        applyRes.status === 0
          ? 'Applied D1 migrations cleanly.'
          : `Migration failed: ${(applyRes.stderr || applyRes.stdout).slice(0, 180)}`
    });
    if (applyRes.status !== 0) {
      return {
        overallStatus: 'FAIL',
        steps,
        backupPath: backup.backupPath,
        backupSha256: backup.backupSha256,
        verifiedD1Uuid
      };
    }
  } else {
    steps.push({
      id: 'step_08_apply_migrations',
      label: 'Step 8: D1 Migrations Status',
      status: 'PASS',
      summary: 'No pending remote D1 migrations to apply.'
    });
  }

  // Step 9: Confirm Cloudflare secret names & Security Settings Bound Gate
  const missingAllSecrets = [...cf.details.remoteMissingPublicSecrets, ...cf.details.remoteMissingAdminSecrets];
  steps.push({
    id: 'step_09_secrets',
    label: 'Step 9: Production Worker Secrets Check',
    status: opts.dryRun ? 'PENDING' : missingAllSecrets.length === 0 ? 'PASS' : 'BLOCKED',
    summary: opts.dryRun
      ? 'Dry-run: would verify secret names on public & admin Workers without printing values.'
      : missingAllSecrets.length === 0
      ? 'All required secrets present on public & admin Workers.'
      : `Missing Worker secrets: ${missingAllSecrets.join(', ')}`
  });
  if (!opts.dryRun && missingAllSecrets.length > 0) {
    return { overallStatus: 'BLOCKED', steps, verifiedD1Uuid };
  }

  if (!opts.dryRun && opts.applySecuritySettingsPatch) {
    const pubVars = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc')).vars || {};
    const admVars = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc')).vars || {};
    const secResource = {
      publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
      adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
      publicVars: pubVars,
      adminVars: admVars
    };
    const secGrant = await obtainVerifiedApproval({
      action: 'MODIFY_PRODUCTION_SECURITY_SETTINGS',
      environment: targetEnv,
      resource: secResource,
      summary: `Authorize applying production security policy settings on ${EXPECTED_PUBLIC_WORKER_NAME} & ${EXPECTED_ADMIN_WORKER_NAME}.`,
      priorGrant: opts.priorApprovals?.modifySecuritySettings,
      promptFn: ask
    });
    const secVerify = verifyBoundApproval(secGrant, {
      action: 'MODIFY_PRODUCTION_SECURITY_SETTINGS',
      environment: targetEnv,
      resource: secResource
    });
    if (!secVerify.valid) {
      steps.push({
        id: 'step_09b_security_settings_gate',
        label: 'Step 9B: Production Security Settings Approval Gate',
        status: 'BLOCKED',
        summary: `Blocked security settings update (${secVerify.reason}).`
      });
      return { overallStatus: 'BLOCKED', steps, verifiedD1Uuid };
    }
    steps.push({
      id: 'step_09b_security_settings_gate',
      label: 'Step 9B: Production Security Settings Approval Gate',
      status: 'PASS',
      summary: 'Approved production security settings fingerprint.'
    });
  }

  // Step 10: Explicit interactive confirmation requiring exact "I APPROVE PRODUCTION DEPLOYMENT"
  if (opts.dryRun) {
    steps.push({
      id: 'step_10_confirm_deploy',
      label: 'Step 10: Interactive Production Deploy Confirmation',
      status: 'PENDING',
      summary: `Dry-run: would require exact typed phrase "${PRODUCTION_DEPLOY_CONFIRMATION_PHRASE}" bound to exact D1 UUID + Worker configs.`
    });
    steps.push({
      id: 'step_11_deploy_workers',
      label: 'Step 11–12: Deploy Admin Worker First, Then Public Worker',
      status: 'PENDING',
      summary: `Dry-run: revalidate D1 UUID -> wrangler deploy --config wrangler.admin.jsonc (${EXPECTED_ADMIN_WORKER_NAME}) -> wrangler deploy --config wrangler.jsonc (${EXPECTED_PUBLIC_WORKER_NAME}).`
    });
    steps.push({
      id: 'step_13_15_post_deploy',
      label: 'Step 13–15: OAuth Readiness, Non-Destructive Smoke Suite & Final Report',
      status: 'PENDING',
      summary: 'Dry-run: would check Gmail live readiness, run final:verify smoke tests, and emit final status report.'
    });
    return { overallStatus: 'PENDING', steps, verifiedD1Uuid };
  }

  const wranglerPublicSha256 = hashFileSha256(path.join(rootDir, 'wrangler.jsonc'));
  const wranglerAdminSha256 = hashFileSha256(path.join(rootDir, 'wrangler.admin.jsonc'));
  const deployResource = {
    adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
    publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
    d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
    d1DatabaseId: verifiedD1Uuid,
    wranglerPublicSha256,
    wranglerAdminSha256,
    backupPath: backup.backupPath || '',
    backupSha256: backup.backupSha256 || ''
  };

  const deployGrant = await obtainVerifiedApproval({
    action: 'DEPLOY_PRODUCTION_WORKERS',
    environment: targetEnv,
    resource: deployResource,
    summary: `Deploy Admin Worker '${EXPECTED_ADMIN_WORKER_NAME}' then Public Worker '${EXPECTED_PUBLIC_WORKER_NAME}' against D1 '${verifiedD1Uuid}'.`,
    expectedPhrase: PRODUCTION_DEPLOY_CONFIRMATION_PHRASE,
    priorGrant: opts.priorApprovals?.deployWorkers,
    promptFn: ask
  });
  const deployCheck = verifyBoundApproval(deployGrant, {
    action: 'DEPLOY_PRODUCTION_WORKERS',
    environment: targetEnv,
    resource: deployResource
  });

  if (!deployCheck.valid) {
    steps.push({
      id: 'step_10_confirm_deploy',
      label: 'Step 10: Interactive Production Deploy Confirmation',
      status: 'BLOCKED',
      summary: `Deployment cancelled safely at explicit confirmation gate (${deployCheck.reason}). Exact phrase "${PRODUCTION_DEPLOY_CONFIRMATION_PHRASE}" required.`
    });
    return {
      overallStatus: 'BLOCKED',
      steps,
      backupPath: backup.backupPath,
      backupSha256: backup.backupSha256,
      verifiedD1Uuid,
      deploymentContextHash: deployCheck.currentContextHash
    };
  }
  steps.push({
    id: 'step_10_confirm_deploy',
    label: 'Step 10: Interactive Production Deploy Confirmation',
    status: 'PASS',
    summary: `Operator authorized exact phrase "${PRODUCTION_DEPLOY_CONFIRMATION_PHRASE}" (context=${deployCheck.currentContextHash.slice(0, 16)}...).`
  });

  // Immediate Pre-Deploy D1 Identity & Approval Revalidation right before wrangler deploy
  const preDeployRevalidate = validateAndRevalidateTargetD1(rootDir, runner, wr, verifiedD1Uuid);
  const currentDeployResource = {
    adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
    publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
    d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
    d1DatabaseId: verifiedD1Uuid,
    wranglerPublicSha256: hashFileSha256(path.join(rootDir, 'wrangler.jsonc')),
    wranglerAdminSha256: hashFileSha256(path.join(rootDir, 'wrangler.admin.jsonc')),
    backupPath: backup.backupPath || '',
    backupSha256: backup.backupSha256 || ''
  };
  const immediateGrantVerify = verifyBoundApproval(deployGrant, {
    action: 'DEPLOY_PRODUCTION_WORKERS',
    environment: targetEnv,
    resource: currentDeployResource
  });

  if (!preDeployRevalidate.valid || !immediateGrantVerify.valid) {
    const reason = !preDeployRevalidate.valid
      ? preDeployRevalidate.reason
      : `Material configuration change detected before deploy (${immediateGrantVerify.reason}).`;
    steps.push({
      id: 'step_10b_predeploy_revalidate',
      label: 'Step 10B: Immediate Pre-Deploy D1 & Config Revalidation',
      status: 'FAIL',
      summary: reason || 'Pre-deploy revalidation failed.'
    });
    return {
      overallStatus: 'FAIL',
      steps,
      backupPath: backup.backupPath,
      backupSha256: backup.backupSha256,
      verifiedD1Uuid,
      deploymentContextHash: deployCheck.currentContextHash
    };
  }
  steps.push({
    id: 'step_10b_predeploy_revalidate',
    label: 'Step 10B: Immediate Pre-Deploy D1 & Config Revalidation',
    status: 'PASS',
    summary: `Confirmed D1 '${EXPECTED_D1_DATABASE_NAME}' (${verifiedD1Uuid}) and Wrangler configs unchanged immediately prior to deploy.`
  });

  // Step 11: Deploy Admin Worker FIRST, then Public Worker
  const depAdm = runner(wr.bin, [...wr.prefixArgs, 'deploy', '--config', 'wrangler.admin.jsonc'], {
    cwd: rootDir,
    timeoutMs: 120_000
  });
  if (depAdm.status !== 0) {
    steps.push({
      id: 'step_11_deploy_admin',
      label: 'Step 11A: Deploy Admin Worker',
      status: 'FAIL',
      summary: `Admin Worker deploy failed: ${(depAdm.stderr || depAdm.stdout).trim().slice(0, 200)}`
    });
    return {
      overallStatus: 'FAIL',
      steps,
      backupPath: backup.backupPath,
      backupSha256: backup.backupSha256,
      verifiedD1Uuid,
      deploymentContextHash: deployCheck.currentContextHash
    };
  }
  const depPub = runner(wr.bin, [...wr.prefixArgs, 'deploy', '--config', 'wrangler.jsonc'], {
    cwd: rootDir,
    timeoutMs: 120_000
  });
  if (depPub.status !== 0) {
    steps.push({
      id: 'step_11_deploy_public',
      label: 'Step 11B: Deploy Public Worker',
      status: 'FAIL',
      summary: `Public Worker deploy failed: ${(depPub.stderr || depPub.stdout).trim().slice(0, 200)}`
    });
    return {
      overallStatus: 'FAIL',
      steps,
      backupPath: backup.backupPath,
      backupSha256: backup.backupSha256,
      verifiedD1Uuid,
      deploymentContextHash: deployCheck.currentContextHash
    };
  }
  const urlMatch = depPub.stdout.match(/https:\/\/[^\s]+\.workers\.dev/);
  const deployedUrl = opts.workerUrl || (urlMatch ? urlMatch[0] : undefined);
  steps.push({
    id: 'step_11_deploy_workers',
    label: 'Step 11–12: Deploy Admin + Public Workers & Bindings',
    status: 'PASS',
    summary: `Deployed ${EXPECTED_ADMIN_WORKER_NAME} -> ${EXPECTED_PUBLIC_WORKER_NAME} (${deployedUrl || 'check wrangler output for URL'}).`
  });

  // Step 13 & 14: Post-deploy Gmail & Non-destructive remote verification
  if (deployedUrl) {
    const liveGmail = await runGmailCheck({
      verifyConnection: true,
      appUrl: deployedUrl,
      adminToken: opts.adminToken,
      fetchImpl: opts.fetchImpl
    });
    steps.push({
      id: 'step_13_live_gmail',
      label: 'Step 13: Post-Deploy Gmail OAuth Status',
      status: liveGmail.overallStatus === 'FAIL' ? 'FAIL' : liveGmail.overallStatus,
      summary: liveGmail.checks.find((c) => c.id === 'gmail_live_status')?.summary || 'Checked live Gmail OAuth status.'
    });

    const smoke = await runVerifyRemote({ url: deployedUrl, adminToken: opts.adminToken, fetchImpl: opts.fetchImpl });
    steps.push({
      id: 'step_14_post_smoke',
      label: 'Step 14: Post-Deploy Remote Verification',
      status: smoke.overallStatus,
      summary: `Remote smoke tests: ${smoke.overallStatus} (${smoke.checks.filter((c) => c.status === 'PASS').length}/${smoke.checks.length} passed).`
    });
  } else {
    steps.push({
      id: 'step_13_14_post_deploy',
      label: 'Step 13–14: Post-Deploy Checks',
      status: 'PENDING',
      summary: 'Pass --url=https://<worker>.workers.dev to npm run final:verify to complete remote smoke verification.'
    });
  }

  const { overallStatus } = summarizeChecks(steps);
  steps.push({
    id: 'step_15_final_report',
    label: 'Step 15: Final Deployment Status Summary',
    status: overallStatus,
    summary: `Completed controlled deployment sequence with overall status=${overallStatus}.`
  });

  return {
    overallStatus,
    steps,
    deployedUrl,
    backupPath: backup.backupPath,
    backupSha256: backup.backupSha256,
    verifiedD1Uuid,
    deploymentContextHash: deployCheck.currentContextHash
  };
}

/**
 * Controlled, approval-gated Worker rollback helper (`ROLLBACK_OR_RESTORE_D1`).
 */
export async function runControlledWorkerRollback(opts: {
  rootDir?: string;
  targetWorker: 'public' | 'admin' | 'both';
  environment?: string;
  reason: string;
  priorApproval?: BoundApprovalGrant;
  runner?: CommandRunner;
  promptFn?: (q: string) => Promise<string>;
}): Promise<{ status: 'PASS' | 'BLOCKED' | 'FAIL'; approvalValid: boolean; summary: string }> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const environment = opts.environment || 'production';

  const pubCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc'));
  const admCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc'));
  const d1Id = pubCfg.d1_databases?.[0]?.database_id?.trim() || '';

  const resource = {
    targetWorker: opts.targetWorker,
    publicWorkerName: pubCfg.name || EXPECTED_PUBLIC_WORKER_NAME,
    adminWorkerName: admCfg.name || EXPECTED_ADMIN_WORKER_NAME,
    d1DatabaseId: d1Id,
    reason: opts.reason
  };

  const grant = await obtainVerifiedApproval({
    action: 'ROLLBACK_OR_RESTORE_D1',
    environment,
    resource,
    summary: `Execute Worker rollback (${opts.targetWorker}) because: ${opts.reason}`,
    priorGrant: opts.priorApproval,
    promptFn: opts.promptFn
  });
  const check = verifyBoundApproval(grant, {
    action: 'ROLLBACK_OR_RESTORE_D1',
    environment,
    resource
  });

  if (!check.valid) {
    return {
      status: 'BLOCKED',
      approvalValid: false,
      summary: `Blocked rollback (${check.reason}). No Worker versions were altered.`
    };
  }

  const wr = resolveWranglerInvocation(runner);
  if (!wr.available) {
    return { status: 'BLOCKED', approvalValid: true, summary: 'Wrangler CLI unavailable for Worker rollback.' };
  }

  const configs: string[] = [];
  if (opts.targetWorker === 'public' || opts.targetWorker === 'both') configs.push('wrangler.jsonc');
  if (opts.targetWorker === 'admin' || opts.targetWorker === 'both') configs.push('wrangler.admin.jsonc');

  for (const cfg of configs) {
    const rb = runner(wr.bin, [...wr.prefixArgs, 'rollback', '--config', cfg], {
      cwd: rootDir,
      input: 'y\n',
      timeoutMs: 60_000
    });
    if (rb.status !== 0) {
      return {
        status: 'FAIL',
        approvalValid: true,
        summary: `Rollback failed on ${cfg}: ${(rb.stderr || rb.stdout).slice(0, 180)}`
      };
    }
  }

  return {
    status: 'PASS',
    approvalValid: true,
    summary: `Rolled back ${configs.join(' + ')} cleanly.`
  };
}

async function main() {
  const { flags } = parseCliArgs();
  const isDryRun = Boolean(flags['dry-run'] || flags.plan);
  const res = await runDeployFinal({
    dryRun: isDryRun,
    skipTests: Boolean(flags['skip-tests']),
    workerUrl: typeof flags.url === 'string' ? flags.url : undefined,
    adminToken: typeof flags.token === 'string' ? flags.token : undefined,
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix('15-STEP CONTROLLED CLOUDFLARE PRODUCTION DEPLOYMENT', res.steps);
  }

  if (res.overallStatus === 'FAIL' || (!isDryRun && res.overallStatus === 'BLOCKED')) {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[deploy:final] Error:', err?.message || err);
    process.exit(1);
  });
}
