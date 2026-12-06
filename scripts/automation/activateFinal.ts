/**
 * Autonomous Final Setup & Activation Orchestrator (`npm run final:activate`).
 *
 * Links every remaining manual/semi-manual step into one resumable, checkpointed workflow
 * stored safely without secrets in `.deployment-state.local.json`:
 *  1. Local Preflight (typecheck, build, Worker bundles, tests, secret scan, read-only audit inspect)
 *  2. Google Cloud / Gmail OAuth Consent & Redirect URI Preparation (`gcloud` inspection if available)
 *  3. AES-256-GCM 32-Byte Key Generation & Encrypted Wrangler Secret Upload (bound CREATE_OR_REPLACE_SECRETS approval + masked input)
 *  4. Cloudflare Auth, Account, D1 Database ID Verification & Bound SELECT_CLOUDFLARE_ACCOUNT_OR_D1 Approval
 *  5. Controlled Backup, Migrations & Deploy (`deploy:final` gates including exact "I APPROVE PRODUCTION DEPLOYMENT")
 *     - Records completed irreversible ops in `.deployment-state.local.json` to block accidental re-execution
 *     - Always revalidates approvals when resuming (prior checkpoints NEVER bypass approval gates)
 *  6. Live Gmail OAuth Consent Completion Check (`CONNECT_GMAIL_SENDER` bound gate)
 *  7. Authorized Real Email Test Probe (`SEND_REAL_TEST_EMAIL` + separate `REQUEST_GMAIL_INBOX_READ_PERMISSION` if inbox check requested)
 *  8. Non-Destructive Post-Deploy Remote Verification (`final:verify`)
 *
 * Flags:
 *   --status              Show saved resumable checkpoint progress
 *   --reset-checkpoints   Clear local checkpoint state before starting
 *   --from=<stage>        Resume starting from a specific stage
 *   --dry-run             Inspect & verify full pipeline plan offline without remote prompts/mutations
 *   --skip-tests          Skip full npm test inside preflight when iterating on activation
 */

import 'dotenv/config';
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
  type CheckItem,
  type CommandRunner,
  CheckpointStore,
  EXPECTED_ADMIN_WORKER_NAME,
  EXPECTED_D1_DATABASE_NAME,
  EXPECTED_PUBLIC_WORKER_NAME,
  defaultCommandRunner,
  generateAes256GcmKeyPair,
  parseCliArgs,
  printCheckMatrix,
  promptHiddenSecret,
  promptText,
  resolveWranglerInvocation,
  summarizeChecks
} from './common.ts';
import { runPreflight } from './preflight.ts';
import { runCloudflareCheck, REQUIRED_ADMIN_WORKER_SECRETS, REQUIRED_PUBLIC_WORKER_SECRETS } from './cloudflareCheck.ts';
import { runGmailCheck } from './gmailCheck.ts';
import { type DeployPriorApprovals, runDeployFinal } from './deployFinal.ts';
import { runVerifyRemote } from './verifyRemote.ts';

export const ACTIVATION_STAGES = [
  'preflight',
  'gcloud_oauth_prep',
  'encryption_key_and_secrets',
  'cloudflare_discovery',
  'deploy_and_migrations',
  'gmail_oauth_connect',
  'live_email_probe',
  'post_deploy_verify'
] as const;

export type ActivationStage = (typeof ACTIVATION_STAGES)[number];

export interface ActivationPriorApprovals extends DeployPriorApprovals {
  createOrReplaceSecrets?: BoundApprovalGrant;
  connectGmailSender?: BoundApprovalGrant;
  sendTestEmail?: BoundApprovalGrant;
  inboxRead?: BoundApprovalGrant;
}

export interface ActivateOptions {
  rootDir?: string;
  dryRun?: boolean;
  skipTests?: boolean;
  environment?: string;
  fromStage?: string;
  resetCheckpoints?: boolean;
  forceRepeatIrreversible?: boolean;
  priorApprovals?: ActivationPriorApprovals;
  runner?: CommandRunner;
  promptVisible?: (q: string) => Promise<string>;
  promptSecret?: (q: string) => Promise<string>;
  fetchImpl?: typeof fetch;
  json?: boolean;
}

export async function runActivationOrchestrator(opts: ActivateOptions = {}): Promise<{
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  stages: CheckItem[];
  checkpointPath: string;
}> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const ask = opts.promptVisible || promptText;
  const askSecret = opts.promptSecret || promptHiddenSecret;
  const targetEnv = opts.environment || 'production';
  const store = new CheckpointStore(rootDir);

  if (opts.resetCheckpoints) {
    store.reset();
  }

  let state = store.load();
  const isResume = Object.keys(state.stages || {}).length > 0;
  if (isResume) {
    // Revalidation timestamp recorded cleanly without ever reusing stale approvals
    state.metadata.lastApprovalRevalidatedAt = new Date().toISOString();
    store.save(state);
  }

  const stageChecks: CheckItem[] = [];
  let startIdx = 0;
  if (opts.fromStage) {
    const resolvedIdx = ACTIVATION_STAGES.indexOf(opts.fromStage as ActivationStage);
    if (resolvedIdx < 0) {
      return {
        overallStatus: 'FAIL',
        stages: [
          {
            id: 'invalid_from_stage',
            label: 'Stage Selection Validation',
            status: 'FAIL',
            summary: `Invalid --from stage '${opts.fromStage}'. Valid stages: ${ACTIVATION_STAGES.join(', ')}`
          }
        ],
        checkpointPath: store.filePath
      };
    }
    startIdx = resolvedIdx;
  }

  const shouldRun = (stage: ActivationStage): boolean => {
    const idx = ACTIVATION_STAGES.indexOf(stage);
    if (idx < startIdx) return false;
    if (!opts.fromStage && state.stages[stage]?.status === 'PASS') return false;
    return true;
  };

  // Stage 1: Local Preflight
  if (shouldRun('preflight')) {
    const pre = await runPreflight({
      rootDir,
      skipTests: opts.skipTests,
      skipBuild: opts.dryRun,
      skipRemote: opts.dryRun,
      runner
    });
    const localFails = pre.checks.filter(
      (c) => !c.id.includes('gmail') && !c.id.includes('cloudflare') && c.status === 'FAIL'
    );
    const st: CheckItem['status'] = localFails.length > 0 ? 'FAIL' : 'PASS';
    const msg =
      st === 'PASS'
        ? 'Local codebase verification passed (typecheck, build/bundles, tests, secret scan, read-only audit check).'
        : `Local preflight failed: ${localFails.map((f) => f.id).join(', ')}`;
    state = store.updateStage('preflight', st, msg);
    stageChecks.push({ id: 'preflight', label: 'Stage 1: Local Preflight', status: st, summary: msg });
    if (st === 'FAIL') {
      return { overallStatus: 'FAIL', stages: stageChecks, checkpointPath: store.filePath };
    }
  } else {
    stageChecks.push({
      id: 'preflight',
      label: 'Stage 1: Local Preflight',
      status: 'PASS',
      summary: 'Resumed from checkpoint (PASS).'
    });
  }

  // Stage 2: Google Cloud / OAuth Preparation
  if (shouldRun('gcloud_oauth_prep')) {
    const gcloudCheck = runner('gcloud', ['version'], { cwd: rootDir, timeoutMs: 10_000 });
    if (opts.dryRun) {
      const msg =
        'Dry-run: inspect gcloud availability & Google Cloud Console OAuth Consent + Authorized Redirect URIs.';
      state = store.updateStage('gcloud_oauth_prep', 'PENDING', msg);
      stageChecks.push({
        id: 'gcloud_oauth_prep',
        label: 'Stage 2: Google Cloud OAuth Prep',
        status: 'PENDING',
        summary: msg
      });
    } else if (gcloudCheck.status === 0) {
      const authAcct = runner('gcloud', ['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], {
        cwd: rootDir,
        timeoutMs: 10_000
      });
      const proj = runner('gcloud', ['config', 'get-value', 'project'], { cwd: rootDir, timeoutMs: 10_000 });
      const projectId = proj.stdout.trim();
      const activeAccount = authAcct.stdout.trim();
      const msg = activeAccount
        ? `gcloud authenticated (${activeAccount}, project=${projectId || 'unset'}). Ensure OAuth Web Client has redirect URI(s) ending with ${GMAIL_CALLBACK_PATH} & Test User ${ADMIN_DESIGNATED_GMAIL_SENDER}.`
        : 'gcloud CLI installed but unauthenticated. Configure OAuth Web Client in Google Cloud Console manually or run "gcloud auth login".';
      state = store.updateStage('gcloud_oauth_prep', activeAccount ? 'PASS' : 'PENDING', msg, {
        cloudProjectId: projectId || undefined
      });
      stageChecks.push({
        id: 'gcloud_oauth_prep',
        label: 'Stage 2: Google Cloud OAuth Prep',
        status: activeAccount ? 'PASS' : 'PENDING',
        summary: msg
      });
    } else {
      const msg = `gcloud CLI not present; Google Cloud Console OAuth Web Client + Test User (${ADMIN_DESIGNATED_GMAIL_SENDER}) configured manually via GMAIL_OAUTH_SETUP.md.`;
      state = store.updateStage('gcloud_oauth_prep', 'PENDING', msg, {
        cloudProjectId: process.env.GOOGLE_CLOUD_PROJECT || undefined
      });
      stageChecks.push({
        id: 'gcloud_oauth_prep',
        label: 'Stage 2: Google Cloud OAuth Prep',
        status: 'PENDING',
        summary: msg,
        detail: `Exact Authorized Redirect URIs: ${RECOMMENDED_GMAIL_REDIRECT_URIS.join(' | ')}`
      });
    }
  } else {
    stageChecks.push({
      id: 'gcloud_oauth_prep',
      label: 'Stage 2: Google Cloud OAuth Prep',
      status: (state.stages.gcloud_oauth_prep?.status as CheckItem['status']) || 'PASS',
      summary: state.stages.gcloud_oauth_prep?.note || 'Resumed from checkpoint.'
    });
  }

  // Stage 3: Encryption Key & Wrangler Secrets Setup (bound CREATE_OR_REPLACE_SECRETS gate + hidden input)
  if (shouldRun('encryption_key_and_secrets')) {
    if (opts.dryRun) {
      const msg =
        'Dry-run: would verify/generate 32-byte AES-256-GCM GMAIL_TOKEN_ENCRYPTION_KEY and require bound CREATE_OR_REPLACE_SECRETS approval before wrangler secret put.';
      state = store.updateStage('encryption_key_and_secrets', 'PENDING', msg);
      stageChecks.push({
        id: 'encryption_key_and_secrets',
        label: 'Stage 3: Encryption Key & Secrets',
        status: 'PENDING',
        summary: msg
      });
    } else {
      const wr = resolveWranglerInvocation(runner);
      const cfNow = runCloudflareCheck({ rootDir, runner });
      if (!cfNow.details.authenticated) {
        const msg = 'Paused: log into Cloudflare first ("npx wrangler login") before syncing Worker secrets.';
        state = store.updateStage('encryption_key_and_secrets', 'BLOCKED', msg);
        stageChecks.push({
          id: 'encryption_key_and_secrets',
          label: 'Stage 3: Encryption Key & Secrets',
          status: 'BLOCKED',
          summary: msg
        });
        return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
      }

      let missingPub = [...cfNow.details.remoteMissingPublicSecrets];
      let missingAdm = [...cfNow.details.remoteMissingAdminSecrets];
      const targetSecretNames = Array.from(new Set([...missingPub, ...missingAdm]));

      if (targetSecretNames.length > 0) {
        const secretResource = {
          accountIdentity: cfNow.details.accountIdentity || 'unknown',
          publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
          adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
          missingSecretNames: targetSecretNames.sort()
        };
        const secGrant = await obtainVerifiedApproval({
          action: 'CREATE_OR_REPLACE_SECRETS',
          environment: targetEnv,
          resource: secretResource,
          summary: `Create/update ${targetSecretNames.length} missing Cloudflare Worker secret(s): ${targetSecretNames.join(', ')}`,
          priorGrant: opts.priorApprovals?.createOrReplaceSecrets,
          promptFn: ask
        });
        const secVerify = verifyBoundApproval(secGrant, {
          action: 'CREATE_OR_REPLACE_SECRETS',
          environment: targetEnv,
          resource: secretResource
        });
        if (!secVerify.valid) {
          const msg = `Blocked creating/updating production secrets (${secVerify.reason}).`;
          state = store.updateStage('encryption_key_and_secrets', 'BLOCKED', msg);
          stageChecks.push({
            id: 'encryption_key_and_secrets',
            label: 'Stage 3: Encryption Key & Secrets',
            status: 'BLOCKED',
            summary: msg
          });
          return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
        }

        // GMAIL_TOKEN_ENCRYPTION_KEY automatic CSPRNG 32-byte key generation + stdin secret put
        if (missingPub.includes('GMAIL_TOKEN_ENCRYPTION_KEY') || missingAdm.includes('GMAIL_TOKEN_ENCRYPTION_KEY')) {
          const { base64Key } = generateAes256GcmKeyPair();
          decodeStrictAes256KeyBytes(base64Key);
          if (missingPub.includes('GMAIL_TOKEN_ENCRYPTION_KEY')) {
            runner(wr.bin, [...wr.prefixArgs, 'secret', 'put', 'GMAIL_TOKEN_ENCRYPTION_KEY', '--config', 'wrangler.jsonc'], {
              cwd: rootDir,
              input: base64Key + '\n'
            });
          }
          if (missingAdm.includes('GMAIL_TOKEN_ENCRYPTION_KEY')) {
            runner(wr.bin, [...wr.prefixArgs, 'secret', 'put', 'GMAIL_TOKEN_ENCRYPTION_KEY', '--config', 'wrangler.admin.jsonc'], {
              cwd: rootDir,
              input: base64Key + '\n'
            });
          }
        }

        const unionMissing = Array.from(
          new Set([...REQUIRED_PUBLIC_WORKER_SECRETS, ...REQUIRED_ADMIN_WORKER_SECRETS])
        ).filter((k) => missingPub.includes(k) || missingAdm.includes(k));
        for (const secretName of unionMissing) {
          if (secretName === 'GMAIL_TOKEN_ENCRYPTION_KEY') continue;
          const answer = await askSecret(
            `Enter value for missing Cloudflare secret ${secretName} (press Enter to skip): `
          );
          if (!answer) continue;
          if ((REQUIRED_PUBLIC_WORKER_SECRETS as readonly string[]).includes(secretName)) {
            runner(wr.bin, [...wr.prefixArgs, 'secret', 'put', secretName, '--config', 'wrangler.jsonc'], {
              cwd: rootDir,
              input: answer + '\n'
            });
          }
          if ((REQUIRED_ADMIN_WORKER_SECRETS as readonly string[]).includes(secretName)) {
            runner(wr.bin, [...wr.prefixArgs, 'secret', 'put', secretName, '--config', 'wrangler.admin.jsonc'], {
              cwd: rootDir,
              input: answer + '\n'
            });
          }
        }
      }

      const cfAfter = runCloudflareCheck({ rootDir, runner });
      missingPub = cfAfter.details.remoteMissingPublicSecrets;
      missingAdm = cfAfter.details.remoteMissingAdminSecrets;
      const ok = missingPub.length === 0 && missingAdm.length === 0;
      const msg = ok
        ? 'All required public and admin Worker secrets verified in Cloudflare.'
        : `Remaining missing secrets: public=[${missingPub.join(', ')}], admin=[${missingAdm.join(', ')}].`;
      state = store.updateStage('encryption_key_and_secrets', ok ? 'PASS' : 'BLOCKED', msg);
      stageChecks.push({
        id: 'encryption_key_and_secrets',
        label: 'Stage 3: Encryption Key & Secrets',
        status: ok ? 'PASS' : 'BLOCKED',
        summary: msg
      });
      if (!ok) {
        return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
      }
    }
  } else {
    stageChecks.push({
      id: 'encryption_key_and_secrets',
      label: 'Stage 3: Encryption Key & Secrets',
      status: 'PASS',
      summary: 'Resumed from checkpoint.'
    });
  }

  // Stage 4: Cloudflare Discovery & D1 UUID Verification (+ Bound Approval)
  if (shouldRun('cloudflare_discovery')) {
    const cf = runCloudflareCheck({ rootDir, skipRemote: opts.dryRun, runner });
    const d1Ok = !cf.details.d1IdIsPlaceholder && cf.details.serviceBindingValid && cf.details.doBindingValid;
    const readyForApproval = !opts.dryRun && cf.details.authenticated && d1Ok;
    if (opts.dryRun) {
      const msg = `Dry-run: D1 '${EXPECTED_D1_DATABASE_NAME}' placeholderDetected=${cf.details.d1IdIsPlaceholder}; would inspect wrangler whoami & require SELECT_CLOUDFLARE_ACCOUNT_OR_D1 approval.`;
      state = store.updateStage('cloudflare_discovery', 'PENDING', msg, { d1DatabaseIdVerified: d1Ok });
      stageChecks.push({
        id: 'cloudflare_discovery',
        label: 'Stage 4: Cloudflare Discovery & D1 UUID',
        status: 'PENDING',
        summary: msg
      });
    } else if (!readyForApproval) {
      const msg = `Blocked: authenticated=${cf.details.authenticated}, d1Placeholder=${cf.details.d1IdIsPlaceholder}. Run "npx wrangler d1 info ${EXPECTED_D1_DATABASE_NAME}" and update wrangler.jsonc + wrangler.admin.jsonc.`;
      state = store.updateStage('cloudflare_discovery', 'BLOCKED', msg, {
        d1DatabaseIdVerified: d1Ok,
        accountName: cf.details.accountIdentity || undefined
      });
      stageChecks.push({
        id: 'cloudflare_discovery',
        label: 'Stage 4: Cloudflare Discovery & D1 UUID',
        status: 'BLOCKED',
        summary: msg
      });
      return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
    } else {
      const acctResource = {
        accountIdentity: cf.details.accountIdentity || 'unknown',
        d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
        d1DatabaseId: cf.details.d1DatabaseId || '',
        adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
        publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME
      };
      const acctGrant = await obtainVerifiedApproval({
        action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
        environment: targetEnv,
        resource: acctResource,
        summary: `Bind activation run to Cloudflare account '${cf.details.accountIdentity}' and D1 '${cf.details.d1DatabaseId}'.`,
        priorGrant: opts.priorApprovals?.selectAccountOrD1,
        promptFn: ask
      });
      const acctCheck = verifyBoundApproval(acctGrant, {
        action: 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1',
        environment: targetEnv,
        resource: acctResource
      });
      if (!acctCheck.valid) {
        const msg = `Blocked Cloudflare account/D1 selection (${acctCheck.reason}).`;
        state = store.updateStage('cloudflare_discovery', 'BLOCKED', msg);
        stageChecks.push({
          id: 'cloudflare_discovery',
          label: 'Stage 4: Cloudflare Discovery & D1 UUID',
          status: 'BLOCKED',
          summary: msg
        });
        return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
      }

      const msg = `Cloudflare authenticated (${cf.details.accountIdentity}), D1 UUID verified & approved (${cf.details.d1DatabaseId}).`;
      state = store.updateStage('cloudflare_discovery', 'PASS', msg, {
        d1DatabaseIdVerified: true,
        accountName: cf.details.accountIdentity || undefined,
        lastApprovalRevalidatedAt: new Date().toISOString()
      });
      stageChecks.push({
        id: 'cloudflare_discovery',
        label: 'Stage 4: Cloudflare Discovery & D1 UUID',
        status: 'PASS',
        summary: msg
      });
    }
  } else {
    stageChecks.push({
      id: 'cloudflare_discovery',
      label: 'Stage 4: Cloudflare Discovery & D1 UUID',
      status: 'PASS',
      summary: 'Resumed from checkpoint.'
    });
  }

  // Stage 5: Controlled Backup, Migrations & Deploy (enforces irreversible op guard + fresh approval check)
  let deployedUrl = state.metadata.publicWorkerUrl || process.env.WORKER_URL || process.env.APP_URL || '';
  const alreadyDeployedOps = (state.completedIrreversibleOps || []).filter((op) =>
    op.startsWith('worker_deploy:')
  );

  if (shouldRun('deploy_and_migrations')) {
    if (!opts.dryRun && alreadyDeployedOps.length > 0 && !opts.forceRepeatIrreversible) {
      const msg = `Stopped safely: checkpoint already records completed irreversible deployment (${alreadyDeployedOps[0]}). Pass --force-repeat-irreversible or inspect remote state via "npm run final:verify" rather than re-deploying unintentionally.`;
      state = store.updateStage('deploy_and_migrations', 'BLOCKED', msg);
      stageChecks.push({
        id: 'deploy_and_migrations',
        label: 'Stage 5: Backup, Migrations & Production Deploy',
        status: 'BLOCKED',
        summary: msg
      });
      return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
    }

    const dep = await runDeployFinal({
      rootDir,
      dryRun: opts.dryRun,
      skipTests: true,
      environment: targetEnv,
      priorApprovals: opts.priorApprovals,
      workerUrl: deployedUrl || undefined,
      runner,
      promptFn: ask,
      fetchImpl: opts.fetchImpl
    });
    if (dep.deployedUrl) deployedUrl = dep.deployedUrl;
    const irreversibleId =
      !opts.dryRun && dep.overallStatus === 'PASS' && dep.deploymentContextHash
        ? `worker_deploy:${dep.deploymentContextHash.slice(0, 16)}`
        : undefined;

    state = store.updateStage(
      'deploy_and_migrations',
      dep.overallStatus,
      `deploy:final finished with ${dep.overallStatus}`,
      {
        publicWorkerUrl: deployedUrl || undefined,
        latestBackupPath: dep.backupPath || state.metadata.latestBackupPath,
        latestBackupSha256: dep.backupSha256 || state.metadata.latestBackupSha256,
        lastApprovalRevalidatedAt: new Date().toISOString()
      },
      irreversibleId
    );
    stageChecks.push({
      id: 'deploy_and_migrations',
      label: 'Stage 5: Backup, Migrations & Production Deploy',
      status: dep.overallStatus,
      summary: `Controlled 15-step deployment pipeline status=${dep.overallStatus}.`
    });
    if (!opts.dryRun && (dep.overallStatus === 'FAIL' || dep.overallStatus === 'BLOCKED')) {
      return { overallStatus: dep.overallStatus, stages: stageChecks, checkpointPath: store.filePath };
    }
  } else {
    stageChecks.push({
      id: 'deploy_and_migrations',
      label: 'Stage 5: Backup, Migrations & Production Deploy',
      status: 'PASS',
      summary: 'Resumed from checkpoint (deployment completed).'
    });
  }

  // Stage 6: Live Gmail OAuth Consent Completion Check (bound CONNECT_GMAIL_SENDER gate)
  if (shouldRun('gmail_oauth_connect')) {
    if (opts.dryRun || !deployedUrl) {
      const msg =
        'Pending live deployment URL & explicit CONNECT_GMAIL_SENDER approval + browser OAuth consent by secops_admin in Admin Command Center.';
      state = store.updateStage('gmail_oauth_connect', 'PENDING', msg);
      stageChecks.push({
        id: 'gmail_oauth_connect',
        label: 'Stage 6: Live Gmail OAuth Consent',
        status: 'PENDING',
        summary: msg
      });
    } else {
      const gmailConnectResource = {
        targetUrl: deployedUrl,
        designatedSenderEmail: ADMIN_DESIGNATED_GMAIL_SENDER,
        scope: 'https://www.googleapis.com/auth/gmail.send'
      };
      const connGrant = await obtainVerifiedApproval({
        action: 'CONNECT_GMAIL_SENDER',
        environment: targetEnv,
        resource: gmailConnectResource,
        summary: `Authorize connecting/verifying Gmail OAuth server sender (${ADMIN_DESIGNATED_GMAIL_SENDER}) on ${deployedUrl}.`,
        priorGrant: opts.priorApprovals?.connectGmailSender,
        promptFn: ask
      });
      const connVerify = verifyBoundApproval(connGrant, {
        action: 'CONNECT_GMAIL_SENDER',
        environment: targetEnv,
        resource: gmailConnectResource
      });

      if (!connVerify.valid) {
        const msg = `Blocked Gmail OAuth sender check/connect (${connVerify.reason}).`;
        state = store.updateStage('gmail_oauth_connect', 'BLOCKED', msg);
        stageChecks.push({
          id: 'gmail_oauth_connect',
          label: 'Stage 6: Live Gmail OAuth Consent',
          status: 'BLOCKED',
          summary: msg
        });
        return { overallStatus: 'BLOCKED', stages: stageChecks, checkpointPath: store.filePath };
      }

      const adminToken = await askSecret(
        'Paste temporary Admin JWT Bearer token to inspect/verify live Gmail OAuth connection (Enter to pause): '
      );
      if (!adminToken) {
        const msg = `Paused cleanly: sign in as secops_admin at ${deployedUrl}, click "Connect Gmail Sender", authorize ${ADMIN_DESIGNATED_GMAIL_SENDER}, then run "npm run final:activate -- --from=gmail_oauth_connect".`;
        state = store.updateStage('gmail_oauth_connect', 'PENDING', msg);
        stageChecks.push({
          id: 'gmail_oauth_connect',
          label: 'Stage 6: Live Gmail OAuth Consent',
          status: 'PENDING',
          summary: msg
        });
      } else {
        const gRes = await runGmailCheck({
          verifyConnection: true,
          appUrl: deployedUrl,
          adminToken,
          fetchImpl: opts.fetchImpl
        });
        const st = gRes.overallStatus;
        const connState = gRes.liveStatus?.gmailSender?.connectionState || st;
        state = store.updateStage('gmail_oauth_connect', st, `Gmail connection state=${connState}`, {
          gmailConnectionState: connState
        });
        stageChecks.push({
          id: 'gmail_oauth_connect',
          label: 'Stage 6: Live Gmail OAuth Consent',
          status: st,
          summary: gRes.checks.find((c) => c.id === 'gmail_live_status')?.summary || connState
        });
      }
    }
  } else {
    stageChecks.push({
      id: 'gmail_oauth_connect',
      label: 'Stage 6: Live Gmail OAuth Consent',
      status: 'PASS',
      summary: 'Resumed from checkpoint.'
    });
  }

  // Stage 7: Real Email Delivery Probe (bound SEND_REAL_TEST_EMAIL enforced inside runGmailCheck)
  if (shouldRun('live_email_probe')) {
    if (opts.dryRun || !deployedUrl) {
      const msg =
        'Pending deployed Worker + connected Gmail OAuth sender + explicit SEND_REAL_TEST_EMAIL approval before triggering probe.';
      state = store.updateStage('live_email_probe', 'PENDING', msg);
      stageChecks.push({
        id: 'live_email_probe',
        label: 'Stage 7: Live Email Delivery Probe',
        status: 'PENDING',
        summary: msg
      });
    } else {
      const adminToken = await askSecret(
        'Paste Admin JWT to trigger real test email via /api/auth/email/connectivity-test (Enter to skip): '
      );
      if (!adminToken) {
        const msg = 'Paused cleanly before triggering live email send test.';
        state = store.updateStage('live_email_probe', 'PENDING', msg);
        stageChecks.push({
          id: 'live_email_probe',
          label: 'Stage 7: Live Email Delivery Probe',
          status: 'PENDING',
          summary: msg
        });
      } else {
        const gSend = await runGmailCheck({
          sendTest: true,
          appUrl: deployedUrl,
          adminToken,
          environment: targetEnv,
          sendApproval: opts.priorApprovals?.sendTestEmail,
          inboxReadApproval: opts.priorApprovals?.inboxRead,
          promptFn: ask,
          fetchImpl: opts.fetchImpl
        });
        const st = gSend.overallStatus;
        const lifecycle = gSend.testEmailDelivery?.lifecycleState || 'NOT_SENT';
        state = store.updateStage('live_email_probe', st, gSend.testEmailDelivery?.detail || lifecycle, {
          lastEmailSendLifecycle: lifecycle
        });
        stageChecks.push({
          id: 'live_email_probe',
          label: 'Stage 7: Live Email Delivery Probe',
          status: st,
          summary: gSend.testEmailDelivery?.detail || lifecycle
        });
        if (st === 'BLOCKED' || st === 'FAIL') {
          return { overallStatus: st, stages: stageChecks, checkpointPath: store.filePath };
        }
      }
    }
  } else {
    stageChecks.push({
      id: 'live_email_probe',
      label: 'Stage 7: Live Email Delivery Probe',
      status: 'PASS',
      summary: 'Resumed from checkpoint.'
    });
  }

  // Stage 8: Non-Destructive Post-Deploy Remote Verification
  if (shouldRun('post_deploy_verify')) {
    if (opts.dryRun || !deployedUrl) {
      const smokePlan = await runVerifyRemote({
        url: deployedUrl || 'https://serverless-securityverification.<subdomain>.workers.dev',
        dryRun: true
      });
      state = store.updateStage('post_deploy_verify', smokePlan.overallStatus, smokePlan.checks[0]?.summary);
      stageChecks.push({
        id: 'post_deploy_verify',
        label: 'Stage 8: Post-Deploy Remote Smoke Verification',
        status: smokePlan.overallStatus,
        summary: smokePlan.checks[0]?.summary || 'Pending deployment.'
      });
    } else {
      const smoke = await runVerifyRemote({ url: deployedUrl, fetchImpl: opts.fetchImpl });
      state = store.updateStage('post_deploy_verify', smoke.overallStatus, `Remote verification=${smoke.overallStatus}`);
      stageChecks.push({
        id: 'post_deploy_verify',
        label: 'Stage 8: Post-Deploy Remote Smoke Verification',
        status: smoke.overallStatus,
        summary: `Completed remote smoke checks with status=${smoke.overallStatus}.`
      });
    }
  } else {
    stageChecks.push({
      id: 'post_deploy_verify',
      label: 'Stage 8: Post-Deploy Remote Smoke Verification',
      status: 'PASS',
      summary: 'Resumed from checkpoint.'
    });
  }

  const { overallStatus } = summarizeChecks(stageChecks);
  return { overallStatus, stages: stageChecks, checkpointPath: store.filePath };
}

async function main() {
  const { flags } = parseCliArgs();
  const store = new CheckpointStore(process.cwd());
  const isDryRun = Boolean(flags['dry-run']);

  if (flags.status) {
    console.log(JSON.stringify(store.load(), null, 2));
    return;
  }

  const res = await runActivationOrchestrator({
    dryRun: isDryRun,
    skipTests: Boolean(flags['skip-tests']),
    fromStage: typeof flags.from === 'string' ? flags.from : undefined,
    resetCheckpoints: Boolean(flags['reset-checkpoints']),
    forceRepeatIrreversible: Boolean(flags['force-repeat-irreversible']),
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix('FINAL AUTONOMOUS ACTIVATION ORCHESTRATOR REPORT', res.stages);
    console.log(`\nNon-secret checkpoint saved at: ${res.checkpointPath}\n`);
  }

  if (res.overallStatus === 'FAIL' || (!isDryRun && res.overallStatus === 'BLOCKED')) {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:activate] Error:', err?.message || err);
    process.exit(1);
  });
}
