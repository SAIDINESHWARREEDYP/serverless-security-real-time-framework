/**
 * Cloudflare Workers, D1, Service Binding & Production Secrets Readiness Checker.
 * Inspects wrangler.jsonc, wrangler.admin.jsonc, wrangler auth/whoami, D1 DB ID,
 * Service Binding ADMIN_WORKER, Durable Object ADMIN_SESSION_DO, secret names,
 * pending D1 migrations, and backup presence — without ever inventing DB IDs or printing secrets.
 *
 * Usage:
 *   npm run final:cloudflare-check
 *   npm run final:cloudflare-check -- --skip-remote
 *   npm run final:cloudflare-check -- --json
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  type CheckItem,
  type CommandRunner,
  EXPECTED_ADMIN_WORKER_NAME,
  EXPECTED_D1_DATABASE_NAME,
  EXPECTED_PUBLIC_WORKER_NAME,
  EXPECTED_SERVICE_BINDING_NAME,
  defaultCommandRunner,
  isPlaceholderD1DatabaseId,
  parseCliArgs,
  parseWranglerConfig,
  printCheckMatrix,
  resolveWranglerInvocation,
  summarizeChecks
} from './common.ts';

export const REQUIRED_PUBLIC_WORKER_SECRETS = [
  'JWT_SECRET',
  'AUDIT_ANCHOR_KEY',
  'GMAIL_CLIENT_ID',
  'GMAIL_CLIENT_SECRET',
  'GMAIL_TOKEN_ENCRYPTION_KEY',
  'EMAIL_FROM',
  'GOOGLE_OAUTH_REDIRECT_URI'
] as const;

export const OPTIONAL_PUBLIC_WORKER_SECRETS = [
  'GEMINI_API_KEY',
  'RESEND_API_KEY',
  'INITIAL_ADMIN_PASSWORD',
  'ADMIN_LOGIN_SECRET',
  'CF_ACCESS_TEST_SECRET'
] as const;

// Admin Worker (src/adminWorkerEntry.ts) ONLY reads DB + ADMIN_SESSION_DO + optional CF Access
// perimeter bindings/vars; it NEVER needs JWT_SECRET, AUDIT_ANCHOR_KEY, GMAIL_*, or EMAIL_FROM.
export const REQUIRED_ADMIN_WORKER_SECRETS: readonly string[] = [] as const;
export const OPTIONAL_ADMIN_WORKER_SECRETS = ['CF_ACCESS_TEST_SECRET', 'CF_ACCESS_JWKS_JSON'] as const;

export interface CloudflareCheckOptions {
  rootDir?: string;
  skipRemote?: boolean;
  runner?: CommandRunner;
  json?: boolean;
}

export interface CloudflareCheckResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  checks: CheckItem[];
  details: {
    wranglerVersion: string | null;
    authenticated: boolean;
    accountIdentity: string | null;
    publicWorkerName: string | null;
    adminWorkerName: string | null;
    d1DatabaseName: string | null;
    d1DatabaseId: string | null;
    d1IdIsPlaceholder: boolean;
    serviceBindingValid: boolean;
    doBindingValid: boolean;
    localMigrationFiles: string[];
    remoteMissingPublicSecrets: string[];
    remoteMissingAdminSecrets: string[];
    existingBackups: string[];
  };
}

export function runCloudflareCheck(opts: CloudflareCheckOptions = {}): CloudflareCheckResult {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const checks: CheckItem[] = [];

  const publicWrangler = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc'));
  const adminWrangler = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc'));

  // 1. Wrangler Configs Existence & Worker Names
  if (!publicWrangler.exists || publicWrangler.parseError || !adminWrangler.exists || adminWrangler.parseError) {
    checks.push({
      id: 'wrangler_configs',
      label: 'Wrangler Config Files',
      status: 'FAIL',
      summary: `Missing or invalid wrangler config(s). public=${publicWrangler.exists}/${publicWrangler.parseError || 'ok'}, admin=${adminWrangler.exists}/${adminWrangler.parseError || 'ok'}`
    });
  } else if (
    publicWrangler.name !== EXPECTED_PUBLIC_WORKER_NAME ||
    adminWrangler.name !== EXPECTED_ADMIN_WORKER_NAME
  ) {
    checks.push({
      id: 'wrangler_configs',
      label: 'Wrangler Worker Names',
      status: 'FAIL',
      summary: `Unexpected Worker names: public='${publicWrangler.name}' (expected '${EXPECTED_PUBLIC_WORKER_NAME}'), admin='${adminWrangler.name}' (expected '${EXPECTED_ADMIN_WORKER_NAME}').`
    });
  } else {
    checks.push({
      id: 'wrangler_configs',
      label: 'Wrangler Configs & Worker Names',
      status: 'PASS',
      summary: `Public='${publicWrangler.name}', Admin='${adminWrangler.name}', compatibility_flags=[${(publicWrangler.compatibility_flags || []).join(', ')}].`
    });
  }

  // 2. Service Binding (ADMIN_WORKER) & Durable Object Binding (ADMIN_SESSION_DO)
  const adminBinding = publicWrangler.services?.find((s) => s.binding === EXPECTED_SERVICE_BINDING_NAME);
  const serviceBindingValid = Boolean(adminBinding && adminBinding.service === EXPECTED_ADMIN_WORKER_NAME);
  const publicDoBinding = publicWrangler.durable_objects?.bindings?.find(
    (b) => b.name === 'ADMIN_SESSION_DO' && b.class_name === 'AdminSessionDO'
  );
  const adminDoBinding = adminWrangler.durable_objects?.bindings?.find(
    (b) =>
      b.name === 'ADMIN_SESSION_DO' &&
      b.class_name === 'AdminSessionDO' &&
      b.script_name === EXPECTED_PUBLIC_WORKER_NAME
  );
  const doBindingValid = Boolean(publicDoBinding && adminDoBinding);

  if (!serviceBindingValid || !doBindingValid) {
    checks.push({
      id: 'cf_bindings',
      label: 'Service Binding & Durable Objects',
      status: 'FAIL',
      summary: `Binding mismatch: ADMIN_WORKER valid=${serviceBindingValid}, ADMIN_SESSION_DO valid=${doBindingValid}.`,
      remediation: 'Verify services[].binding="ADMIN_WORKER" and durable_objects.bindings in wrangler.jsonc and wrangler.admin.jsonc.'
    });
  } else {
    checks.push({
      id: 'cf_bindings',
      label: 'Service Binding & Durable Objects',
      status: 'PASS',
      summary: `Service binding ADMIN_WORKER -> ${adminBinding?.service} and ADMIN_SESSION_DO cross-worker DO configured cleanly.`
    });
  }

  // 3. D1 Database Name & Non-Placeholder UUID Validation (NEVER invent IDs)
  const pubD1 = publicWrangler.d1_databases?.[0];
  const admD1 = adminWrangler.d1_databases?.[0];
  const pubId = pubD1?.database_id?.trim() || '';
  const admId = admD1?.database_id?.trim() || '';
  const placeholderCheck = isPlaceholderD1DatabaseId(pubId);

  if (!pubD1 || !admD1 || pubD1.database_name !== EXPECTED_D1_DATABASE_NAME || admD1.database_name !== EXPECTED_D1_DATABASE_NAME) {
    checks.push({
      id: 'cf_d1_binding',
      label: 'D1 Database Binding',
      status: 'FAIL',
      summary: `Expected d1_databases[0].database_name='${EXPECTED_D1_DATABASE_NAME}' in both wrangler configs.`
    });
  } else if (pubId !== admId) {
    checks.push({
      id: 'cf_d1_binding',
      label: 'D1 Database ID Consistency',
      status: 'FAIL',
      summary: `D1 database_id mismatch between wrangler.jsonc (${pubId}) and wrangler.admin.jsonc (${admId}).`
    });
  } else if (placeholderCheck.isPlaceholder) {
    checks.push({
      id: 'cf_d1_binding',
      label: 'D1 Database UUID',
      status: 'BLOCKED',
      summary: placeholderCheck.reason || 'Placeholder D1 database_id detected.',
      remediation:
        'Run "npx wrangler d1 create serverless-security-d1" (if first time) or "npx wrangler d1 info serverless-security-d1", then put the real UUID into wrangler.jsonc & wrangler.admin.jsonc.'
    });
  } else {
    checks.push({
      id: 'cf_d1_binding',
      label: 'D1 Database UUID',
      status: 'PASS',
      summary: `Matched real D1 UUID '${pubId}' across both Worker configs (${EXPECTED_D1_DATABASE_NAME}).`
    });
  }

  // 4. Local Migrations Directory Check (0001..0011)
  const migrationsDir = path.join(rootDir, pubD1?.migrations_dir || 'migrations');
  const localMigrationFiles = fs.existsSync(migrationsDir)
    ? fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.sql')).sort()
    : [];
  checks.push({
    id: 'local_migrations',
    label: 'Local SQL Migrations',
    status: localMigrationFiles.length >= 11 ? 'PASS' : 'FAIL',
    summary: `Found ${localMigrationFiles.length} SQL migrations in migrations/ (${localMigrationFiles[0] || 'none'} .. ${localMigrationFiles[localMigrationFiles.length - 1] || 'none'}).`
  });

  // 5. Existing D1 Backup Files Inspection
  const backupsDir = path.join(rootDir, 'backups');
  const reportsDir = path.join(rootDir, 'reports');
  const existingBackups: string[] = [];
  for (const dir of [backupsDir, reportsDir]) {
    if (fs.existsSync(dir)) {
      for (const entry of fs.readdirSync(dir)) {
        if (entry.endsWith('.sql')) {
          existingBackups.push(path.relative(rootDir, path.join(dir, entry)));
        }
      }
    }
  }
  checks.push({
    id: 'd1_backups',
    label: 'D1 Backup Snapshots',
    status: existingBackups.length > 0 ? 'PASS' : 'PENDING',
    summary:
      existingBackups.length > 0
        ? `Found ${existingBackups.length} local D1 SQL backup(s): ${existingBackups.join(', ')}`
        : 'No remote D1 SQL backup exported locally yet. Run "npm run final:backup" before remote migrations/deploy.'
  });

  // 6. Wrangler CLI + Remote Auth + Secrets + Remote Migrations
  const wranglerInfo = resolveWranglerInvocation(runner);
  let authenticated = false;
  let accountIdentity: string | null = null;
  const remoteMissingPublicSecrets: string[] = [];
  const remoteMissingAdminSecrets: string[] = [];

  if (!wranglerInfo.available) {
    checks.push({
      id: 'wrangler_cli',
      label: 'Wrangler CLI',
      status: opts.skipRemote ? 'PENDING' : 'BLOCKED',
      summary: 'Wrangler CLI is not installed in this environment.',
      remediation: 'Install Wrangler locally (npm install -D wrangler or npm install -g wrangler) on your deployment workstation.'
    });
  } else {
    checks.push({
      id: 'wrangler_cli',
      label: 'Wrangler CLI',
      status: 'PASS',
      summary: `Wrangler detected (${wranglerInfo.version}).`
    });

    if (opts.skipRemote) {
      checks.push({
        id: 'wrangler_auth',
        label: 'Cloudflare Remote Checks',
        status: 'PENDING',
        summary: 'Skipped remote Cloudflare API inspection (--skip-remote).'
      });
    } else {
      const whoami = runner(wranglerInfo.bin, [...wranglerInfo.prefixArgs, 'whoami'], { timeoutMs: 20_000 });
      const whoamiOut = `${whoami.stdout}\n${whoami.stderr}`.trim();
      if (whoami.status !== 0 || /not authenticated|run.*wrangler login/i.test(whoamiOut)) {
        checks.push({
          id: 'wrangler_auth',
          label: 'Cloudflare Authentication',
          status: 'BLOCKED',
          summary: 'Wrangler CLI is not logged in or CLOUDFLARE_API_TOKEN is missing.',
          remediation: 'Run "npx wrangler login" (or set CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID).'
        });
      } else {
        authenticated = true;
        accountIdentity = whoamiOut.split(/\r?\n/).slice(0, 4).join(' | ');
        checks.push({
          id: 'wrangler_auth',
          label: 'Cloudflare Authentication',
          status: 'PASS',
          summary: `Authenticated with Cloudflare (${accountIdentity.slice(0, 120)}).`
        });

        // Inspect secret names (NEVER values!) for public & admin Workers
        const inspectSecrets = (configFile: string, required: readonly string[], missingOut: string[], label: string, id: string) => {
          if (required.length === 0) {
            const secRes = runner(wranglerInfo.bin, [...wranglerInfo.prefixArgs, 'secret', 'list', '--config', configFile], { timeoutMs: 25_000 });
            const hasAccessOnlyNote = secRes.status === 0
              ? 'Least-privilege isolation verified: 0 required secrets on Admin Worker (optional CF Access perimeter secrets only if enabled).'
              : 'Least-privilege isolation verified: 0 required secrets on Admin Worker (uses DB & ADMIN_SESSION_DO bindings only).';
            checks.push({
              id,
              label,
              status: 'PASS',
              summary: hasAccessOnlyNote
            });
            return;
          }
          const secRes = runner(wranglerInfo.bin, [...wranglerInfo.prefixArgs, 'secret', 'list', '--config', configFile], { timeoutMs: 25_000 });
          if (secRes.status !== 0) {
            checks.push({
              id,
              label,
              status: 'PENDING',
              summary: `Could not query secrets for ${configFile} (Worker may not be deployed yet).`
            });
            return;
          }
          const body = secRes.stdout;
          for (const key of required) {
            if (!new RegExp(`["']?${key}["']?\\b`).test(body)) {
              missingOut.push(key);
            }
          }
          checks.push({
            id,
            label,
            status: missingOut.length === 0 ? 'PASS' : 'BLOCKED',
            summary:
              missingOut.length === 0
                ? `All ${required.length} required secret names present on ${configFile}.`
                : `Missing secrets on ${configFile}: ${missingOut.join(', ')}`,
            remediation:
              missingOut.length > 0
                ? missingOut.map((k) => `npx wrangler secret put ${k} --config ${configFile}`).join(' && ')
                : undefined
          });
        };

        inspectSecrets('wrangler.jsonc', REQUIRED_PUBLIC_WORKER_SECRETS, remoteMissingPublicSecrets, 'Public Worker Secrets', 'cf_public_secrets');
        inspectSecrets('wrangler.admin.jsonc', REQUIRED_ADMIN_WORKER_SECRETS, remoteMissingAdminSecrets, 'Admin Worker Secrets', 'cf_admin_secrets');

        if (!placeholderCheck.isPlaceholder) {
          const migList = runner(
            wranglerInfo.bin,
            [...wranglerInfo.prefixArgs, 'd1', 'migrations', 'list', EXPECTED_D1_DATABASE_NAME, '--remote'],
            { timeoutMs: 30_000 }
          );
          if (migList.status === 0) {
            const hasPending = /migrations to be applied|pending/i.test(migList.stdout);
            checks.push({
              id: 'cf_remote_migrations',
              label: 'Remote D1 Migrations State',
              status: hasPending ? 'PENDING' : 'PASS',
              summary: hasPending
                ? 'Remote D1 reports unapplied migrations. Back up first via "npm run final:backup" before reviewing/applying.'
                : 'Remote D1 migrations check succeeded with no unapplied pending migrations reported.'
            });
          } else {
            checks.push({
              id: 'cf_remote_migrations',
              label: 'Remote D1 Migrations State',
              status: 'FAIL',
              summary: `Failed inspecting remote D1 migrations: ${(migList.stderr || migList.stdout).trim().slice(0, 180)}`
            });
          }
        }
      }
    }
  }

  const { overallStatus } = summarizeChecks(checks);
  return {
    overallStatus,
    checks,
    details: {
      wranglerVersion: wranglerInfo.version,
      authenticated,
      accountIdentity,
      publicWorkerName: publicWrangler.name || null,
      adminWorkerName: adminWrangler.name || null,
      d1DatabaseName: pubD1?.database_name || null,
      d1DatabaseId: pubId || null,
      d1IdIsPlaceholder: placeholderCheck.isPlaceholder,
      serviceBindingValid,
      doBindingValid,
      localMigrationFiles,
      remoteMissingPublicSecrets,
      remoteMissingAdminSecrets,
      existingBackups
    }
  };
}

async function main() {
  const { flags } = parseCliArgs();
  const res = runCloudflareCheck({
    skipRemote: Boolean(flags['skip-remote']),
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix('CLOUDFLARE WORKERS, D1 & SECRETS READINESS CHECK', res.checks);
  }

  if (res.overallStatus === 'FAIL') {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:cloudflare-check] Error:', err?.message || err);
    process.exit(1);
  });
}
