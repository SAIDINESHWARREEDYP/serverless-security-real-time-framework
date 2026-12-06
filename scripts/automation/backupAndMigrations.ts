/**
 * Safe D1 Backup, Integrity Verification, Pending Migrations Inspector & Gated Restore CLI (`npm run final:backup`).
 * - Verifies remote D1 database identity (matching real UUID in both wrangler.jsonc & wrangler.admin.jsonc)
 * - Exports non-overwriting timestamped `backups/d1_serverless-security-d1_<UTC>.sql` snapshot
 * - Verifies backup file non-empty, valid SQL statements, and records SHA-256 digest
 * - Lists all pending migrations for manual review
 * - STOPS cleanly BEFORE applying any remote migration
 * - Any rollback/restore path requires explicit resource-bound approval (ROLLBACK_OR_RESTORE_D1)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import {
  type BoundApprovalGrant,
  obtainVerifiedApproval,
  verifyBoundApproval
} from './approvalGate.ts';
import {
  type CheckItem,
  type CommandRunner,
  EXPECTED_D1_DATABASE_NAME,
  defaultCommandRunner,
  formatUtcTimestampCompact,
  hashFileSha256,
  isPlaceholderD1DatabaseId,
  parseCliArgs,
  parseWranglerConfig,
  printCheckMatrix,
  resolveWranglerInvocation,
  summarizeChecks
} from './common.ts';

export interface BackupOptions {
  rootDir?: string;
  runner?: CommandRunner;
  dryRun?: boolean;
  timestamp?: string;
  json?: boolean;
}

export interface BackupResult {
  overallStatus: 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';
  backupPath: string | null;
  backupBytes: number;
  backupSha256: string | null;
  verifiedD1Uuid: string | null;
  pendingMigrationsOutput: string;
  pendingMigrationFiles: string[];
  stoppedBeforeApplyingMigrations: boolean;
  checks: CheckItem[];
}

export function extractRemoteD1Uuid(d1InfoStdout: string): string | null {
  try {
    const parsed = JSON.parse(d1InfoStdout);
    const candidate = parsed?.uuid || parsed?.database_id || parsed?.id || '';
    if (typeof candidate === 'string' && !isPlaceholderD1DatabaseId(candidate).isPlaceholder) {
      return candidate.trim();
    }
  } catch {
    const m = d1InfoStdout.match(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i);
    if (m && !isPlaceholderD1DatabaseId(m[0]).isPlaceholder) {
      return m[0].trim();
    }
  }
  return null;
}

export function runBackupAndMigrationsInspection(opts: BackupOptions = {}): BackupResult {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const checks: CheckItem[] = [];

  const pubCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc'));
  const admCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc'));
  const pubD1 = pubCfg.d1_databases?.[0];
  const admD1 = admCfg.d1_databases?.[0];

  if (!pubD1 || !admD1 || pubD1.database_name !== EXPECTED_D1_DATABASE_NAME || admD1.database_name !== EXPECTED_D1_DATABASE_NAME) {
    checks.push({
      id: 'backup_d1_config',
      label: 'D1 Binding Validation',
      status: 'FAIL',
      summary: `Expected database_name='${EXPECTED_D1_DATABASE_NAME}' in both wrangler.jsonc and wrangler.admin.jsonc.`
    });
    return {
      overallStatus: 'FAIL',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  if ((pubD1.database_id || '') !== (admD1.database_id || '')) {
    checks.push({
      id: 'backup_d1_config',
      label: 'D1 UUID Consistency',
      status: 'FAIL',
      summary: 'D1 database_id mismatch between wrangler.jsonc and wrangler.admin.jsonc.'
    });
    return {
      overallStatus: 'FAIL',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  const placeholderCheck = isPlaceholderD1DatabaseId(pubD1.database_id);
  if (placeholderCheck.isPlaceholder) {
    checks.push({
      id: 'backup_d1_uuid',
      label: 'D1 Database UUID',
      status: 'BLOCKED',
      summary: placeholderCheck.reason || 'Placeholder D1 UUID detected.',
      remediation: 'Run "npx wrangler d1 info serverless-security-d1" and update both wrangler.jsonc and wrangler.admin.jsonc with the real Cloudflare D1 UUID before exporting.'
    });
    return {
      overallStatus: 'BLOCKED',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  const expectedUuid = pubD1.database_id!.trim();
  const wranglerInfo = resolveWranglerInvocation(runner);
  if (!wranglerInfo.available) {
    checks.push({
      id: 'backup_wrangler',
      label: 'Wrangler CLI',
      status: 'BLOCKED',
      summary: 'Wrangler CLI is not available.',
      remediation: 'Install Wrangler (npm install -D wrangler) and run "npx wrangler login".'
    });
    return {
      overallStatus: 'BLOCKED',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  const d1Info = runner(
    wranglerInfo.bin,
    [...wranglerInfo.prefixArgs, 'd1', 'info', EXPECTED_D1_DATABASE_NAME, '--json'],
    { cwd: rootDir, timeoutMs: 30_000 }
  );
  if (d1Info.status !== 0) {
    checks.push({
      id: 'backup_d1_identity',
      label: 'Remote D1 Identity Verification',
      status: 'BLOCKED',
      summary: `Could not verify remote D1 '${EXPECTED_D1_DATABASE_NAME}': ${(d1Info.stderr || d1Info.stdout).trim().slice(0, 180)}`,
      remediation: 'Authenticate via "npx wrangler login" and ensure D1 database serverless-security-d1 exists on your account.'
    });
    return {
      overallStatus: 'BLOCKED',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  const remoteUuid = extractRemoteD1Uuid(d1Info.stdout);
  if (remoteUuid && remoteUuid.toLowerCase() !== expectedUuid.toLowerCase()) {
    checks.push({
      id: 'backup_d1_identity',
      label: 'Remote D1 Identity Verification',
      status: 'FAIL',
      summary: `Remote D1 UUID mismatch: wrangler config expects '${expectedUuid}', remote info reported '${remoteUuid}'.`
    });
    return {
      overallStatus: 'FAIL',
      backupPath: null,
      backupBytes: 0,
      backupSha256: null,
      verifiedD1Uuid: null,
      pendingMigrationsOutput: '',
      pendingMigrationFiles: [],
      stoppedBeforeApplyingMigrations: true,
      checks
    };
  }

  checks.push({
    id: 'backup_d1_identity',
    label: 'Remote D1 Identity Verification',
    status: 'PASS',
    summary: `Verified target D1 database '${EXPECTED_D1_DATABASE_NAME}' (${expectedUuid}).`
  });

  const backupsDir = path.join(rootDir, 'backups');
  if (!opts.dryRun) {
    fs.mkdirSync(backupsDir, { recursive: true });
  }
  const stamp = opts.timestamp || formatUtcTimestampCompact();
  let candidateName = `d1_${EXPECTED_D1_DATABASE_NAME}_${stamp}.sql`;
  let backupAbsPath = path.join(backupsDir, candidateName);
  // Guarantee we NEVER overwrite an existing backup file
  let suffix = 1;
  while (fs.existsSync(backupAbsPath)) {
    candidateName = `d1_${EXPECTED_D1_DATABASE_NAME}_${stamp}_${suffix}.sql`;
    backupAbsPath = path.join(backupsDir, candidateName);
    suffix += 1;
  }

  let backupBytes = 0;
  let backupSha256: string | null = null;
  if (opts.dryRun) {
    checks.push({
      id: 'backup_export',
      label: 'Remote D1 Backup Export',
      status: 'PENDING',
      summary: `Dry-run: would export '${EXPECTED_D1_DATABASE_NAME}' cleanly to ${path.relative(rootDir, backupAbsPath)}`
    });
  } else {
    const exp = runner(
      wranglerInfo.bin,
      [...wranglerInfo.prefixArgs, 'd1', 'export', EXPECTED_D1_DATABASE_NAME, '--remote', `--output=${backupAbsPath}`],
      { cwd: rootDir, timeoutMs: 120_000 }
    );
    if (exp.status !== 0) {
      checks.push({
        id: 'backup_export',
        label: 'Remote D1 Backup Export',
        status: 'FAIL',
        summary: `wrangler d1 export failed: ${(exp.stderr || exp.stdout).trim().slice(0, 200)}`
      });
      return {
        overallStatus: 'FAIL',
        backupPath: null,
        backupBytes: 0,
        backupSha256: null,
        verifiedD1Uuid: expectedUuid,
        pendingMigrationsOutput: '',
        pendingMigrationFiles: [],
        stoppedBeforeApplyingMigrations: true,
        checks
      };
    }

    if (!fs.existsSync(backupAbsPath) || fs.statSync(backupAbsPath).size <= 0) {
      checks.push({
        id: 'backup_export',
        label: 'Remote D1 Backup Export',
        status: 'FAIL',
        summary: `Export completed but backup file missing or empty at ${path.relative(rootDir, backupAbsPath)}.`
      });
      return {
        overallStatus: 'FAIL',
        backupPath: null,
        backupBytes: 0,
        backupSha256: null,
        verifiedD1Uuid: expectedUuid,
        pendingMigrationsOutput: '',
        pendingMigrationFiles: [],
        stoppedBeforeApplyingMigrations: true,
        checks
      };
    }

    const sqlContent = fs.readFileSync(backupAbsPath, 'utf8');
    const hasSqlStructure = /\b(CREATE|INSERT|PRAGMA|BEGIN|COMMIT)\b/i.test(sqlContent);
    if (!hasSqlStructure) {
      checks.push({
        id: 'backup_export',
        label: 'Remote D1 Backup Integrity Check',
        status: 'FAIL',
        summary: `Exported file ${path.relative(rootDir, backupAbsPath)} lacks recognizable SQL DDL/DML content.`
      });
      return {
        overallStatus: 'FAIL',
        backupPath: path.relative(rootDir, backupAbsPath),
        backupBytes: fs.statSync(backupAbsPath).size,
        backupSha256: null,
        verifiedD1Uuid: expectedUuid,
        pendingMigrationsOutput: '',
        pendingMigrationFiles: [],
        stoppedBeforeApplyingMigrations: true,
        checks
      };
    }

    backupBytes = fs.statSync(backupAbsPath).size;
    backupSha256 = hashFileSha256(backupAbsPath);
    checks.push({
      id: 'backup_export',
      label: 'Remote D1 Backup Export & Integrity',
      status: 'PASS',
      summary: `Verified non-empty SQL backup (${backupBytes} bytes, sha256=${backupSha256.slice(0, 16)}...) at ${path.relative(rootDir, backupAbsPath)}.`
    });
  }

  // List ALL pending migrations cleanly and STOP before applying
  const migList = runner(
    wranglerInfo.bin,
    [...wranglerInfo.prefixArgs, 'd1', 'migrations', 'list', EXPECTED_D1_DATABASE_NAME, '--remote'],
    { cwd: rootDir, timeoutMs: 30_000 }
  );
  const pendingOut = `${migList.stdout}\n${migList.stderr}`.trim();
  const pendingMigrationFiles = Array.from(new Set(pendingOut.match(/\b\d{4}_[A-Za-z0-9_.-]+\.sql\b/g) || []));

  if (migList.status !== 0) {
    checks.push({
      id: 'backup_migrations_list',
      label: 'Pending Migrations Inspection',
      status: 'FAIL',
      summary: `Failed listing remote migrations: ${pendingOut.slice(0, 180)}`
    });
  } else {
    checks.push({
      id: 'backup_migrations_list',
      label: 'Pending Migrations Inspection',
      status: 'PASS',
      summary:
        pendingMigrationFiles.length > 0
          ? `Found ${pendingMigrationFiles.length} unapplied migration(s): ${pendingMigrationFiles.join(', ')}. STOPPED safely before apply.`
          : 'Inspected remote D1 migrations list and STOPPED safely before applying any migrations.',
      detail: pendingOut.split(/\r?\n/).slice(0, 15).join(' | '),
      remediation: `Review migrations above, then deploy/apply only with explicit operator approval.`
    });
  }

  const { overallStatus } = summarizeChecks(checks);
  return {
    overallStatus,
    backupPath: path.relative(rootDir, backupAbsPath),
    backupBytes,
    backupSha256,
    verifiedD1Uuid: expectedUuid,
    pendingMigrationsOutput: pendingOut,
    pendingMigrationFiles,
    stoppedBeforeApplyingMigrations: true,
    checks
  };
}

export interface RestoreOptions {
  rootDir?: string;
  backupRelativePath: string;
  environment?: string;
  runner?: CommandRunner;
  promptFn?: (q: string) => Promise<string>;
  priorApproval?: BoundApprovalGrant;
  dryRun?: boolean;
}

/**
 * Controlled, approval-gated D1 rollback / snapshot restoration helper.
 * Rejects without explicit ROLLBACK_OR_RESTORE_D1 approval bound to exact backup path + SHA-256 + D1 UUID.
 */
export async function runControlledD1RestorePlan(opts: RestoreOptions): Promise<{
  status: 'PASS' | 'BLOCKED' | 'FAIL' | 'PENDING';
  summary: string;
  approvalValid: boolean;
}> {
  const rootDir = path.resolve(opts.rootDir || process.cwd());
  const runner = opts.runner || defaultCommandRunner;
  const environment = opts.environment || 'production';

  const pubCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.jsonc'));
  const admCfg = parseWranglerConfig(path.join(rootDir, 'wrangler.admin.jsonc'));
  const d1Id = pubCfg.d1_databases?.[0]?.database_id?.trim() || '';
  if (!d1Id || d1Id !== admCfg.d1_databases?.[0]?.database_id?.trim() || isPlaceholderD1DatabaseId(d1Id).isPlaceholder) {
    return { status: 'BLOCKED', approvalValid: false, summary: 'Blocked restore: valid real D1 database_id missing or mismatched.' };
  }

  const backupAbs = path.resolve(rootDir, opts.backupRelativePath);
  if (!backupAbs.startsWith(rootDir + path.sep) || !fs.existsSync(backupAbs)) {
    return { status: 'FAIL', approvalValid: false, summary: `Backup file not found cleanly inside workspace: ${opts.backupRelativePath}` };
  }
  const backupSha256 = hashFileSha256(backupAbs);

  const resource = {
    d1DatabaseName: EXPECTED_D1_DATABASE_NAME,
    d1DatabaseId: d1Id,
    backupPath: path.relative(rootDir, backupAbs),
    backupSha256
  };

  if (opts.dryRun) {
    return {
      status: 'PENDING',
      approvalValid: false,
      summary: `Dry-run: restore of ${resource.backupPath} (sha256=${backupSha256.slice(0, 12)}) to ${EXPECTED_D1_DATABASE_NAME} requires ROLLBACK_OR_RESTORE_D1 approval.`
    };
  }

  const grant = await obtainVerifiedApproval({
    action: 'ROLLBACK_OR_RESTORE_D1',
    environment,
    resource,
    summary: `Restore remote D1 '${EXPECTED_D1_DATABASE_NAME}' (${d1Id}) from snapshot ${resource.backupPath}.`,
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
      summary: `Blocked D1 restore (${check.reason}). Historical remote database untouched.`
    };
  }

  const wr = resolveWranglerInvocation(runner);
  if (!wr.available) {
    return { status: 'BLOCKED', approvalValid: true, summary: 'Wrangler CLI unavailable for restore.' };
  }

  const execRes = runner(
    wr.bin,
    [...wr.prefixArgs, 'd1', 'execute', EXPECTED_D1_DATABASE_NAME, '--remote', `--file=${backupAbs}`],
    { cwd: rootDir, timeoutMs: 180_000 }
  );
  return {
    status: execRes.status === 0 ? 'PASS' : 'FAIL',
    approvalValid: true,
    summary:
      execRes.status === 0
        ? `Restored snapshot ${resource.backupPath} cleanly to ${EXPECTED_D1_DATABASE_NAME}.`
        : `Restore failed: ${(execRes.stderr || execRes.stdout).slice(0, 180)}`
  };
}

export interface DisposableRestoreReport {
  status: 'PASS' | 'FAIL';
  backupRelativePath: string;
  backupSha256: string;
  disposableDbDeleted: boolean;
  restoredTables: string[];
  rowCounts: Record<string, number>;
  summary: string;
}

/**
 * Verifies backup snapshot recoverability strictly against a brand-new disposable temp SQLite file
 * in os.tmpdir(). Never modifies the workspace SQLite database or remote D1.
 */
export function verifyBackupRestoreInDisposableDb(
  backupRelativePath: string,
  rootDir: string = process.cwd()
): DisposableRestoreReport {
  const absRoot = path.resolve(rootDir);
  const backupAbs = path.resolve(absRoot, backupRelativePath);
  if (!backupAbs.startsWith(absRoot + path.sep) || !fs.existsSync(backupAbs)) {
    return {
      status: 'FAIL',
      backupRelativePath,
      backupSha256: '',
      disposableDbDeleted: true,
      restoredTables: [],
      rowCounts: {},
      summary: `Backup file not found inside workspace: ${backupRelativePath}`
    };
  }

  const sql = fs.readFileSync(backupAbs, 'utf8');
  const backupSha256 = hashFileSha256(backupAbs);
  const tmpDbPath = path.join(
    os.tmpdir(),
    `disposable_d1_restore_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.sqlite`
  );

  let disposableDb: DatabaseSync | null = null;
  let disposableDbDeleted = false;
  try {
    disposableDb = new DatabaseSync(tmpDbPath);
    // Strip D1-specific PRAGMA defer_foreign_keys if present while preserving full DDL/DML integrity
    const cleanedSql = sql.replace(/^\s*PRAGMA\s+defer_foreign_keys\s*=\s*\w+\s*;\s*$/gim, '');
    disposableDb.exec(cleanedSql);

    const tblRows = disposableDb
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")
      .all() as Array<{ name: string }>;
    const restoredTables = tblRows.map((r) => r.name);
    const rowCounts: Record<string, number> = {};
    for (const tbl of restoredTables) {
      const safeIdent = `"${tbl.replace(/"/g, '""')}"`;
      const cnt = disposableDb.prepare(`SELECT COUNT(*) as c FROM ${safeIdent}`).get() as { c: number };
      rowCounts[tbl] = Number(cnt?.c || 0);
    }
    disposableDb.close();
    disposableDb = null;

    if (fs.existsSync(tmpDbPath)) fs.unlinkSync(tmpDbPath);
    disposableDbDeleted = !fs.existsSync(tmpDbPath);

    return {
      status: restoredTables.length > 0 ? 'PASS' : 'FAIL',
      backupRelativePath: path.relative(absRoot, backupAbs),
      backupSha256,
      disposableDbDeleted,
      restoredTables,
      rowCounts,
      summary:
        restoredTables.length > 0
          ? `Disposable SQLite restore succeeded: ${restoredTables.length} table(s) restored, sha256=${backupSha256.slice(0, 16)}..., temp DB removed.`
          : 'SQL executed cleanly but produced 0 user tables.'
    };
  } catch (err: any) {
    try {
      disposableDb?.close();
    } catch {}
    try {
      if (fs.existsSync(tmpDbPath)) fs.unlinkSync(tmpDbPath);
    } catch {}
    disposableDbDeleted = !fs.existsSync(tmpDbPath);
    return {
      status: 'FAIL',
      backupRelativePath: path.relative(absRoot, backupAbs),
      backupSha256,
      disposableDbDeleted,
      restoredTables: [],
      rowCounts: {},
      summary: `Disposable SQLite restore failed: ${err?.message || err}`
    };
  }
}

async function main() {
  const { flags } = parseCliArgs();
  if (typeof flags['test-restore'] === 'string') {
    const rep = verifyBackupRestoreInDisposableDb(flags['test-restore']);
    if (flags.json) {
      console.log(JSON.stringify(rep, null, 2));
    } else {
      console.log(`\n[RECOVERY TEST (${rep.status})] ${rep.summary}\n`);
    }
    if (rep.status !== 'PASS') process.exit(1);
    return;
  }

  const res = runBackupAndMigrationsInspection({
    dryRun: Boolean(flags['dry-run']),
    json: Boolean(flags.json)
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    printCheckMatrix('SAFE D1 BACKUP & MIGRATION INSPECTION (PRE-APPLY STOP)', res.checks);
    if (res.pendingMigrationsOutput) {
      console.log('\n--- Wrangler Remote Migrations List ---\n' + res.pendingMigrationsOutput + '\n');
    }
    console.log('SAFE STOP: Backup & migration inspection complete. No remote migrations were applied.\n');
  }

  if (res.overallStatus === 'FAIL' || (!flags['dry-run'] && res.overallStatus === 'BLOCKED')) {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[final:backup] Error:', err?.message || err);
    process.exit(1);
  });
}
