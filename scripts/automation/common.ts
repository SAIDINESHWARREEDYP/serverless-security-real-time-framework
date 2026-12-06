/**
 * Cross-platform automation utilities (Node.js ESM + TypeScript).
 * Works identically on Windows PowerShell, macOS, and Linux Bash.
 * Strict secret-safety guarantee: never logs, prints, or persists secrets in plain files.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { spawnSync, type SpawnSyncOptions } from 'node:child_process';
import { redactSensitiveAuthText } from '../../src/utils/gmailOAuthCrypto.ts';

export type CheckStatus = 'PASS' | 'FAIL' | 'BLOCKED' | 'PENDING';

export interface CheckItem {
  id: string;
  label: string;
  status: CheckStatus;
  summary: string;
  detail?: string;
  remediation?: string;
}

export interface CommandResult {
  status: number;
  stdout: string;
  stderr: string;
  error?: string;
}

export type CommandRunner = (
  command: string,
  args: string[],
  options?: { input?: string; cwd?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv }
) => CommandResult;

export const APPLET_PLACEHOLDER_D1_ID = '703e0f39-d179-43c1-9c95-2ba30aef99c4';
export const EXPECTED_D1_DATABASE_NAME = 'serverless-security-d1';
export const EXPECTED_PUBLIC_WORKER_NAME = 'serverless-securityverification';
export const EXPECTED_ADMIN_WORKER_NAME = 'serverless-securityverification-admin';
export const EXPECTED_SERVICE_BINDING_NAME = 'ADMIN_WORKER';
export const CHECKPOINT_FILE_NAME = '.deployment-state.local.json';

export function parseCliArgs(argv: string[] = process.argv.slice(2)): {
  flags: Record<string, string | boolean>;
  positionals: string[];
} {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const stripped = arg.slice(2);
    const eqIdx = stripped.indexOf('=');
    if (eqIdx !== -1) {
      const key = stripped.slice(0, eqIdx).trim();
      const val = stripped.slice(eqIdx + 1);
      flags[key] = val;
    } else {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[stripped] = next;
        i += 1;
      } else {
        flags[stripped] = true;
      }
    }
  }
  return { flags, positionals };
}

export function resolveCrossPlatformCommand(cmd: string): string {
  if (process.platform !== 'win32') return cmd;
  if (cmd === 'npm' || cmd === 'npx' || cmd === 'wrangler' || cmd === 'bun') {
    return `${cmd}.cmd`;
  }
  return cmd;
}

export const defaultCommandRunner: CommandRunner = (command, args, options = {}) => {
  const resolved = resolveCrossPlatformCommand(command);
  const spawnOpts: SpawnSyncOptions = {
    cwd: options.cwd || process.cwd(),
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 120_000,
    input: options.input,
    env: options.env || process.env,
    windowsHide: true,
    // Safe batch wrapper only on Windows for .cmd shims; args stay tokenized
    shell: process.platform === 'win32' && /\.(cmd|bat)$/i.test(resolved)
  };
  const res = spawnSync(resolved, args, spawnOpts);
  return {
    status: typeof res.status === 'number' ? res.status : 1,
    stdout: typeof res.stdout === 'string' ? res.stdout : '',
    stderr: typeof res.stderr === 'string' ? res.stderr : '',
    error: res.error ? res.error.message : undefined
  };
};

export function resolveWranglerInvocation(runner: CommandRunner = defaultCommandRunner): {
  available: boolean;
  bin: string;
  prefixArgs: string[];
  version: string | null;
} {
  const direct = runner('wrangler', ['--version'], { timeoutMs: 15_000 });
  if (direct.status === 0 && direct.stdout.trim()) {
    return {
      available: true,
      bin: 'wrangler',
      prefixArgs: [],
      version: direct.stdout.trim().split(/\r?\n/)[0].trim()
    };
  }
  const viaNpx = runner('npx', ['--no-install', 'wrangler', '--version'], { timeoutMs: 15_000 });
  if (viaNpx.status === 0 && viaNpx.stdout.trim()) {
    return {
      available: true,
      bin: 'npx',
      prefixArgs: ['--no-install', 'wrangler'],
      version: viaNpx.stdout.trim().split(/\r?\n/)[0].trim()
    };
  }
  return { available: false, bin: 'npx', prefixArgs: ['wrangler'], version: null };
}

/**
 * Strips // and /* *\/ JSONC comments & trailing commas safely without altering URL strings.
 */
export function stripJsonComments(raw: string): string {
  let out = '';
  let inString = false;
  let escapeNext = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out += ch;
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (escapeNext) {
        escapeNext = false;
      } else if (ch === '\\') {
        escapeNext = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i += 1;
      continue;
    }
    out += ch;
  }

  return out.replace(/,(\s*[}\]])/g, '$1');
}

export interface ParsedWranglerConfig {
  exists: boolean;
  path: string;
  name?: string;
  main?: string;
  compatibility_date?: string;
  compatibility_flags?: string[];
  d1_databases?: Array<{
    binding?: string;
    database_name?: string;
    database_id?: string;
    migrations_dir?: string;
  }>;
  durable_objects?: {
    bindings?: Array<{ name?: string; class_name?: string; script_name?: string }>;
  };
  services?: Array<{ binding?: string; service?: string }>;
  vars?: Record<string, string>;
  parseError?: string;
}

export function parseWranglerConfig(filePath: string): ParsedWranglerConfig {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    return { exists: false, path: absPath };
  }
  try {
    const raw = fs.readFileSync(absPath, 'utf8');
    const clean = stripJsonComments(raw);
    const parsed = JSON.parse(clean);
    return {
      exists: true,
      path: absPath,
      ...parsed
    };
  } catch (err: any) {
    return {
      exists: true,
      path: absPath,
      parseError: err?.message || String(err)
    };
  }
}

export function isPlaceholderD1DatabaseId(databaseId: string | undefined | null): {
  isPlaceholder: boolean;
  reason?: string;
} {
  const id = typeof databaseId === 'string' ? databaseId.trim() : '';
  if (!id) {
    return { isPlaceholder: true, reason: 'D1 database_id is empty or missing.' };
  }
  if (id.toLowerCase() === APPLET_PLACEHOLDER_D1_ID) {
    return {
      isPlaceholder: true,
      reason: `database_id '${id}' is the AI Studio Applet ID placeholder rather than a provisioned Cloudflare D1 UUID.`
    };
  }
  if (/^0{8}-0{4}-0{4}-0{4}-0{12}$/i.test(id) || /placeholder|example|replace|your[_-]/i.test(id) || id.includes('<')) {
    return {
      isPlaceholder: true,
      reason: `database_id '${id}' matches a placeholder pattern.`
    };
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return {
      isPlaceholder: true,
      reason: `database_id '${id}' is not a valid 36-character Cloudflare D1 UUID.`
    };
  }
  return { isPlaceholder: false };
}

export function redactAutomationOutput(text: string, extraSecretValues: string[] = []): string {
  let out = redactSensitiveAuthText(text || '');
  out = out.replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED_64HEX]');
  for (const sec of extraSecretValues) {
    if (sec && sec.length >= 6) {
      out = out.split(sec).join('[REDACTED_SECRET]');
    }
  }
  return out;
}

export function formatUtcTimestampCompact(date: Date = new Date()): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

export function generateAes256GcmKeyPair(): { base64Key: string; hexKey: string } {
  const bytes = crypto.randomBytes(32);
  return {
    base64Key: bytes.toString('base64'),
    hexKey: bytes.toString('hex')
  };
}

export function getEnvValue(name: string, env: NodeJS.ProcessEnv = process.env): string {
  const v = env[name];
  return typeof v === 'string' ? v.trim() : '';
}

export function hasNonPlaceholderSecret(val: string): boolean {
  const t = val.trim();
  if (!t) return false;
  if (/^(changeme|placeholder|replace|your_|<.*>)$/i.test(t)) return false;
  return true;
}

export async function promptText(question: string): Promise<string> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  return new Promise((resolve) => {
    rl.question(question, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

export async function promptHiddenSecret(question: string): Promise<string> {
  if (!process.stdin.isTTY) {
    // Non-TTY piped execution: read one line without echoing
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: false });
    return new Promise((resolve) => {
      process.stdout.write(question);
      rl.once('line', (line) => {
        rl.close();
        resolve(line.trim());
      });
    });
  }

  return new Promise((resolve) => {
    process.stdout.write(question);
    const stdin = process.stdin;
    const wasRaw = Boolean((stdin as any).isRaw);
    stdin.setRawMode(true);
    stdin.resume();

    let value = '';
    const onData = (chunk: Buffer) => {
      const str = chunk.toString('utf8');
      for (const ch of str) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          stdin.setRawMode(wasRaw);
          stdin.pause();
          stdin.removeListener('data', onData);
          process.stdout.write('\n');
          resolve(value.trim());
          return;
        }
        if (ch === '\u0003') {
          stdin.setRawMode(wasRaw);
          process.stdout.write('\n');
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') {
          if (value.length > 0) {
            value = value.slice(0, -1);
            process.stdout.write('\b \b');
          }
          continue;
        }
        value += ch;
        process.stdout.write('*');
      }
    };
    stdin.on('data', onData);
  });
}

export function hashFileSha256(filePath: string): string {
  const abs = path.resolve(filePath);
  const data = fs.readFileSync(abs);
  return crypto.createHash('sha256').update(data).digest('hex');
}

export interface StageCheckpoint {
  status: CheckStatus | 'SKIPPED';
  updatedAt: string;
  note?: string;
}

export interface DeploymentCheckpointState {
  version: 1;
  runId: string;
  startedAt: string;
  updatedAt: string;
  stages: Record<string, StageCheckpoint>;
  completedIrreversibleOps?: string[];
  metadata: {
    publicWorkerName?: string;
    adminWorkerName?: string;
    publicWorkerUrl?: string;
    d1DatabaseName?: string;
    d1DatabaseIdVerified?: boolean;
    accountName?: string;
    cloudProjectId?: string;
    latestBackupPath?: string;
    latestBackupSha256?: string;
    gmailConnectionState?: string;
    lastEmailSendLifecycle?: string;
    lastApprovalRevalidatedAt?: string;
  };
}

export class CheckpointStore {
  public readonly filePath: string;
  constructor(rootDir: string = process.cwd(), fileName: string = CHECKPOINT_FILE_NAME) {
    this.filePath = path.resolve(rootDir, fileName);
  }

  public load(): DeploymentCheckpointState {
    if (fs.existsSync(this.filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
        if (parsed && typeof parsed === 'object' && parsed.stages) {
          return parsed as DeploymentCheckpointState;
        }
      } catch {
        // Ignore corrupted checkpoint and recreate fresh non-secret state
      }
    }
    const now = new Date().toISOString();
    return {
      version: 1,
      runId: `run_${formatUtcTimestampCompact()}_${crypto.randomBytes(2).toString('hex')}`,
      startedAt: now,
      updatedAt: now,
      stages: {},
      completedIrreversibleOps: [],
      metadata: {
        publicWorkerName: EXPECTED_PUBLIC_WORKER_NAME,
        adminWorkerName: EXPECTED_ADMIN_WORKER_NAME,
        d1DatabaseName: EXPECTED_D1_DATABASE_NAME
      }
    };
  }

  public save(state: DeploymentCheckpointState): void {
    state.updatedAt = new Date().toISOString();
    // Explicitly strip any accidental secret-shaped keys before persisting
    const safeCopy: DeploymentCheckpointState = {
      version: 1,
      runId: state.runId,
      startedAt: state.startedAt,
      updatedAt: state.updatedAt,
      stages: state.stages,
      completedIrreversibleOps: Array.isArray(state.completedIrreversibleOps)
        ? state.completedIrreversibleOps.slice(0, 50)
        : [],
      metadata: {
        publicWorkerName: state.metadata.publicWorkerName,
        adminWorkerName: state.metadata.adminWorkerName,
        publicWorkerUrl: state.metadata.publicWorkerUrl,
        d1DatabaseName: state.metadata.d1DatabaseName,
        d1DatabaseIdVerified: state.metadata.d1DatabaseIdVerified,
        accountName: state.metadata.accountName,
        cloudProjectId: state.metadata.cloudProjectId,
        latestBackupPath: state.metadata.latestBackupPath,
        latestBackupSha256: state.metadata.latestBackupSha256,
        gmailConnectionState: state.metadata.gmailConnectionState,
        lastEmailSendLifecycle: state.metadata.lastEmailSendLifecycle,
        lastApprovalRevalidatedAt: state.metadata.lastApprovalRevalidatedAt
      }
    };
    fs.writeFileSync(this.filePath, JSON.stringify(safeCopy, null, 2) + '\n', { mode: 0o600 });
  }

  public updateStage(
    stage: string,
    status: CheckStatus | 'SKIPPED',
    note?: string,
    metaPatch?: Partial<DeploymentCheckpointState['metadata']>,
    irreversibleOpId?: string
  ): DeploymentCheckpointState {
    const state = this.load();
    state.stages[stage] = {
      status,
      updatedAt: new Date().toISOString(),
      ...(note ? { note: redactAutomationOutput(note) } : {})
    };
    if (irreversibleOpId) {
      const existing = new Set(state.completedIrreversibleOps || []);
      existing.add(irreversibleOpId);
      state.completedIrreversibleOps = Array.from(existing);
    }
    if (metaPatch) {
      state.metadata = { ...state.metadata, ...metaPatch };
    }
    this.save(state);
    return state;
  }

  public reset(): void {
    if (fs.existsSync(this.filePath)) {
      fs.unlinkSync(this.filePath);
    }
  }
}

export function summarizeChecks(items: CheckItem[]): {
  overallStatus: CheckStatus;
  counts: Record<CheckStatus, number>;
} {
  const counts: Record<CheckStatus, number> = { PASS: 0, FAIL: 0, BLOCKED: 0, PENDING: 0 };
  for (const it of items) {
    counts[it.status] += 1;
  }
  let overallStatus: CheckStatus = 'PASS';
  if (counts.FAIL > 0) overallStatus = 'FAIL';
  else if (counts.BLOCKED > 0) overallStatus = 'BLOCKED';
  else if (counts.PENDING > 0) overallStatus = 'PENDING';
  return { overallStatus, counts };
}

export function printCheckMatrix(title: string, items: CheckItem[]): void {
  const { overallStatus, counts } = summarizeChecks(items);
  console.log(`\n========================================================================`);
  console.log(` ${title}`);
  console.log(` Overall Status: ${overallStatus} (PASS=${counts.PASS}, FAIL=${counts.FAIL}, BLOCKED=${counts.BLOCKED}, PENDING=${counts.PENDING})`);
  console.log(`========================================================================`);
  for (const item of items) {
    const tag = item.status.padEnd(7, ' ');
    console.log(`[${tag}] ${item.label}: ${item.summary}`);
    if (item.detail) {
      console.log(`          Detail: ${item.detail}`);
    }
    if (item.remediation && item.status !== 'PASS') {
      console.log(`          Action: ${item.remediation}`);
    }
  }
}
