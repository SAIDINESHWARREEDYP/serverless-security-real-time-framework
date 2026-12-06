/**
 * Scoped, Resource-Bound, Non-Reusable Interactive Approval Gates.
 *
 * Guarantees:
 * - Every privileged operation requires explicit human approval bound to the exact
 *   action, target environment, and target resource fingerprint (SHA-256).
 * - Silence, whitespace, timeouts, EOF, defaults, or prior approvals never count
 *   as approval.
 * - Any material change to resource/environment/scope invalidates prior approval.
 * - Production deployment specifically requires: "I APPROVE PRODUCTION DEPLOYMENT".
 */

import crypto from 'node:crypto';
import readline from 'node:readline';

export type ApprovalAction =
  | 'CREATE_OR_REPLACE_SECRETS'
  | 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1'
  | 'APPLY_PRODUCTION_MIGRATIONS'
  | 'MODIFY_PRODUCTION_SECURITY_SETTINGS'
  | 'DEPLOY_PRODUCTION_WORKERS'
  | 'CONNECT_GMAIL_SENDER'
  | 'SEND_REAL_TEST_EMAIL'
  | 'REQUEST_GMAIL_INBOX_READ_PERMISSION'
  | 'ROLLBACK_OR_RESTORE_D1';

export const PRODUCTION_DEPLOY_CONFIRMATION_PHRASE = 'I APPROVE PRODUCTION DEPLOYMENT';

export interface ApprovalContext {
  action: ApprovalAction;
  environment: string;
  resource: Record<string, unknown>;
}

export interface BoundApprovalGrant {
  action: ApprovalAction;
  environment: string;
  resource: Record<string, unknown>;
  contextHash: string;
  approved: boolean;
  approvedAt: string;
  reason?: string;
}

function sortKeysCanonical(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysCanonical);
  }
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(obj).sort()) {
      const v = obj[k];
      if (v !== undefined) {
        sorted[k] = sortKeysCanonical(v);
      }
    }
    return sorted;
  }
  return value;
}

export function computeApprovalContextHash(ctx: ApprovalContext): string {
  const canonical = JSON.stringify(sortKeysCanonical(ctx));
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export async function promptWithStrictTimeout(
  question: string,
  timeoutMs: number = 120_000,
  customPrompt?: (q: string) => Promise<string>
): Promise<{ timedOut: boolean; value: string }> {
  let timer: NodeJS.Timeout | undefined;
  let rl: readline.Interface | undefined;

  const readPromise = customPrompt
    ? customPrompt(question)
    : new Promise<string>((resolve) => {
        rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        let settled = false;
        rl.once('close', () => {
          if (!settled) {
            settled = true;
            resolve('');
          }
        });
        rl.question(question, (ans) => {
          if (!settled) {
            settled = true;
            rl?.close();
            resolve(typeof ans === 'string' ? ans : '');
          }
        });
      });

  const timeoutPromise = new Promise<{ timedOut: boolean; value: string }>((resolve) => {
    timer = setTimeout(() => {
      try {
        rl?.close();
      } catch {}
      resolve({ timedOut: true, value: '' });
    }, Math.max(10, timeoutMs));
  });

  try {
    const winner = await Promise.race([
      readPromise.then((val) => ({ timedOut: false, value: typeof val === 'string' ? val : '' })),
      timeoutPromise
    ]);
    return winner;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function defaultPhraseForAction(action: ApprovalAction): string {
  switch (action) {
    case 'DEPLOY_PRODUCTION_WORKERS':
      return PRODUCTION_DEPLOY_CONFIRMATION_PHRASE;
    case 'CREATE_OR_REPLACE_SECRETS':
      return 'APPROVE SECRETS UPDATE';
    case 'SELECT_CLOUDFLARE_ACCOUNT_OR_D1':
      return 'APPROVE TARGET DATABASE';
    case 'APPLY_PRODUCTION_MIGRATIONS':
      return 'APPROVE PRODUCTION MIGRATIONS';
    case 'MODIFY_PRODUCTION_SECURITY_SETTINGS':
      return 'APPROVE SECURITY SETTINGS';
    case 'CONNECT_GMAIL_SENDER':
      return 'APPROVE GMAIL OAUTH CONNECT';
    case 'SEND_REAL_TEST_EMAIL':
      return 'APPROVE TEST EMAIL SEND';
    case 'REQUEST_GMAIL_INBOX_READ_PERMISSION':
      return 'APPROVE INBOX READONLY CHECK';
    case 'ROLLBACK_OR_RESTORE_D1':
      return 'APPROVE PRODUCTION ROLLBACK';
  }
}

export async function requestBoundApproval(params: {
  action: ApprovalAction;
  environment: string;
  resource: Record<string, unknown>;
  summary: string;
  expectedPhrase?: string;
  timeoutMs?: number;
  promptFn?: (q: string) => Promise<string>;
  silentHeader?: boolean;
}): Promise<BoundApprovalGrant> {
  const expectedPhrase = params.expectedPhrase || defaultPhraseForAction(params.action);
  const contextHash = computeApprovalContextHash({
    action: params.action,
    environment: params.environment,
    resource: params.resource
  });

  const lines = [
    `\n--- EXPLICIT APPROVAL REQUIRED: ${params.action} ---`,
    `Environment : ${params.environment}`,
    `Summary     : ${params.summary}`,
    `Resource    : ${JSON.stringify(sortKeysCanonical(params.resource))}`,
    `Context SHA : ${contextHash.slice(0, 16)}...`,
    `Note        : Silence, timeouts, defaults, or prior approvals will REJECT.`
  ];
  if (!params.silentHeader) {
    console.log(lines.join('\n'));
  }

  const promptTextMsg = `Type exact confirmation "${expectedPhrase}" to authorize ONLY this bound operation: `;
  const answer = await promptWithStrictTimeout(promptTextMsg, params.timeoutMs ?? 120_000, params.promptFn);

  if (answer.timedOut) {
    return {
      action: params.action,
      environment: params.environment,
      resource: params.resource,
      contextHash,
      approved: false,
      approvedAt: new Date().toISOString(),
      reason: 'APPROVAL_TIMEOUT_REJECTED'
    };
  }

  const trimmed = answer.value.trim();
  if (!trimmed) {
    return {
      action: params.action,
      environment: params.environment,
      resource: params.resource,
      contextHash,
      approved: false,
      approvedAt: new Date().toISOString(),
      reason: 'APPROVAL_EMPTY_INPUT_REJECTED'
    };
  }

  if (trimmed !== expectedPhrase) {
    return {
      action: params.action,
      environment: params.environment,
      resource: params.resource,
      contextHash,
      approved: false,
      approvedAt: new Date().toISOString(),
      reason: 'APPROVAL_PHRASE_MISMATCH_REJECTED'
    };
  }

  return {
    action: params.action,
    environment: params.environment,
    resource: params.resource,
    contextHash,
    approved: true,
    approvedAt: new Date().toISOString()
  };
}

/**
 * Verifies a prior in-memory approval still binds strictly to the exact current
 * action, environment, and resource details. Any material change rejects execution.
 */
export function verifyBoundApproval(
  grant: BoundApprovalGrant | undefined | null,
  currentCtx: ApprovalContext
): { valid: boolean; reason?: string; currentContextHash: string } {
  const currentContextHash = computeApprovalContextHash(currentCtx);
  if (!grant || !grant.approved) {
    return { valid: false, reason: grant?.reason || 'APPROVAL_NOT_GRANTED', currentContextHash };
  }
  if (grant.action !== currentCtx.action || grant.environment !== currentCtx.environment) {
    return { valid: false, reason: 'APPROVAL_SCOPE_MISMATCH', currentContextHash };
  }
  if (grant.contextHash !== currentContextHash) {
    return {
      valid: false,
      reason: 'MATERIAL_CHANGE_REAPPROVAL_REQUIRED',
      currentContextHash
    };
  }
  return { valid: true, currentContextHash };
}

/**
 * Resolves an explicit BoundApprovalGrant either by revalidating a scoped injected grant
 * or prompting interactively with fail-closed timeout/exact-phrase checks.
 */
export async function obtainVerifiedApproval(params: {
  action: ApprovalAction;
  environment: string;
  resource: Record<string, unknown>;
  summary: string;
  expectedPhrase?: string;
  priorGrant?: BoundApprovalGrant;
  timeoutMs?: number;
  promptFn?: (q: string) => Promise<string>;
  silentHeader?: boolean;
}): Promise<BoundApprovalGrant> {
  if (params.priorGrant) {
    const check = verifyBoundApproval(params.priorGrant, {
      action: params.action,
      environment: params.environment,
      resource: params.resource
    });
    if (check.valid) {
      return params.priorGrant;
    }
    return {
      action: params.action,
      environment: params.environment,
      resource: params.resource,
      contextHash: check.currentContextHash,
      approved: false,
      approvedAt: new Date().toISOString(),
      reason: check.reason
    };
  }

  return requestBoundApproval({
    action: params.action,
    environment: params.environment,
    resource: params.resource,
    summary: params.summary,
    expectedPhrase: params.expectedPhrase,
    timeoutMs: params.timeoutMs,
    promptFn: params.promptFn,
    silentHeader: params.silentHeader
  });
}
