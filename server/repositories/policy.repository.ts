import { db } from '../db.ts';

export interface PolicyConfig {
  maxRiskThreshold: number;
  sequenceViolationPenalty: number;
  enforceStrictSequence: boolean;
  globalLockdown: boolean;
  requireAdminApprovalForNewLogins: boolean;
}

export interface MarkovRule {
  id: number;
  current_function: string;
  allowed_next_function: string;
  active: boolean;
}

const DEFAULT_POLICY: PolicyConfig = {
  maxRiskThreshold: 75,
  sequenceViolationPenalty: 40,
  enforceStrictSequence: true,
  globalLockdown: false,
  requireAdminApprovalForNewLogins: true
};

export class DuplicateMarkovRuleError extends Error {
  public readonly statusCode = 409;
  public readonly errorCode = 'DUPLICATE_RULE';
  public readonly existingRule: MarkovRule;

  constructor(message: string, existingRule: MarkovRule) {
    super(message);
    this.name = 'DuplicateMarkovRuleError';
    this.existingRule = existingRule;
  }
}

export class ConcurrentPolicyConflictError extends Error {
  public readonly statusCode = 409;
  public readonly errorCode: string;
  public readonly currentState: any;

  constructor(message: string, errorCode = 'CONCURRENT_POLICY_CONFLICT', currentState?: any) {
    super(message);
    this.name = 'ConcurrentPolicyConflictError';
    this.errorCode = errorCode;
    this.currentState = currentState;
  }
}

class PolicyRepository {
  public getPolicy(): PolicyConfig & { updatedAt?: string } {
    const row = db.prepare('SELECT * FROM policies WHERE id = ? LIMIT 1').bind('current_policy').first<any>();
    if (!row) return { ...DEFAULT_POLICY };
    return {
      maxRiskThreshold: row.max_risk_threshold ?? DEFAULT_POLICY.maxRiskThreshold,
      sequenceViolationPenalty: row.sequence_violation_penalty ?? DEFAULT_POLICY.sequenceViolationPenalty,
      enforceStrictSequence: Boolean(row.enforce_strict_sequence),
      globalLockdown: Boolean(row.global_lockdown),
      requireAdminApprovalForNewLogins: Boolean(row.require_admin_approval),
      ...(row.updated_at ? { updatedAt: String(row.updated_at) } : {})
    };
  }

  public updatePolicy(updates: Partial<PolicyConfig> & { expectedUpdatedAt?: string }): PolicyConfig & { updatedAt?: string } {
    return db.transaction(() => {
      const row = db.prepare('SELECT * FROM policies WHERE id = ? LIMIT 1').bind('current_policy').first<any>();
      if (updates.expectedUpdatedAt && row?.updated_at && String(row.updated_at) !== String(updates.expectedUpdatedAt)) {
        throw new ConcurrentPolicyConflictError(
          'Security policy was updated concurrently by another administrator. Refresh and retry.',
          'CONCURRENT_POLICY_CONFLICT',
          this.getPolicy()
        );
      }

      const current: PolicyConfig = row
        ? {
            maxRiskThreshold: row.max_risk_threshold ?? DEFAULT_POLICY.maxRiskThreshold,
            sequenceViolationPenalty: row.sequence_violation_penalty ?? DEFAULT_POLICY.sequenceViolationPenalty,
            enforceStrictSequence: Boolean(row.enforce_strict_sequence),
            globalLockdown: Boolean(row.global_lockdown),
            requireAdminApprovalForNewLogins: Boolean(row.require_admin_approval)
          }
        : { ...DEFAULT_POLICY };

      const next: PolicyConfig = {
        maxRiskThreshold: typeof updates.maxRiskThreshold === 'number'
          ? Math.max(10, Math.min(100, updates.maxRiskThreshold))
          : current.maxRiskThreshold,
        sequenceViolationPenalty: typeof updates.sequenceViolationPenalty === 'number'
          ? Math.max(0, Math.min(80, updates.sequenceViolationPenalty))
          : current.sequenceViolationPenalty,
        enforceStrictSequence: typeof updates.enforceStrictSequence === 'boolean'
          ? updates.enforceStrictSequence
          : current.enforceStrictSequence,
        globalLockdown: typeof updates.globalLockdown === 'boolean'
          ? updates.globalLockdown
          : current.globalLockdown,
        requireAdminApprovalForNewLogins: typeof updates.requireAdminApprovalForNewLogins === 'boolean'
          ? updates.requireAdminApprovalForNewLogins
          : current.requireAdminApprovalForNewLogins
      };

      const nextUpdatedAt = new Date().toISOString();
      db.prepare(
        `UPDATE policies SET
          max_risk_threshold = ?,
          sequence_violation_penalty = ?,
          enforce_strict_sequence = ?,
          global_lockdown = ?,
          require_admin_approval = ?,
          updated_at = ?
        WHERE id = 'current_policy'`
      ).bind(
        next.maxRiskThreshold,
        next.sequenceViolationPenalty,
        next.enforceStrictSequence ? 1 : 0,
        next.globalLockdown ? 1 : 0,
        next.requireAdminApprovalForNewLogins ? 1 : 0,
        nextUpdatedAt
      ).run();

      return { ...next, updatedAt: nextUpdatedAt };
    });
  }

  public getRules(): MarkovRule[] {
    const rows = db.prepare('SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules ORDER BY id ASC').all<any>();
    return (rows.results || []).map((r) => ({
      id: r.id,
      current_function: r.current_function,
      allowed_next_function: r.allowed_next_function,
      active: Boolean(r.active ?? 1)
    }));
  }

  public addRule(currentFunction: string, allowedNextFunction: string, active = true): MarkovRule {
    const cur = currentFunction.trim();
    const nxt = allowedNextFunction.trim();
    return db.transaction(() => {
      const existing = db.prepare(
        'SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules WHERE LOWER(current_function) = LOWER(?) AND LOWER(allowed_next_function) = LOWER(?) LIMIT 1'
      ).bind(cur, nxt).first<any>();

      if (existing) {
        const mappedExisting: MarkovRule = {
          id: existing.id,
          current_function: existing.current_function,
          allowed_next_function: existing.allowed_next_function,
          active: Boolean(existing.active ?? 1)
        };
        throw new DuplicateMarkovRuleError(
          `Transition rule "${existing.current_function} -> ${existing.allowed_next_function}" already exists in the matrix.`,
          mappedExisting
        );
      }

      const activeFlag = active ? 1 : 0;
      const runRes = db.prepare(
        'INSERT INTO function_rules (current_function, allowed_next_function, active) VALUES (?, ?, ?)'
      ).bind(cur, nxt, activeFlag).run();

      return {
        id: Number(runRes.lastRowId || 999),
        current_function: cur,
        allowed_next_function: nxt,
        active: Boolean(activeFlag)
      };
    });
  }

  public setRuleActive(id: number, active?: boolean, expectedActive?: boolean): MarkovRule | null {
    return db.transaction(() => {
      const existing = db.prepare(
        'SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules WHERE id = ? LIMIT 1'
      ).bind(id).first<any>();
      if (!existing) return null;

      const currentActive = Boolean(existing.active ?? 1);
      if (typeof expectedActive === 'boolean' && currentActive !== expectedActive) {
        throw new ConcurrentPolicyConflictError(
          `Markov rule #${id} status changed concurrently (current=${currentActive ? 'Active' : 'Pending Verification'}). Refresh and retry.`,
          'CONCURRENT_RULE_CONFLICT',
          {
            id: existing.id,
            current_function: existing.current_function,
            allowed_next_function: existing.allowed_next_function,
            active: currentActive
          }
        );
      }

      const nextActive = typeof active === 'boolean' ? active : !currentActive;
      const lockState = typeof expectedActive === 'boolean' ? (expectedActive ? 1 : 0) : (currentActive ? 1 : 0);
      const upd = db.prepare('UPDATE function_rules SET active = ? WHERE id = ? AND COALESCE(active, 1) = ?')
        .bind(nextActive ? 1 : 0, id, lockState)
        .run();

      if ((upd.changes || 0) === 0) {
        const latest = db.prepare(
          'SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules WHERE id = ? LIMIT 1'
        ).bind(id).first<any>();
        throw new ConcurrentPolicyConflictError(
          `Markov rule #${id} changed concurrently during update.`,
          'CONCURRENT_RULE_CONFLICT',
          latest
            ? {
                id: latest.id,
                current_function: latest.current_function,
                allowed_next_function: latest.allowed_next_function,
                active: Boolean(latest.active ?? 1)
              }
            : null
        );
      }

      return {
        id: existing.id,
        current_function: existing.current_function,
        allowed_next_function: existing.allowed_next_function,
        active: nextActive
      };
    });
  }

  public deleteRuleWithInfo(id: number): { deleted: boolean; rule: MarkovRule | null } {
    return db.transaction(() => {
      const existing = db.prepare(
        'SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules WHERE id = ? LIMIT 1'
      ).bind(id).first<any>();
      if (!existing) return { deleted: false, rule: null };
      const res = db.prepare('DELETE FROM function_rules WHERE id = ?').bind(id).run();
      return {
        deleted: (res.changes || 0) > 0,
        rule: {
          id: existing.id,
          current_function: existing.current_function,
          allowed_next_function: existing.allowed_next_function,
          active: Boolean(existing.active ?? 1)
        }
      };
    });
  }

  public deleteRule(id: number): boolean {
    return this.deleteRuleWithInfo(id).deleted;
  }

  public isTransitionAllowed(currentFunction: string, nextFunction: string): boolean {
    const match = db.prepare(
      'SELECT id FROM function_rules WHERE current_function = ? AND allowed_next_function = ? AND COALESCE(active, 1) = 1 LIMIT 1'
    ).bind(currentFunction, nextFunction).first<any>();

    return Boolean(match);
  }

  public reset() {
    this.updatePolicy(DEFAULT_POLICY);
  }
}

export const policyRepository = new PolicyRepository();
