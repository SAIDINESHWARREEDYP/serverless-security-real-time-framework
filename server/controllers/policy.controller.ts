import { Request, Response } from 'express';
import {
  ConcurrentPolicyConflictError,
  DuplicateMarkovRuleError,
  policyRepository
} from '../repositories/policy.repository.ts';
import { auditRepository } from '../repositories/audit.repository.ts';

export const policyController = {
  getPolicy(req: Request, res: Response) {
    return res.json({ success: true, policy: policyRepository.getPolicy() });
  },

  updatePolicy(req: Request, res: Response) {
    try {
      const updates = req.body || {};
      const updated = policyRepository.updatePolicy(updates);

      const caller = req.user?.username || 'secops_admin';
      auditRepository.record({
        username: caller,
        requested_function: '/api/v1/policies',
        calculated_risk: 0,
        status: 'ALLOWED',
        reason: `[POLICY MUTATION] Security policy updated by ${caller}. Max risk: ${updated.maxRiskThreshold}%, Sequence penalty: ${updated.sequenceViolationPenalty}%`,
        verification_latency_ms: 0.9,
        event_type: 'POLICY_UPDATED'
      });

      return res.json({ success: true, policy: updated });
    } catch (err: any) {
      if (err instanceof ConcurrentPolicyConflictError) {
        return res.status(409).json({
          success: false,
          errorCode: err.errorCode,
          error: err.message,
          policy: err.currentState
        });
      }
      return res.status(500).json({ success: false, error: err?.message || 'Failed to update security policy.' });
    }
  },

  getRules(req: Request, res: Response) {
    return res.json({ success: true, rules: policyRepository.getRules() });
  },

  addRule(req: Request, res: Response) {
    const current_function = typeof req.body?.current_function === 'string' ? req.body.current_function.trim() : '';
    const allowed_next_function = typeof req.body?.allowed_next_function === 'string' ? req.body.allowed_next_function.trim() : '';
    if (!current_function || !allowed_next_function) {
      return res.status(400).json({ error: 'current_function and allowed_next_function are required.' });
    }
    const fnPattern = /^[a-zA-Z][a-zA-Z0-9_-]{1,63}$/;
    if (!fnPattern.test(current_function) || !fnPattern.test(allowed_next_function)) {
      return res.status(400).json({
        error: 'Function names must match identifier pattern (2-64 alphanumeric, _ or - characters, starting with a letter).'
      });
    }
    if (current_function.toLowerCase() === allowed_next_function.toLowerCase()) {
      return res.status(400).json({ error: 'current_function and allowed_next_function cannot be identical.' });
    }
    const active = typeof req.body?.active === 'boolean' ? req.body.active : true;
    try {
      const rule = policyRepository.addRule(current_function, allowed_next_function, active);
      const caller = req.user?.username || 'secops_admin';
      auditRepository.record({
        username: caller,
        requested_function: '/api/v1/policies/rules',
        calculated_risk: 0,
        status: 'ALLOWED',
        reason: `[RULE CREATED] Markov rule #${rule.id} (${rule.current_function} -> ${rule.allowed_next_function}) created with active=${rule.active ? 'ACTIVE' : 'PENDING_VERIFICATION'} by ${caller}.`,
        verification_latency_ms: 0.7,
        event_type: 'POLICY_UPDATED'
      });
      return res.status(201).json({ success: true, rule });
    } catch (err: any) {
      if (err instanceof DuplicateMarkovRuleError || /UNIQUE constraint/i.test(err?.message || '')) {
        return res.status(409).json({
          success: false,
          errorCode: 'DUPLICATE_RULE',
          error: err?.message || `Transition rule "${current_function} -> ${allowed_next_function}" already exists.`,
          ...(err?.existingRule ? { rule: err.existingRule } : {})
        });
      }
      return res.status(500).json({ success: false, error: err?.message || 'Failed to add Markov rule.' });
    }
  },

  updateRuleStatus(req: Request, res: Response) {
    const id = parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Valid numeric rule id is required.' });
    }
    if (req.body?.active !== undefined && typeof req.body.active !== 'boolean') {
      return res.status(400).json({ error: 'active must be a boolean value.' });
    }
    if (req.body?.expectedActive !== undefined && typeof req.body.expectedActive !== 'boolean') {
      return res.status(400).json({ error: 'expectedActive must be a boolean value when provided.' });
    }
    const active = typeof req.body?.active === 'boolean' ? req.body.active : undefined;
    const expectedActive = typeof req.body?.expectedActive === 'boolean' ? req.body.expectedActive : undefined;
    try {
      const rule = policyRepository.setRuleActive(id, active, expectedActive);
      if (!rule) {
        return res.status(404).json({ error: 'Rule not found.' });
      }
      const caller = req.user?.username || 'secops_admin';
      auditRepository.record({
        username: caller,
        requested_function: `/api/v1/policies/rules/${id}`,
        calculated_risk: 0,
        status: 'ALLOWED',
        reason: `[RULE STATUS MUTATION] Markov rule #${id} (${rule.current_function} -> ${rule.allowed_next_function}) set to ${rule.active ? 'ACTIVE' : 'PENDING_VERIFICATION'} by ${caller}.`,
        verification_latency_ms: 0.6,
        event_type: 'POLICY_UPDATED'
      });
      return res.json({ success: true, rule });
    } catch (err: any) {
      if (err instanceof ConcurrentPolicyConflictError) {
        return res.status(409).json({
          success: false,
          errorCode: err.errorCode,
          error: err.message,
          rule: err.currentState
        });
      }
      return res.status(500).json({ success: false, error: err?.message || 'Failed to update rule status.' });
    }
  },

  deleteRule(req: Request, res: Response) {
    const id = parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Valid numeric rule id is required.' });
    }
    const out = policyRepository.deleteRuleWithInfo(id);
    if (!out.deleted || !out.rule) {
      return res.status(404).json({ error: 'Rule not found.' });
    }
    const caller = req.user?.username || 'secops_admin';
    auditRepository.record({
      username: caller,
      requested_function: `/api/v1/policies/rules/${id}`,
      calculated_risk: 0,
      status: 'ALLOWED',
      reason: `[RULE DELETED] Markov rule #${id} (${out.rule.current_function} -> ${out.rule.allowed_next_function}) removed by ${caller}.`,
      verification_latency_ms: 0.6,
      event_type: 'POLICY_UPDATED'
    });
    return res.json({ success: true, rule: out.rule });
  }
};
