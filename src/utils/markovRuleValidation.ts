import { FunctionRule } from '../types.ts';

export const FUNCTION_NAME_PATTERN = /^[a-zA-Z][a-zA-Z0-9_-]{1,63}$/;

export const KNOWN_SERVERLESS_FUNCTIONS = [
  'login',
  'getDashboardMetrics',
  'viewSecurityLogs',
  'viewAuditEvents',
  'deployWorkerCode',
  'updateSystemPolicy',
  'rotateEncryptionKeys',
  'purgeColdStorageBackups'
] as const;

export interface MarkovRuleValidationResult {
  valid: boolean;
  currentValid: boolean;
  nextValid: boolean;
  identical: boolean;
  duplicate: boolean;
  currentError: string | null;
  nextError: string | null;
  formError: string | null;
}

export function validateMarkovRuleInput(
  currentFunction: string,
  allowedNextFunction: string,
  existingRules: FunctionRule[] = []
): MarkovRuleValidationResult {
  const cur = (currentFunction || '').trim();
  const nxt = (allowedNextFunction || '').trim();

  let currentError: string | null = null;
  let nextError: string | null = null;
  let formError: string | null = null;

  if (!cur) {
    currentError = 'Current function is required.';
  } else if (!FUNCTION_NAME_PATTERN.test(cur)) {
    currentError = 'Must match function identifier pattern (letters, digits, _ or -, 2-64 chars, starting with a letter).';
  }

  if (!nxt) {
    nextError = 'Allowed next function is required.';
  } else if (!FUNCTION_NAME_PATTERN.test(nxt)) {
    nextError = 'Must match function identifier pattern (letters, digits, _ or -, 2-64 chars, starting with a letter).';
  }

  const identical = Boolean(cur && nxt && cur.toLowerCase() === nxt.toLowerCase());
  if (identical) {
    formError = 'Current Function and Allowed Next Function cannot be identical.';
  }

  const duplicate = Boolean(
    cur &&
      nxt &&
      !identical &&
      existingRules.some(
        (r) =>
          r.current_function.trim().toLowerCase() === cur.toLowerCase() &&
          r.allowed_next_function.trim().toLowerCase() === nxt.toLowerCase()
      )
  );
  if (!formError && duplicate) {
    formError = `Transition rule "${cur} -> ${nxt}" already exists in the matrix.`;
  }

  const valid = !currentError && !nextError && !identical && !duplicate;

  return {
    valid,
    currentValid: !currentError,
    nextValid: !nextError,
    identical,
    duplicate,
    currentError,
    nextError,
    formError
  };
}
