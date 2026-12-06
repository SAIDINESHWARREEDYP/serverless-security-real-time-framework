#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[preflight.sh] ERROR: node and npx are required on PATH." >&2
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/scripts/automation/preflight.ts" ]]; then
  echo "[preflight.sh] ERROR: Missing scripts/automation/preflight.ts." >&2
  exit 1
fi

# Non-secret environment presence check (never logs secret values)
for var_name in JWT_SECRET AUDIT_ANCHOR_KEY GMAIL_CLIENT_ID GMAIL_CLIENT_SECRET GMAIL_TOKEN_ENCRYPTION_KEY; do
  if [[ -n "${!var_name:-}" ]]; then
    echo "[preflight.sh] env ${var_name}: SET (value redacted)"
  else
    echo "[preflight.sh] env ${var_name}: UNSET"
  fi
done

npx tsx "${ROOT_DIR}/scripts/automation/preflight.ts" "$@"
