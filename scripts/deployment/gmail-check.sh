#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[gmail-check.sh] ERROR: node and npx are required on PATH." >&2
  exit 1
fi

for var_name in GMAIL_CLIENT_ID GMAIL_CLIENT_SECRET GMAIL_TOKEN_ENCRYPTION_KEY EMAIL_FROM GOOGLE_OAUTH_REDIRECT_URI; do
  if [[ -n "${!var_name:-}" ]]; then
    echo "[gmail-check.sh] env ${var_name}: SET (value redacted)"
  else
    echo "[gmail-check.sh] env ${var_name}: UNSET"
  fi
done

npx tsx "${ROOT_DIR}/scripts/automation/gmailCheck.ts" "$@"
