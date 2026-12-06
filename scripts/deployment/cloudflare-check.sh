#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[cloudflare-check.sh] ERROR: node and npx are required on PATH." >&2
  exit 1
fi

for cfg in wrangler.jsonc wrangler.admin.jsonc; do
  if [[ ! -f "${ROOT_DIR}/${cfg}" ]]; then
    echo "[cloudflare-check.sh] ERROR: Missing ${cfg}." >&2
    exit 1
  fi
done

for var_name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID; do
  if [[ -n "${!var_name:-}" ]]; then
    echo "[cloudflare-check.sh] env ${var_name}: SET (value redacted)"
  else
    echo "[cloudflare-check.sh] env ${var_name}: UNSET (wrangler OAuth session will be checked)"
  fi
done

npx tsx "${ROOT_DIR}/scripts/automation/cloudflareCheck.ts" "$@"
