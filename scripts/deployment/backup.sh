#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[backup.sh] ERROR: node and npx are required on PATH." >&2
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/wrangler.jsonc" || ! -f "${ROOT_DIR}/wrangler.admin.jsonc" ]]; then
  echo "[backup.sh] ERROR: Both wrangler.jsonc and wrangler.admin.jsonc are required." >&2
  exit 1
fi

npx tsx "${ROOT_DIR}/scripts/automation/backupAndMigrations.ts" "$@"
