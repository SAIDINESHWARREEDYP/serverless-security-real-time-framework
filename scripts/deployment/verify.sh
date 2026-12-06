#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[verify.sh] ERROR: node and npx are required on PATH." >&2
  exit 1
fi

has_url=0
for arg in "$@"; do
  if [[ "$arg" == --url=* || "$arg" == "--url" ]]; then
    has_url=1
    break
  fi
done

if [[ "${has_url}" -eq 0 && -z "${WORKER_URL:-}" && -z "${APP_URL:-}" ]]; then
  echo "[verify.sh] ERROR: Supply --url=https://<worker>.workers.dev or set WORKER_URL / APP_URL." >&2
  exit 1
fi

npx tsx "${ROOT_DIR}/scripts/automation/verifyRemote.ts" "$@"
