#!/usr/bin/env bash
set -euo pipefail

# Non-destructive Multi-Worker + Remote D1 Deployment & Verification Script
# Preserves all existing D1 data and verifies migrations (0001..0011), secrets,
# wrangler configs, bundle integrity for both Workers, and audit chain integrity.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p reports
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="reports/cloudflare-deploy-${TIMESTAMP}.log"

exec > >(tee -a "$LOG_FILE") 2>&1

echo "========================================================================"
echo " Cloudflare Multi-Worker + Remote D1 Deployment & Verification"
echo " Timestamp (UTC): $TIMESTAMP"
echo " Log File: $LOG_FILE"
echo "========================================================================"

if [[ "${CONFIRM_REMOTE_DEPLOY:-}" != "yes" ]]; then
  echo "SAFETY GATE: Set CONFIRM_REMOTE_DEPLOY=yes to run remote D1 migrations and Worker deployment."
  echo "Running local bundle & config preflight checks only..."
fi

echo "[1/7] Checking local Worker & Admin Worker bundle compilation..."
npx esbuild src/worker.ts --bundle --format=esm --outfile=/tmp/worker-check.mjs
npx esbuild src/adminWorkerEntry.ts --bundle --format=esm --outfile=/tmp/admin-worker-check.mjs
rm -f /tmp/worker-check.mjs /tmp/admin-worker-check.mjs
echo "Both src/worker.ts and src/adminWorkerEntry.ts compiled cleanly."

echo "[2/7] Inspecting wrangler.jsonc & wrangler.admin.jsonc bindings..."
if [[ ! -f wrangler.jsonc || ! -f wrangler.admin.jsonc ]]; then
  echo "ERROR: Both wrangler.jsonc and wrangler.admin.jsonc must exist."
  exit 1
fi

MAIN_DB_ID="$(node -e "const c=JSON.parse(require('fs').readFileSync('wrangler.jsonc','utf8')); console.log(c.d1_databases?.[0]?.database_id||'');")"
ADMIN_DB_ID="$(node -e "const c=JSON.parse(require('fs').readFileSync('wrangler.admin.jsonc','utf8')); console.log(c.d1_databases?.[0]?.database_id||'');")"

if [[ "$MAIN_DB_ID" != "$ADMIN_DB_ID" ]]; then
  echo "ERROR: database_id mismatch between wrangler.jsonc ($MAIN_DB_ID) and wrangler.admin.jsonc ($ADMIN_DB_ID)."
  exit 1
fi

if [[ -z "$MAIN_DB_ID" || "$MAIN_DB_ID" == "703e0f39-d179-43c1-9c95-2ba30aef99c4" ]]; then
  echo "FAIL-CLOSED: wrangler*.jsonc database_id ($MAIN_DB_ID) matches the local applet placeholder rather than a verified Cloudflare D1 UUID."
  echo "Run 'npx wrangler d1 info serverless-security-d1' to inspect your real Cloudflare D1 UUID and update wrangler.jsonc + wrangler.admin.jsonc before remote migration/deploy."
  exit 1
fi

if [[ "${CONFIRM_REMOTE_DEPLOY:-}" != "yes" ]]; then
  echo "Preflight passed. Re-run with CONFIRM_REMOTE_DEPLOY=yes after creating a D1 export backup to apply remote steps."
  exit 0
fi

if ! command -v wrangler >/dev/null 2>&1 && ! npx --no-install wrangler --version >/dev/null 2>&1; then
  echo "ERROR: Wrangler CLI is not installed in this environment."
  echo "Install it locally with: npm install -D wrangler"
  echo "Then authenticate via 'npx wrangler login' or export CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID."
  exit 1
fi

WRANGLER_BIN="npx wrangler"
if command -v wrangler >/dev/null 2>&1; then
  WRANGLER_BIN="wrangler"
fi

echo "[3/4] Delegating controlled backup, bound approvals, migrations & Admin-first deploy to deployFinal.ts..."
echo "      (Requires real D1 UUID, SHA-256 backup verification, bound approval gates, and exact 'I APPROVE PRODUCTION DEPLOYMENT' phrase)"
DEPLOY_ARGS=()
if [[ -n "${WORKER_URL:-}" ]]; then
  DEPLOY_ARGS+=(--url="$WORKER_URL")
fi
npx tsx scripts/automation/deployFinal.ts "${DEPLOY_ARGS[@]}"

echo "[4/4] Post-deploy remote verification status..."
if [[ -n "${WORKER_URL:-}" && -n "${VERIFY_USERNAME:-}" && -n "${VERIFY_PASSWORD:-}" ]]; then
  echo "Running extended remote Worker & D1 verification against $WORKER_URL..."
  npx tsx scripts/verify-worker-remote.ts --url "$WORKER_URL" | tee "reports/cloudflare-verify-${TIMESTAMP}.log"
else
  echo "Deployment pipeline completed. For extended authenticated verification, set:"
  echo "  export WORKER_URL='https://serverless-securityverification.<your-subdomain>.workers.dev'"
  echo "  export VERIFY_USERNAME='<admin_username>'"
  echo "  export VERIFY_PASSWORD='<admin_password>'"
  echo "  export VERIFY_RECOVERY_CODE='<single_use_recovery_code>' # or VERIFY_TOTP_SECRET"
  echo "  npx tsx scripts/verify-worker-remote.ts --url \"\$WORKER_URL\""
fi

