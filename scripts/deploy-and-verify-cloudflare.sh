#!/usr/bin/env bash
set -euo pipefail

# Non-destructive Cloudflare Worker + Remote D1 Deployment & Verification Script
# Preserves all existing D1 data and verifies migrations, secrets, deployment, and audit chain.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p reports
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="reports/cloudflare-deploy-${TIMESTAMP}.log"

exec > >(tee -a "$LOG_FILE") 2>&1

echo "========================================================================"
echo " Cloudflare Worker + Remote D1 Deployment & Verification"
echo " Timestamp (UTC): $TIMESTAMP"
echo " Log File: $LOG_FILE"
echo "========================================================================"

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

echo "[1/6] Checking Wrangler authentication..."
if ! $WRANGLER_BIN whoami; then
  echo "ERROR: Wrangler is not authenticated. Run 'wrangler login' or set CLOUDFLARE_API_TOKEN."
  exit 1
fi

echo "[2/6] Building Worker dry-run bundle verification..."
npx esbuild src/worker.ts --bundle --format=esm --outfile=/tmp/worker-check.mjs
rm -f /tmp/worker-check.mjs

echo "[3/6] Inspecting remote D1 migration state (non-destructive)..."
$WRANGLER_BIN d1 migrations list serverless-security-d1 --remote

echo "[4/6] Applying pending D1 migrations (0001..0004) without resetting existing data..."
$WRANGLER_BIN d1 migrations apply serverless-security-d1 --remote

echo "[5/6] Checking configured production secrets..."
SECRET_LIST="$($WRANGLER_BIN secret list || true)"
echo "$SECRET_LIST"
for REQUIRED_SECRET in JWT_SECRET AUDIT_ANCHOR_KEY GEMINI_API_KEY; do
  if ! echo "$SECRET_LIST" | grep -q "$REQUIRED_SECRET"; then
    echo "WARNING: Secret '$REQUIRED_SECRET' is not yet listed on Worker."
    echo "Configure securely with: $WRANGLER_BIN secret put $REQUIRED_SECRET"
  fi
done

echo "[6/6] Deploying Cloudflare Worker via Wrangler..."
$WRANGLER_BIN deploy

if [[ -n "${WORKER_URL:-}" && -n "${VERIFY_USERNAME:-}" && -n "${VERIFY_PASSWORD:-}" ]]; then
  echo ""
  echo "Running automated remote Worker & D1 verification against $WORKER_URL..."
  npx tsx scripts/verify-worker-remote.ts --url "$WORKER_URL" | tee "reports/cloudflare-verify-${TIMESTAMP}.log"
else
  echo ""
  echo "Deployment complete. To run automated remote verification, set:"
  echo "  export WORKER_URL='https://serverless-securityverification.<your-subdomain>.workers.dev'"
  echo "  export VERIFY_USERNAME='<admin_username>'"
  echo "  export VERIFY_PASSWORD='<admin_password>'"
  echo "  export VERIFY_RECOVERY_CODE='<single_use_recovery_code>' # or VERIFY_TOTP_SECRET"
  echo "  npx tsx scripts/verify-worker-remote.ts --url \"\$WORKER_URL\""
fi
