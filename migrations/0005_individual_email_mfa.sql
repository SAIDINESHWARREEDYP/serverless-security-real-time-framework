-- ==============================================================================
-- Cloudflare D1 Database Migration: 0005_individual_email_mfa.sql
-- Project: Serverless Security Verification Framework
-- Description: Non-destructive schema extension for administrator-controlled
--              individual authentication emails, ownership verification links,
--              admin approval workflow, single-use Email OTP MFA challenges,
--              non-secret delivery diagnostics, and protected TOTP enrollment.
-- ==============================================================================

PRAGMA foreign_keys = ON;

-- 1. Individual authentication email & independent TOTP enrollment flags on users
ALTER TABLE users ADD COLUMN auth_email TEXT;
ALTER TABLE users ADD COLUMN auth_email_verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN auth_email_approved INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN auth_email_approved_at TEXT;
ALTER TABLE users ADD COLUMN auth_email_approved_by TEXT;
ALTER TABLE users ADD COLUMN totp_enrolled INTEGER NOT NULL DEFAULT 0;

-- Preserve verified TOTP enrollment status for existing users who already confirmed TOTP
UPDATE users
SET totp_enrolled = 1
WHERE COALESCE(last_totp_step, 0) > 0;

-- Prevent duplicate approved authentication email across distinct user accounts
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_unique_approved_auth_email
ON users(LOWER(auth_email))
WHERE auth_email IS NOT NULL AND auth_email_approved = 1;

-- 2. Administrator designated authentication & recovery email configuration
CREATE TABLE IF NOT EXISTS admin_email_config (
  id TEXT PRIMARY KEY,
  admin_user_id TEXT NOT NULL,
  admin_username TEXT NOT NULL,
  configured_email TEXT NOT NULL,
  ownership_verified INTEGER NOT NULL DEFAULT 0,
  verified_at TEXT,
  updated_by_id TEXT,
  updated_by_username TEXT,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (admin_user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 3. User authentication email association & change approval requests
CREATE TABLE IF NOT EXISTS email_association_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  requested_email TEXT NOT NULL,
  request_type TEXT NOT NULL CHECK(request_type IN ('INITIAL', 'CHANGE', 'ADMIN_CONFIG')),
  ownership_verified INTEGER NOT NULL DEFAULT 0,
  ownership_verified_at TEXT,
  approval_status TEXT NOT NULL DEFAULT 'PENDING' CHECK(approval_status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED')),
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  reviewed_at TEXT,
  reviewed_by_id TEXT,
  reviewed_by_username TEXT,
  rejection_reason TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_assoc_req_user ON email_association_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_email_assoc_req_status ON email_association_requests(approval_status);
CREATE INDEX IF NOT EXISTS idx_email_assoc_req_email ON email_association_requests(LOWER(requested_email));

-- 4. Hash-only expiring single-use ownership verification tokens
CREATE TABLE IF NOT EXISTS email_ownership_challenges (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  target_email TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (request_id) REFERENCES email_association_requests(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_own_hash ON email_ownership_challenges(token_hash);
CREATE INDEX IF NOT EXISTS idx_email_own_req ON email_ownership_challenges(request_id);

-- 5. Short-lived hashed single-use Email OTP MFA challenges
CREATE TABLE IF NOT EXISTS email_mfa_challenges (
  id TEXT PRIMARY KEY,
  mfa_challenge_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  target_email TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  otp_salt TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  consumed INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  delivery_status TEXT NOT NULL DEFAULT 'PENDING' CHECK(delivery_status IN ('PENDING', 'SENT', 'FAILED')),
  provider_message_id TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_mfa_chal ON email_mfa_challenges(mfa_challenge_id);
CREATE INDEX IF NOT EXISTS idx_email_mfa_user ON email_mfa_challenges(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_mfa_idemp ON email_mfa_challenges(mfa_challenge_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

-- 6. Email delivery diagnostic records (NEVER stores OTP or token plaintext)
CREATE TABLE IF NOT EXISTS email_delivery_records (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  username TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK(purpose IN ('OWNERSHIP_VERIFICATION', 'LOGIN_OTP', 'ADMIN_RECOVERY_ALERT')),
  recipient_email TEXT NOT NULL,
  provider TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK(delivery_status IN ('SENT', 'FAILED', 'BLOCKED')),
  provider_message_id TEXT,
  error_detail TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_delivery_user ON email_delivery_records(user_id);
CREATE INDEX IF NOT EXISTS idx_email_delivery_created ON email_delivery_records(created_at DESC);

-- 7. Protected TOTP enrollment challenge prior to confirmation
CREATE TABLE IF NOT EXISTS totp_enrollment_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  pending_secret TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_totp_enroll_user ON totp_enrollment_challenges(user_id);
