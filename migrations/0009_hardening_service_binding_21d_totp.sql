-- Migration 0009: Service Binding Hardening, Session Revocation Epoch Enforcement,
-- Admin-Only Secret Rate Limits, and 21-Day Non-Admin Email Governance Indexes.
-- Strictly additive & non-destructive; preserves all existing tables and records.

ALTER TABLE sessions ADD COLUMN revocation_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE active_sessions ADD COLUMN revocation_epoch INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS admin_secret_rate_limits (
  id TEXT PRIMARY KEY,
  identifier TEXT NOT NULL UNIQUE,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  first_failed_at TEXT,
  last_failed_at TEXT,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_revocation_epoch ON sessions(revocation_epoch, status);
CREATE INDEX IF NOT EXISTS idx_active_sessions_revocation_epoch ON active_sessions(revocation_epoch, revoked);
CREATE INDEX IF NOT EXISTS idx_admin_secret_rate_limits_locked ON admin_secret_rate_limits(locked_until);
