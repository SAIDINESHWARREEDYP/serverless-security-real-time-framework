-- 0007_monthly_email_permission.sql
-- Additive schema migration for mandatory monthly (30-day) personal email MFA permission renewal.
-- Preserves all existing tables, foreign keys, users, audit records, and email associations.

ALTER TABLE users ADD COLUMN auth_email_approval_expires_at TEXT;
ALTER TABLE users ADD COLUMN auth_email_renewal_requested_at TEXT;

ALTER TABLE email_association_requests ADD COLUMN permission_scope TEXT NOT NULL DEFAULT 'STANDARD';

CREATE INDEX IF NOT EXISTS idx_users_auth_email_approval_expires
  ON users(auth_email_approval_expires_at);
CREATE INDEX IF NOT EXISTS idx_email_assoc_permission_scope
  ON email_association_requests(permission_scope, approval_status);
