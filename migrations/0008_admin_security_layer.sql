-- Migration 0008: Admin Security Perimeter, Session Durable State, Break-Glass Dual-Device Approval, Admin Audit & Honeypot
-- Strictly additive & non-destructive; preserves all existing tables and data.

CREATE TABLE IF NOT EXISTS admin_perimeter_config (
  id TEXT PRIMARY KEY,
  admin_hostname TEXT NOT NULL DEFAULT 'admin.serverless-security.local',
  require_cloudflare_access INTEGER NOT NULL DEFAULT 0,
  access_team_domain TEXT,
  access_aud TEXT,
  require_mtls INTEGER NOT NULL DEFAULT 0,
  allowed_mtls_fingerprints_json TEXT NOT NULL DEFAULT '[]',
  enforce_host_isolation INTEGER NOT NULL DEFAULT 0,
  require_break_glass_for_high_risk INTEGER NOT NULL DEFAULT 1,
  session_ttl_seconds INTEGER NOT NULL DEFAULT 900,
  idle_timeout_seconds INTEGER NOT NULL DEFAULT 300,
  panic_revocation_epoch INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS admin_do_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL,
  hostname TEXT,
  access_sub TEXT,
  access_email TEXT,
  amr_json TEXT NOT NULL DEFAULT '[]',
  mtls_fingerprint TEXT,
  revocation_epoch INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  last_activity_at TEXT NOT NULL,
  idle_expires_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  fresh_auth_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT,
  revoked_by TEXT,
  revoked_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_do_sessions_user ON admin_do_sessions(username, revoked, expires_at);
CREATE INDEX IF NOT EXISTS idx_admin_do_sessions_epoch ON admin_do_sessions(revocation_epoch, revoked);

CREATE TABLE IF NOT EXISTS admin_trusted_devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  device_label TEXT NOT NULL,
  public_key_spki_b64 TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  key_algorithm TEXT NOT NULL DEFAULT 'ECDSA_P256_SHA256',
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_trusted_devices_user ON admin_trusted_devices(username, revoked);

CREATE TABLE IF NOT EXISTS break_glass_requests (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  params_json TEXT NOT NULL,
  action_hash TEXT NOT NULL,
  nonce TEXT NOT NULL UNIQUE,
  requester_user_id TEXT NOT NULL,
  requester_username TEXT NOT NULL,
  requester_session_id TEXT,
  challenge_payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  approved_device_id TEXT,
  approver_signature_b64 TEXT,
  approved_at TEXT,
  executed_at TEXT,
  execution_result_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_break_glass_status ON break_glass_requests(status, expires_at);

CREATE TABLE IF NOT EXISTS admin_security_audit (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  actor_username TEXT,
  category TEXT NOT NULL,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  hostname TEXT,
  ip_address TEXT,
  session_id TEXT,
  revocation_epoch INTEGER,
  action_hash TEXT,
  details_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_security_audit_ts ON admin_security_audit(timestamp DESC, category);

CREATE TABLE IF NOT EXISTS honeypot_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  path TEXT NOT NULL,
  method TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  user_agent TEXT,
  risk_score INTEGER NOT NULL DEFAULT 95,
  hit_count INTEGER NOT NULL DEFAULT 1,
  blocked_until TEXT,
  action_taken TEXT NOT NULL,
  headers_summary TEXT
);

CREATE INDEX IF NOT EXISTS idx_honeypot_events_ip ON honeypot_events(source_ip, timestamp DESC);
