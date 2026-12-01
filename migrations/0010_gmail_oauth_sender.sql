-- Migration 0010: Server-Side Gmail OAuth Sender & Delivery Lifecycle Persistence
-- Strictly additive migration preserving 0001-0009 schema and records.

CREATE TABLE IF NOT EXISTS gmail_oauth_states (
  state TEXT PRIMARY KEY,
  admin_user_id TEXT NOT NULL,
  admin_username TEXT NOT NULL,
  admin_session_id TEXT,
  expected_sender_email TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  opener_origin TEXT,
  expires_at TEXT NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gmail_oauth_states_expires
  ON gmail_oauth_states(expires_at, consumed);

CREATE TABLE IF NOT EXISTS gmail_sender_credentials (
  id TEXT PRIMARY KEY,
  sender_email TEXT NOT NULL,
  google_sub TEXT,
  scope TEXT NOT NULL,
  encrypted_refresh_token TEXT NOT NULL,
  cipher_version TEXT NOT NULL DEFAULT 'aes-256-gcm-v1',
  encrypted_access_token TEXT,
  access_token_expires_at TEXT,
  connection_status TEXT NOT NULL DEFAULT 'NOT_CONFIGURED',
  last_error_code TEXT,
  last_error TEXT,
  last_send_status TEXT NOT NULL DEFAULT 'IDLE',
  last_send_at TEXT,
  last_message_id TEXT,
  connected_at TEXT,
  connected_by_id TEXT,
  connected_by_username TEXT,
  updated_at TEXT NOT NULL
);

ALTER TABLE email_delivery_records ADD COLUMN delivery_confirmed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE email_delivery_records ADD COLUMN error_code TEXT;
