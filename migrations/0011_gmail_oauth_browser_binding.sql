-- Migration 0011: Bind Gmail OAuth authorization state to HttpOnly browser session cookie digest
-- Strictly additive migration preserving 0001-0010 schema and records.

ALTER TABLE gmail_oauth_states ADD COLUMN browser_binding_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_gmail_oauth_states_binding
  ON gmail_oauth_states(browser_binding_hash);
