-- ==============================================================================
-- Cloudflare D1 Database Migration: 0006_recovery_codes_ttl.sql
-- Project: Serverless Security Verification Framework
-- Description: Non-destructive schema extension adding 24-hour expiration
--              tracking (mfa_backup_codes_expires_at) for refreshed recovery codes.
-- ==============================================================================

PRAGMA foreign_keys = ON;

ALTER TABLE users ADD COLUMN mfa_backup_codes_expires_at TEXT;
