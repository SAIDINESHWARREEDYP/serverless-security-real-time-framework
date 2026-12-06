/**
 * Persistent SQLite Database Engine for the Serverless Security Verification Framework.
 * Implements Cloudflare D1 prepared statement API contract (prepare/bind/first/all/run)
 * backed by persistent SQLite storage on disk.
 * Automatically bootstraps and applies migrations:
 * - 0001_initial_schema.sql
 * - 0002_normalized_d1_schema.sql
 * - 0003_secure_auth_and_persistence.sql
 */

import crypto from 'crypto';
import { DatabaseSync } from 'node:sqlite';
import fs from 'fs';
import path from 'path';

export type UserApprovalStatus = 'APPROVED' | 'PENDING_APPROVAL' | 'REJECTED' | 'SUSPENDED';

export interface User {
  id: string;
  username: string;
  password_hash: string;
  password_salt?: string;
  role: 'Admin' | 'Developer' | 'Guest' | string;
  base_risk_score: number;
  status: UserApprovalStatus;
  department?: string;
  email?: string;
  auth_email?: string | null;
  auth_email_verified?: boolean;
  auth_email_approved?: boolean;
  auth_email_approved_at?: string | null;
  auth_email_approved_by?: string | null;
  auth_email_approval_expires_at?: string | null;
  auth_email_renewal_requested_at?: string | null;
  phone?: string;
  mfa_enabled?: boolean;
  mfa_enrolled?: boolean;
  totp_enrolled?: boolean;
  mfa_secret?: string;
  mfa_backup_codes?: string[];
  mfa_backup_codes_expires_at?: string | null;
  last_totp_step?: number;
  created_at?: string;
  createdAt?: string;
  approved_at?: string;
  approvedAt?: string;
  approved_by?: string;
  approvedBy?: string;
  last_login_at?: string;
  lastLoginAt?: string;
  request_justification?: string;
}

export interface FunctionRule {
  id: number;
  current_function: string;
  allowed_next_function: string;
  active?: boolean;
}

export interface SecurityAuditLog {
  id: number;
  timestamp: string;
  username: string;
  requested_function: string;
  calculated_risk: number;
  status: 'ALLOWED' | 'BLOCKED';
  reason: string;
  verification_latency_ms?: number;
  event_type?: string;
  integrity_hash?: string;
  prev_hash?: string;
}

export interface ActiveSession {
  id: string;
  token: string;
  username: string;
  role: string;
  createdAt: string;
  expiresAt: string;
  revoked: boolean;
  revokedAt?: string;
  revokedBy?: string;
  revocationReason?: string;
}

export interface IncidentRecord {
  id: string;
  title: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED' | 'FALSE_POSITIVE';
  root_cause?: string;
  mitigation_steps?: string;
  assigned_to?: string;
  created_at: string;
  resolved_at?: string;
  resolved_by?: string;
}

/**
 * Comment- and string-aware SQL statement splitter for SQLite migrations.
 * Preserves multiline SQL statements that follow line or block comments
 * and only emits non-empty executable statements.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = '';
  let hasExecutableSql = false;
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inBacktick = false;
  let inBracketIdent = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        current += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }

    if (inSingleQuote) {
      current += ch;
      if (ch === "'" && next === "'") {
        current += next;
        i++;
      } else if (ch === "'") {
        inSingleQuote = false;
      }
      continue;
    }

    if (inDoubleQuote) {
      current += ch;
      if (ch === '"' && next === '"') {
        current += next;
        i++;
      } else if (ch === '"') {
        inDoubleQuote = false;
      }
      continue;
    }

    if (inBacktick) {
      current += ch;
      if (ch === '`' && next === '`') {
        current += next;
        i++;
      } else if (ch === '`') {
        inBacktick = false;
      }
      continue;
    }

    if (inBracketIdent) {
      current += ch;
      if (ch === ']') {
        inBracketIdent = false;
      }
      continue;
    }

    // Outside quotes/comments
    if (ch === '-' && next === '-') {
      inLineComment = true;
      i++;
      continue;
    }

    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i++;
      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;
      hasExecutableSql = true;
      current += ch;
      continue;
    }

    if (ch === '"') {
      inDoubleQuote = true;
      hasExecutableSql = true;
      current += ch;
      continue;
    }

    if (ch === '`') {
      inBacktick = true;
      hasExecutableSql = true;
      current += ch;
      continue;
    }

    if (ch === '[') {
      inBracketIdent = true;
      hasExecutableSql = true;
      current += ch;
      continue;
    }

    if (ch === ';') {
      const trimmed = current.trim();
      if (trimmed.length > 0 && hasExecutableSql) {
        statements.push(trimmed);
      }
      current = '';
      hasExecutableSql = false;
      continue;
    }

    if (!/\s/.test(ch)) {
      hasExecutableSql = true;
    }
    current += ch;
  }

  const trailing = current.trim();
  if (trailing.length > 0 && hasExecutableSql) {
    statements.push(trailing);
  }

  return statements;
}

export class PersistentSecurityDatabase {
  private sqlite: DatabaseSync;
  private dbPath: string;

  constructor(filePath?: string) {
    if (filePath === ':memory:') {
      this.dbPath = ':memory:';
      this.sqlite = new DatabaseSync(':memory:');
    } else {
      const resolvedPath = filePath || process.env.SECURITY_DB_PATH || path.join(path.resolve(process.cwd(), 'server/data'), 'security_framework.sqlite');
      const parentDir = path.dirname(resolvedPath);
      if (!fs.existsSync(parentDir)) {
        fs.mkdirSync(parentDir, { recursive: true });
      }
      this.dbPath = resolvedPath;
      this.sqlite = new DatabaseSync(this.dbPath);
    }

    this.initDatabase();
  }

  private getTableColumns(tableName: string): Set<string> {
    const safeName = tableName.replace(/[^a-zA-Z0-9_]/g, '');
    const rows = this.sqlite.prepare(`PRAGMA table_info(${safeName})`).all() as { name: string }[];
    return new Set(rows.map((r) => r.name.toLowerCase()));
  }

  private initDatabase() {
    this.sqlite.exec('PRAGMA foreign_keys = ON;');
    this.sqlite.exec('PRAGMA busy_timeout = 5000;');

    // 1. Establish migration version tracking table
    this.sqlite.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL
      );
    `);

    const appliedVersions = new Set(
      (this.sqlite.prepare('SELECT version FROM schema_migrations').all() as { version: string }[]).map((r) => r.version)
    );

    // 2. Discover migration files deterministically in numeric filename order
    const migrationsDir = path.resolve(process.cwd(), 'migrations');
    const migrationFiles = fs.existsSync(migrationsDir)
      ? fs
          .readdirSync(migrationsDir)
          .filter((f) => /^\d+.*\.sql$/i.test(f))
          .sort((a, b) => a.localeCompare(b))
          .map((f) => path.join(migrationsDir, f))
      : [];

    for (const fullPath of migrationFiles) {
      const versionKey = path.basename(fullPath);
      if (appliedVersions.has(versionKey)) {
        continue;
      }

      const sql = fs.readFileSync(fullPath, 'utf-8');
      const statements = splitSqlStatements(sql);

      this.sqlite.exec('BEGIN IMMEDIATE;');
      try {
        for (let idx = 0; idx < statements.length; idx++) {
          const stmt = statements[idx];

          // PRAGMA foreign_keys cannot be toggled meaningfully inside a transaction; safe to skip if already set
          if (/^PRAGMA\s+foreign_keys\s*=/i.test(stmt)) {
            continue;
          }

          // Explicit schema inspection for ALTER TABLE ... ADD COLUMN ...
          const alterColMatch = stmt.match(
            /^ALTER\s+TABLE\s+["'`\[]?([a-zA-Z0-9_]+)["'`\]]?\s+ADD\s+COLUMN\s+["'`\[]?([a-zA-Z0-9_]+)["'`\]]?/i
          );
          if (alterColMatch) {
            const tableName = alterColMatch[1];
            const colName = alterColMatch[2].toLowerCase();
            const existingCols = this.getTableColumns(tableName);
            if (existingCols.size === 0) {
              throw new Error(
                `Migration failure in [${versionKey}] statement #${idx + 1}: target table [${tableName}] does not exist for "${stmt.slice(0, 120)}"`
              );
            }
            if (existingCols.has(colName)) {
              continue; // Column already exists in schema; safe skip via explicit PRAGMA check
            }
          }

          try {
            this.sqlite.exec(stmt);
          } catch (err: any) {
            throw new Error(
              `Migration failure in [${versionKey}] statement #${idx + 1}: "${stmt.slice(0, 140)}" -> ${err.message}`
            );
          }
        }

        this.sqlite
          .prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)')
          .run(versionKey, new Date().toISOString());

        this.sqlite.exec('COMMIT;');
      } catch (err) {
        try {
          this.sqlite.exec('ROLLBACK;');
        } catch {
          // ignore rollback error if transaction already aborted
        }
        throw err;
      }
    }

    // 3. Non-destructive CSPRNG bootstrapping for uninitialized records and unenrolled <20-char MFA secrets
    const bootstrapSeedColumns = () => {
      const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      const REC_CHARS = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

      const makeBase32Secret = (bytesCount = 20): string => {
        const buf = crypto.randomBytes(bytesCount);
        let bits = '';
        let out = '';
        for (let i = 0; i < buf.length; i++) bits += buf[i].toString(2).padStart(8, '0');
        for (let i = 0; i + 5 <= bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5), 2)];
        return out;
      };

      const makeRecoveryHashes = (count = 8): string[] => {
        const hashes: string[] = [];
        const rnd = crypto.randomBytes(count * 8);
        let idx = 0;
        for (let i = 0; i < count; i++) {
          let code = '';
          for (let j = 0; j < 8; j++) code += REC_CHARS[rnd[idx++] % REC_CHARS.length];
          hashes.push(crypto.createHash('sha256').update(code).digest('hex'));
        }
        return hashes;
      };

      const uninitUsers = this.sqlite
        .prepare(
          `SELECT id, username, password_salt, password_hash FROM users
           WHERE password_hash = '!BOOTSTRAP_REQUIRED!' OR password_hash IS NULL OR trim(password_hash) = ''`
        )
        .all() as Array<{ id: string; username: string; password_salt: string | null; password_hash: string }>;

      const updateCredStmt = this.sqlite.prepare(
        'UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?'
      );

      for (const row of uninitUsers) {
        const salt = crypto.randomBytes(16).toString('hex');
        const adminEnvPwd = row.username === 'secops_admin' ? process.env.INITIAL_ADMIN_PASSWORD?.trim() : undefined;
        const secretPwd = adminEnvPwd && adminEnvPwd.length >= 8 ? adminEnvPwd : crypto.randomBytes(24).toString('hex');
        const hash = crypto.pbkdf2Sync(secretPwd, salt, 100000, 64, 'sha512').toString('hex');
        updateCredStmt.run(salt, hash, row.id);
      }

      const weakMfaUsers = this.sqlite
        .prepare(
          `SELECT id FROM users
           WHERE mfa_secret IS NULL OR trim(mfa_secret) = ''
              OR (COALESCE(mfa_enrolled, 0) = 0 AND COALESCE(last_totp_step, 0) = 0 AND length(trim(mfa_secret)) < 20)`
        )
        .all() as Array<{ id: string }>;

      const updateMfaStmt = this.sqlite.prepare('UPDATE users SET mfa_secret = ? WHERE id = ?');
      for (const row of weakMfaUsers) {
        updateMfaStmt.run(makeBase32Secret(20), row.id);
      }

      const missingBackupUsers = this.sqlite
        .prepare(`SELECT id FROM users WHERE mfa_backup_codes IS NULL OR trim(mfa_backup_codes) = ''`)
        .all() as Array<{ id: string }>;

      const updateBackupStmt = this.sqlite.prepare('UPDATE users SET mfa_backup_codes = ? WHERE id = ?');
      for (const row of missingBackupUsers) {
        updateBackupStmt.run(JSON.stringify(makeRecoveryHashes(8)), row.id);
      }

      // Idempotently bind designated admin email (saidineshreddyp255@gmail.com) strictly to secops_admin
      try {
        const adminRow = this.sqlite
          .prepare("SELECT id, username, auth_email FROM users WHERE LOWER(username) = 'secops_admin' LIMIT 1")
          .get() as { id: string; username: string; auth_email: string | null } | undefined;

        if (adminRow) {
          const existingConfig = this.sqlite
            .prepare("SELECT id, configured_email FROM admin_email_config WHERE id = 'primary' LIMIT 1")
            .get() as { id: string; configured_email: string } | undefined;

          if (!existingConfig) {
            const nowIso = new Date().toISOString();
            this.sqlite
              .prepare(
                `INSERT INTO admin_email_config (
                  id, admin_user_id, admin_username, configured_email, ownership_verified, verified_at, updated_by_id, updated_by_username, updated_at
                ) VALUES ('primary', ?, ?, 'saidineshreddyp255@gmail.com', 0, NULL, ?, ?, ?)`
              )
              .run(adminRow.id, adminRow.username, adminRow.id, adminRow.username, nowIso);
          }

          if (!adminRow.auth_email) {
            this.sqlite
              .prepare("UPDATE users SET auth_email = 'saidineshreddyp255@gmail.com' WHERE id = ? AND (auth_email IS NULL OR trim(auth_email) = '')")
              .run(adminRow.id);
          }
        }
      } catch {
        // Ignore if upgrading legacy DB before 0005 applies
      }

      // Backfill 21-day email permission expiration for existing approved non-admin users without disrupting admins
      try {
        const rowsNeedingExpiry = this.sqlite
          .prepare(
            `SELECT id, auth_email_approved_at FROM users
             WHERE auth_email_approved = 1
               AND auth_email_approval_expires_at IS NULL
               AND LOWER(role) NOT IN ('admin', 'super administrator', 'security administrator')`
          )
          .all() as Array<{ id: string; auth_email_approved_at: string | null }>;

        const updExpiryStmt = this.sqlite.prepare(
          'UPDATE users SET auth_email_approval_expires_at = ? WHERE id = ?'
        );
        const twentyOneDaysMs = 21 * 24 * 60 * 60 * 1000;
        for (const r of rowsNeedingExpiry) {
          const baseMs = r.auth_email_approved_at ? Date.parse(r.auth_email_approved_at) : NaN;
          const anchorMs = Number.isFinite(baseMs) ? baseMs : Date.now();
          updExpiryStmt.run(new Date(anchorMs + twentyOneDaysMs).toISOString(), r.id);
        }
      } catch {
        // Ignore if upgrading legacy DB before 0007 applies
      }

      // Ensure gmail_oauth_states.browser_binding_hash exists idempotently on pre-0011 SQLite files
      try {
        const oauthCols = this.getTableColumns('gmail_oauth_states');
        if (oauthCols.size > 0 && !oauthCols.has('browser_binding_hash')) {
          this.sqlite.exec('ALTER TABLE gmail_oauth_states ADD COLUMN browser_binding_hash TEXT;');
        }
      } catch {
        // Ignore if upgrading legacy DB before 0010 applies
      }

      // Ensure function_rules.active exists idempotently without changing migration file count
      try {
        const ruleCols = this.getTableColumns('function_rules');
        if (ruleCols.size > 0 && !ruleCols.has('active')) {
          this.sqlite.exec('ALTER TABLE function_rules ADD COLUMN active INTEGER NOT NULL DEFAULT 1;');
        }
      } catch {
        // Ignore if upgrading legacy DB before 0001 applies
      }
    };

    bootstrapSeedColumns();
  }

  /**
   * Cloudflare D1 Prepared Statement Emulation Contract:
   * db.prepare(sql).bind(...params).first() / .all() / .run()
   */
  public prepare(sql: string) {
    const sqlite = this.sqlite;
    let boundParams: any[] = [];

    const stmtWrapper = {
      bind(...params: any[]) {
        boundParams = params.map((p) => (p === undefined ? null : p));
        return stmtWrapper;
      },
      first<T = any>(colName?: string): T | null {
        try {
          const stmt = sqlite.prepare(sql);
          const row = stmt.get(...boundParams) as any;
          if (!row) return null;
          if (colName && typeof colName === 'string') {
            return row[colName] ?? null;
          }
          return row;
        } catch (err) {
          console.error('[D1 SQLite first() error]:', err, { sql, boundParams });
          return null;
        }
      },
      all<T = any>(): { results: T[]; success: boolean } {
        try {
          const stmt = sqlite.prepare(sql);
          const results = stmt.all(...boundParams) as T[];
          return { results: results || [], success: true };
        } catch (err) {
          console.error('[D1 SQLite all() error]:', err, { sql, boundParams });
          return { results: [], success: false };
        }
      },
      run(): { success: boolean; changes: number; lastRowId: number | bigint } {
        try {
          const stmt = sqlite.prepare(sql);
          const result = stmt.run(...boundParams);
          return {
            success: true,
            changes: Number(result.changes),
            lastRowId: result.lastInsertRowid
          };
        } catch (err: any) {
          console.error('[D1 SQLite run() error]:', err.message, { sql, boundParams });
          throw err;
        }
      }
    };

    return stmtWrapper;
  }

  /**
   * Execute raw SQL statements (for batch DDL or migrations)
   */
  public exec(sql: string): void {
    this.sqlite.exec(sql);
  }

  /**
   * Execute a synchronous callback atomically inside BEGIN IMMEDIATE (or SAVEPOINT if nested)
   */
  public transaction<T>(fn: () => T): T {
    const spName = `sp_${Date.now()}_${crypto.randomInt(10000, 99999)}`;
    let beganImmediate = false;
    try {
      this.sqlite.exec('BEGIN IMMEDIATE;');
      beganImmediate = true;
    } catch (err: any) {
      if (!/within a transaction/i.test(err?.message || '')) {
        throw err;
      }
      this.sqlite.exec(`SAVEPOINT ${spName};`);
    }

    try {
      const result = fn();
      if (beganImmediate) {
        this.sqlite.exec('COMMIT;');
      } else {
        this.sqlite.exec(`RELEASE SAVEPOINT ${spName};`);
      }
      return result;
    } catch (err) {
      try {
        if (beganImmediate) {
          this.sqlite.exec('ROLLBACK;');
        } else {
          this.sqlite.exec(`ROLLBACK TO SAVEPOINT ${spName};`);
          this.sqlite.exec(`RELEASE SAVEPOINT ${spName};`);
        }
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  /**
   * Reset database back to factory seeded baseline
   */
  public reset(): void {
    const tables = [
      'honeypot_events',
      'admin_security_audit',
      'break_glass_requests',
      'admin_trusted_devices',
      'admin_do_sessions',
      'admin_perimeter_config',
      'totp_enrollment_challenges',
      'gmail_oauth_states',
      'gmail_sender_credentials',
      'email_delivery_records',
      'email_mfa_challenges',
      'email_ownership_challenges',
      'email_association_requests',
      'admin_email_config',
      'mfa_challenges',
      'password_change_requests',
      'username_change_requests',
      'administrative_approval_records',
      'verification_results',
      'invocation_history',
      'security_alerts',
      'incidents',
      'security_audit_logs',
      'security_events',
      'audit_events',
      'active_sessions',
      'sessions',
      'user_roles',
      'users',
      'function_rules',
      'policies',
      'schema_migrations'
    ];

    for (const table of tables) {
      try {
        this.sqlite.exec(`DELETE FROM ${table};`);
      } catch {
        // Table might not exist yet
      }
    }

    this.initDatabase();
  }

  public clearLogs(): void {
    this.sqlite.exec('DELETE FROM security_audit_logs;');
    this.sqlite.exec('DELETE FROM security_events;');
    this.sqlite.exec('DELETE FROM audit_events;');
    this.sqlite.exec('DELETE FROM verification_results;');
    this.sqlite.exec('DELETE FROM invocation_history;');
    this.sqlite.exec('DELETE FROM security_alerts;');
  }

  // --- Helper Data Access Methods ---

  public getUsers(): User[] {
    const rows = this.sqlite.prepare('SELECT * FROM users ORDER BY created_at ASC').all() as any[];
    return rows.map((r) => ({
      id: r.id,
      username: r.username,
      password_hash: r.password_hash,
      password_salt: r.password_salt,
      role: r.role,
      base_risk_score: r.base_risk_score,
      status: r.status,
      department: r.department,
      email: r.email,
      auth_email: r.auth_email || null,
      auth_email_verified: Boolean(r.auth_email_verified),
      auth_email_approved: Boolean(r.auth_email_approved),
      auth_email_approved_at: r.auth_email_approved_at || null,
      auth_email_approved_by: r.auth_email_approved_by || null,
      auth_email_approval_expires_at: r.auth_email_approval_expires_at || null,
      auth_email_renewal_requested_at: r.auth_email_renewal_requested_at || null,
      phone: r.phone,
      mfa_enabled: Boolean(r.mfa_enabled),
      mfa_enrolled: Boolean(r.mfa_enrolled),
      totp_enrolled: Boolean(r.totp_enrolled || (typeof r.last_totp_step === 'number' && r.last_totp_step > 0)),
      mfa_secret: r.mfa_secret,
      mfa_backup_codes: r.mfa_backup_codes ? JSON.parse(r.mfa_backup_codes) : [],
      mfa_backup_codes_expires_at: r.mfa_backup_codes_expires_at || null,
      last_totp_step: r.last_totp_step || 0,
      createdAt: r.created_at,
      approvedAt: r.approved_at,
      approvedBy: r.approved_by,
      lastLoginAt: r.last_login_at
    }));
  }

  public getUser(usernameOrId: string): User | undefined {
    const q = usernameOrId.trim();
    const row = this.sqlite.prepare(
      'SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(id) = LOWER(?) LIMIT 1'
    ).get(q, q) as any;

    if (!row) return undefined;
    return {
      id: row.id,
      username: row.username,
      password_hash: row.password_hash,
      password_salt: row.password_salt,
      role: row.role,
      base_risk_score: row.base_risk_score,
      status: row.status,
      department: row.department,
      email: row.email,
      auth_email: row.auth_email || null,
      auth_email_verified: Boolean(row.auth_email_verified),
      auth_email_approved: Boolean(row.auth_email_approved),
      auth_email_approved_at: row.auth_email_approved_at || null,
      auth_email_approved_by: row.auth_email_approved_by || null,
      auth_email_approval_expires_at: row.auth_email_approval_expires_at || null,
      auth_email_renewal_requested_at: row.auth_email_renewal_requested_at || null,
      phone: row.phone,
      mfa_enabled: Boolean(row.mfa_enabled),
      mfa_enrolled: Boolean(row.mfa_enrolled),
      totp_enrolled: Boolean(row.totp_enrolled || (typeof row.last_totp_step === 'number' && row.last_totp_step > 0)),
      mfa_secret: row.mfa_secret,
      mfa_backup_codes: row.mfa_backup_codes ? JSON.parse(row.mfa_backup_codes) : [],
      mfa_backup_codes_expires_at: row.mfa_backup_codes_expires_at || null,
      last_totp_step: row.last_totp_step || 0,
      createdAt: row.created_at,
      approvedAt: row.approved_at,
      approvedBy: row.approved_by,
      lastLoginAt: row.last_login_at
    };
  }

  public getSessions(): ActiveSession[] {
    const rows = this.sqlite.prepare('SELECT * FROM active_sessions ORDER BY created_at DESC').all() as any[];
    return rows.map((r) => ({
      id: r.id,
      token: r.token,
      username: r.username,
      role: r.role,
      createdAt: r.created_at,
      expiresAt: r.expires_at,
      revoked: Boolean(r.revoked),
      revokedAt: r.revoked_at,
      revokedBy: r.revoked_by,
      revocationReason: r.revocation_reason
    }));
  }

  public isSessionRevoked(token: string, username?: string): boolean {
    const row = this.sqlite.prepare(
      'SELECT revoked FROM active_sessions WHERE (token = ? OR (username = ? AND username != "")) AND revoked = 1 LIMIT 1'
    ).get(token, username || '') as any;

    if (row && Boolean(row.revoked)) return true;

    // Check sessions table
    const sRow = this.sqlite.prepare(
      'SELECT status FROM sessions WHERE session_token = ? AND status = "revoked" LIMIT 1'
    ).get(token) as any;

    return Boolean(sRow);
  }

  public getRules(): FunctionRule[] {
    const rows = this.sqlite.prepare('SELECT id, current_function, allowed_next_function, COALESCE(active, 1) AS active FROM function_rules ORDER BY id ASC').all() as any[];
    return rows.map((r) => ({
      id: r.id,
      current_function: r.current_function,
      allowed_next_function: r.allowed_next_function,
      active: Boolean(r.active ?? 1)
    }));
  }

  public getAllLogs(): SecurityAuditLog[] {
    const rows = this.sqlite.prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT 200').all() as any[];
    return rows.map((r) => ({
      id: r.id,
      timestamp: r.timestamp,
      username: r.username,
      requested_function: r.requested_function,
      calculated_risk: r.calculated_risk,
      status: r.status,
      reason: r.reason,
      verification_latency_ms: r.verification_latency_ms,
      event_type: r.event_type,
      integrity_hash: r.integrity_hash,
      prev_hash: r.prev_hash
    }));
  }

  public getAuditEvents(): SecurityAuditLog[] {
    return this.getAllLogs();
  }

  public getRecentRequestCount(username: string, windowMs = 60000): number {
    const cutoffDate = new Date(Date.now() - windowMs);
    const cutoffIso = cutoffDate.toISOString();
    const cutoffSql = cutoffIso.replace('T', ' ').slice(0, 19);
    const row = this.sqlite.prepare(
      'SELECT COUNT(*) as count FROM audit_events WHERE LOWER(username) = LOWER(?) AND (timestamp >= ? OR timestamp >= ? OR created_at >= ?)'
    ).get(username, cutoffIso, cutoffSql, cutoffIso) as any;

    return row?.count || 0;
  }

  public close(): void {
    try {
      this.sqlite.close();
    } catch {
      // ignore already-closed handle
    }
  }
}

export const db = new PersistentSecurityDatabase();
