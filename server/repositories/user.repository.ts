import crypto from 'crypto';
import type { UserRecord, SanitizedUser, UserApprovalStatus, UserRoleType } from '../types/index.ts';
import { hashPassword, verifyPassword, maskEmail } from '../utils/crypto.ts';
import { generateTotpSecret, generateRecoveryCodes } from '../../src/utils/mfa.ts';
import { db } from '../db.ts';

class UserRepository {
  public reset() {
    db.reset();
  }

  public findById(id: string): UserRecord | null {
    const user = db.getUser(id);
    if (!user) return null;
    return this.mapToUserRecord(user);
  }

  public findByUsername(username: string): UserRecord | null {
    if (!username) return null;
    const user = db.getUser(username);
    if (!user) return null;
    return this.mapToUserRecord(user);
  }

  public findAll(): UserRecord[] {
    const rawUsers = db.getUsers();
    return rawUsers.map((u) => this.mapToUserRecord(u));
  }

  public findAllSanitized(): SanitizedUser[] {
    const all = this.findAll();
    return all.map((u) => this.sanitize(u));
  }

  public findAllForOverview(): Partial<SanitizedUser>[] {
    const all = this.findAll();
    return all.map((u) => this.sanitizeForOverview(u));
  }

  public sanitize(u: UserRecord | any): SanitizedUser {
    let backupCodesCount = 0;
    if (Array.isArray(u.mfa_backup_codes)) {
      backupCodesCount = u.mfa_backup_codes.length;
    } else if (typeof u.mfa_backup_codes === 'string' && u.mfa_backup_codes.trim()) {
      try {
        const parsed = JSON.parse(u.mfa_backup_codes);
        backupCodesCount = Array.isArray(parsed) ? parsed.length : 0;
      } catch {
        backupCodesCount = 0;
      }
    }

    const authEmail = typeof u.auth_email === 'string' && u.auth_email.trim() ? u.auth_email.trim().toLowerCase() : null;
    const authEmailVerified = Boolean(u.auth_email_verified);
    const authEmailApproved = Boolean(u.auth_email_approved);
    const isAdmin = u.role === 'Admin' || u.role === 'Super Administrator' || u.role === 'Security Administrator';
    const approvalExpiresAt: string | null = u.auth_email_approval_expires_at || null;
    const approvalExpiresMs = approvalExpiresAt ? Date.parse(approvalExpiresAt) : NaN;
    const monthlyExpired = Boolean(
      !isAdmin &&
        authEmailApproved &&
        approvalExpiresAt &&
        Number.isFinite(approvalExpiresMs) &&
        approvalExpiresMs <= Date.now()
    );
    const daysRemaining =
      !isAdmin && authEmailApproved && approvalExpiresAt && Number.isFinite(approvalExpiresMs)
        ? Math.max(0, Math.ceil((approvalExpiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
        : null;
    const expiryWarning = Boolean(!isAdmin && authEmailApproved && daysRemaining !== null && daysRemaining <= 3);
    const totpEnrolled = Boolean(u.totp_enrolled || (typeof u.last_totp_step === 'number' && u.last_totp_step > 0));
    const recExpiresAt: string | null = u.mfa_backup_codes_expires_at || null;
    const recExpiresMs = recExpiresAt ? Date.parse(recExpiresAt) : NaN;
    const recoveryCodesExpired = Boolean(recExpiresAt && Number.isFinite(recExpiresMs) && recExpiresMs <= Date.now());

    return {
      id: u.id,
      username: u.username,
      role: u.role,
      base_risk_score: u.base_risk_score,
      status: u.status,
      department: u.department,
      email: u.email ? maskEmail(u.email) : undefined,
      auth_email: null,
      authEmailMasked: authEmail ? maskEmail(authEmail) : null,
      auth_email_verified: authEmailVerified,
      auth_email_approved: authEmailApproved,
      auth_email_approved_at: u.auth_email_approved_at || null,
      auth_email_approved_by: u.auth_email_approved_by || null,
      auth_email_approval_expires_at: approvalExpiresAt,
      authEmailApprovalExpiresAt: approvalExpiresAt,
      authEmailMonthlyExpired: monthlyExpired,
      authEmailDaysRemaining: daysRemaining,
      authEmailExpiryWarning: expiryWarning,
      auth_email_renewal_requested_at: u.auth_email_renewal_requested_at || null,
      emailMfaAvailable: Boolean(authEmail && authEmailVerified && authEmailApproved && !monthlyExpired),
      phone: u.phone,
      mfa_enabled: Boolean(u.mfa_enabled),
      mfa_enrolled: Boolean(u.mfa_enrolled),
      totp_enrolled: totpEnrolled,
      totpAvailable: totpEnrolled,
      mfa_backup_codes_remaining: backupCodesCount,
      recoveryCodesExpiresAt: recExpiresAt,
      recoveryCodesExpired,
      created_at: u.created_at || u.createdAt,
      approved_at: u.approved_at || u.approvedAt,
      approved_by: u.approved_by || u.approvedBy,
      last_login_at: u.last_login_at || u.lastLoginAt,
      request_justification: u.request_justification || u.requestJustification
    };
  }

  public sanitizeForOverview(u: UserRecord | any): Partial<SanitizedUser> {
    const full = this.sanitize(u);
    const {
      phone: _phone,
      email: _email,
      request_justification: _justification,
      ...overviewSafe
    } = full;
    return overviewSafe;
  }

  public sanitizePublicStatus(u: UserRecord | any) {
    return {
      id: u.id,
      username: u.username,
      role: u.role,
      base_risk_score: u.base_risk_score,
      status: u.status,
      department: u.department
    };
  }

  public create(data: {
    username: string;
    password: string;
    role?: UserRoleType;
    base_risk_score?: number;
    status?: UserApprovalStatus;
    department?: string;
    email?: string;
    phone?: string;
    mfa_enabled?: boolean;
    request_justification?: string;
    approved_by?: string;
  }): UserRecord {
    const cleanUsername = data.username.trim();
    const { salt, hash } = hashPassword(data.password);
    const id = `usr_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const nowIso = new Date().toISOString();
    const isApproved = data.status === 'APPROVED';

    // Generate unique Base32 TOTP secret and 8 single-use recovery codes for this identity
    const individualTotpSecret = generateTotpSecret(20);
    const { hashedCodes } = generateRecoveryCodes(8);

    // Insert directly into persistent SQLite D1 table
    db.prepare(
      `INSERT INTO users (
        id, username, password_salt, password_hash, role, base_risk_score,
        status, department, email, phone, mfa_enabled, mfa_secret, mfa_backup_codes,
        created_at, approved_at, approved_by, last_totp_step
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      id,
      cleanUsername,
      salt,
      hash,
      data.role || 'Developer',
      typeof data.base_risk_score === 'number' ? data.base_risk_score : 20,
      data.status || 'APPROVED',
      data.department || 'General Engineering',
      data.email || `${cleanUsername.toLowerCase()}@corp.internal`,
      data.phone || '+1 (555) 019-8392',
      data.mfa_enabled !== undefined ? (data.mfa_enabled ? 1 : 0) : 1,
      individualTotpSecret,
      JSON.stringify(hashedCodes),
      nowIso,
      isApproved ? nowIso : null,
      isApproved ? data.approved_by || 'SYSTEM' : null,
      0
    ).run();

    return this.findById(id)!;
  }

  public createWithEnrollment(data: {
    username: string;
    password: string;
    role?: UserRoleType;
    base_risk_score?: number;
    status?: UserApprovalStatus;
    department?: string;
    email?: string;
    phone?: string;
    mfa_enabled?: boolean;
    request_justification?: string;
    approved_by?: string;
  }): {
    user: UserRecord;
    mfaEnrollment: {
      secret: string;
      provisioningUri: string;
      backupCodes: string[];
      issuer: string;
    };
  } {
    const cleanUsername = data.username.trim();
    const { salt, hash } = hashPassword(data.password);
    const id = `usr_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    const nowIso = new Date().toISOString();
    const isApproved = data.status === 'APPROVED';

    const individualTotpSecret = generateTotpSecret(20);
    const { plaintextCodes, hashedCodes } = generateRecoveryCodes(8);

    db.prepare(
      `INSERT INTO users (
        id, username, password_salt, password_hash, role, base_risk_score,
        status, department, email, phone, mfa_enabled, mfa_enrolled, mfa_secret, mfa_backup_codes,
        created_at, approved_at, approved_by, last_totp_step
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      id,
      cleanUsername,
      salt,
      hash,
      data.role || 'Developer',
      typeof data.base_risk_score === 'number' ? data.base_risk_score : 20,
      data.status || 'APPROVED',
      data.department || 'General Engineering',
      data.email || `${cleanUsername.toLowerCase()}@corp.internal`,
      data.phone || '+1 (555) 019-8392',
      data.mfa_enabled !== undefined ? (data.mfa_enabled ? 1 : 0) : 1,
      0,
      individualTotpSecret,
      JSON.stringify(hashedCodes),
      nowIso,
      isApproved ? nowIso : null,
      isApproved ? data.approved_by || 'SYSTEM' : null,
      0
    ).run();

    const user = this.findById(id)!;
    const provisioningUri = `otpauth://totp/ServerlessSecOps:${encodeURIComponent(user.username)}?secret=${individualTotpSecret}&issuer=ServerlessSecOps&algorithm=SHA1&digits=6&period=30`;
    return {
      user,
      mfaEnrollment: {
        secret: individualTotpSecret,
        provisioningUri,
        backupCodes: plaintextCodes,
        issuer: 'ServerlessSecOps'
      }
    };
  }

  public updatePassword(userId: string, newPlaintext: string): boolean {
    const user = this.findById(userId);
    if (!user) return false;
    const { salt, hash } = hashPassword(newPlaintext);
    db.prepare('UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?')
      .bind(salt, hash, user.id)
      .run();
    return true;
  }

  public update(userId: string, updates: Partial<UserRecord>): UserRecord | null {
    const user = this.findById(userId) || this.findByUsername(userId);
    if (!user) return null;

    const fields: string[] = [];
    const values: any[] = [];

    if (updates.role !== undefined) {
      fields.push('role = ?');
      values.push(updates.role);
    }
    if (typeof updates.base_risk_score === 'number') {
      fields.push('base_risk_score = ?');
      values.push(updates.base_risk_score);
    }
    if (updates.status !== undefined) {
      fields.push('status = ?');
      values.push(updates.status);
    }
    if (updates.department !== undefined) {
      fields.push('department = ?');
      values.push(updates.department);
    }
    if (updates.email !== undefined) {
      fields.push('email = ?');
      values.push(updates.email);
    }
    if (updates.auth_email !== undefined) {
      fields.push('auth_email = ?');
      values.push(updates.auth_email);
    }
    if (updates.auth_email_verified !== undefined) {
      fields.push('auth_email_verified = ?');
      values.push(updates.auth_email_verified ? 1 : 0);
    }
    if (updates.auth_email_approved !== undefined) {
      fields.push('auth_email_approved = ?');
      values.push(updates.auth_email_approved ? 1 : 0);
    }
    if (updates.auth_email_approved_at !== undefined) {
      fields.push('auth_email_approved_at = ?');
      values.push(updates.auth_email_approved_at);
    }
    if (updates.auth_email_approved_by !== undefined) {
      fields.push('auth_email_approved_by = ?');
      values.push(updates.auth_email_approved_by);
    }
    if (updates.auth_email_approval_expires_at !== undefined) {
      fields.push('auth_email_approval_expires_at = ?');
      values.push(updates.auth_email_approval_expires_at);
    }
    if (updates.auth_email_renewal_requested_at !== undefined) {
      fields.push('auth_email_renewal_requested_at = ?');
      values.push(updates.auth_email_renewal_requested_at);
    }
    if (updates.phone !== undefined) {
      fields.push('phone = ?');
      values.push(updates.phone);
    }
    if (updates.mfa_enabled !== undefined) {
      fields.push('mfa_enabled = ?');
      values.push(updates.mfa_enabled ? 1 : 0);
    }
    if (updates.mfa_enrolled !== undefined) {
      fields.push('mfa_enrolled = ?');
      values.push(updates.mfa_enrolled ? 1 : 0);
    }
    if (updates.totp_enrolled !== undefined) {
      fields.push('totp_enrolled = ?');
      values.push(updates.totp_enrolled ? 1 : 0);
    }
    if (updates.mfa_secret !== undefined) {
      fields.push('mfa_secret = ?');
      values.push(updates.mfa_secret);
    }
    if (updates.mfa_backup_codes !== undefined) {
      fields.push('mfa_backup_codes = ?');
      values.push(JSON.stringify(updates.mfa_backup_codes));
    }
    if (updates.mfa_backup_codes_expires_at !== undefined) {
      fields.push('mfa_backup_codes_expires_at = ?');
      values.push(updates.mfa_backup_codes_expires_at);
    }
    if (updates.last_totp_step !== undefined) {
      fields.push('last_totp_step = ?');
      values.push(updates.last_totp_step);
    }
    if (updates.approved_at !== undefined) {
      fields.push('approved_at = ?');
      values.push(updates.approved_at);
    }
    if (updates.approved_by !== undefined) {
      fields.push('approved_by = ?');
      values.push(updates.approved_by);
    }
    if (updates.last_login_at !== undefined) {
      fields.push('last_login_at = ?');
      values.push(updates.last_login_at);
    }

    if (fields.length > 0) {
      values.push(user.id);
      db.prepare(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`).bind(...values).run();
    }

    return this.findById(user.id);
  }

  public delete(userIdOrUsername: string): boolean {
    const user = this.findById(userIdOrUsername) || this.findByUsername(userIdOrUsername);
    if (!user) return false;
    db.prepare('DELETE FROM users WHERE id = ?').bind(user.id).run();
    return true;
  }

  public recordAdminApproval(record: {
    id: string;
    request_type: string;
    target_id: string;
    target_identifier: string;
    action: 'APPROVE' | 'REJECT';
    admin_id: string;
    admin_username: string;
    reason?: string;
    timestamp: string;
    ip_address?: string;
  }): void {
    try {
      db.prepare(
        `INSERT INTO administrative_approval_records (
          id, request_type, target_id, target_identifier, action, admin_id, admin_username, reason, timestamp, ip_address
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        record.id,
        record.request_type,
        record.target_id,
        record.target_identifier,
        record.action,
        record.admin_id,
        record.admin_username,
        record.reason || null,
        record.timestamp,
        record.ip_address || null
      ).run();
    } catch {
      // Safe fallback
    }
  }

  private mapToUserRecord(row: any): UserRecord {
    return {
      id: row.id,
      username: row.username,
      password_hash: row.password_hash,
      password_salt: row.password_salt || '',
      role: row.role as UserRoleType,
      base_risk_score: row.base_risk_score ?? 20,
      status: (row.status as UserApprovalStatus) || 'APPROVED',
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
      mfa_backup_codes: Array.isArray(row.mfa_backup_codes)
        ? row.mfa_backup_codes
        : typeof row.mfa_backup_codes === 'string'
        ? JSON.parse(row.mfa_backup_codes)
        : [],
      mfa_backup_codes_expires_at: row.mfa_backup_codes_expires_at || null,
      last_totp_step: row.last_totp_step || 0,
      created_at: row.created_at || row.createdAt || new Date().toISOString(),
      approved_at: row.approved_at || row.approvedAt,
      approved_by: row.approved_by || row.approvedBy,
      last_login_at: row.last_login_at || row.lastLoginAt,
      request_justification: row.request_justification || row.requestJustification
    };
  }
}

export const userRepository = new UserRepository();
