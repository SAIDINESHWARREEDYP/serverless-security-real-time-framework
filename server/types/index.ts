/**
 * Centralized Backend Types & Domain Models
 */

export type CanonicalUserRole =
  | 'Super Administrator'
  | 'Security Administrator'
  | 'Security Analyst'
  | 'Developer'
  | 'Auditor'
  | 'Viewer';

export type UserRoleType = CanonicalUserRole | 'Admin' | 'Developer' | 'Guest' | 'Administrator';
export type UserApprovalStatus = 'APPROVED' | 'PENDING_APPROVAL' | 'REJECTED' | 'SUSPENDED';

export interface UserRecord {
  id: string;
  username: string;
  password_hash: string;
  password_salt: string;
  role: UserRoleType;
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
  mfa_enabled: boolean;
  mfa_enrolled?: boolean;
  totp_enrolled?: boolean;
  mfa_secret?: string; // Stored securely, never returned in API responses
  mfa_backup_codes?: string[]; // Hashed or securely kept
  mfa_backup_codes_expires_at?: string | null;
  last_totp_step?: number;
  created_at: string;
  approved_at?: string;
  approved_by?: string;
  last_login_at?: string;
  request_justification?: string;
}

export interface SanitizedUser {
  id: string;
  username: string;
  role: UserRoleType;
  base_risk_score: number;
  status: UserApprovalStatus;
  department?: string;
  email?: string;
  auth_email?: string | null;
  authEmailMasked?: string | null;
  auth_email_verified?: boolean;
  auth_email_approved?: boolean;
  auth_email_approved_at?: string | null;
  auth_email_approved_by?: string | null;
  auth_email_approval_expires_at?: string | null;
  authEmailApprovalExpiresAt?: string | null;
  authEmailMonthlyExpired?: boolean;
  authEmailDaysRemaining?: number | null;
  authEmailExpiryWarning?: boolean;
  auth_email_renewal_requested_at?: string | null;
  emailMfaAvailable?: boolean;
  phone?: string;
  mfa_enabled: boolean;
  mfa_enrolled?: boolean;
  totp_enrolled?: boolean;
  totpAvailable?: boolean;
  mfa_backup_codes_remaining?: number;
  recoveryCodesExpiresAt?: string | null;
  recoveryCodesExpired?: boolean;
  created_at: string;
  approved_at?: string;
  approved_by?: string;
  last_login_at?: string;
  request_justification?: string;
}

export interface SessionRecord {
  id: string;
  user_id: string;
  username: string;
  role: UserRoleType;
  session_token: string;
  status: 'active' | 'revoked' | 'expired';
  revocation_epoch?: number;
  ip_address?: string;
  user_agent?: string;
  created_at: string;
  expires_at: string;
  revoked_at?: string;
  revoked_by?: string;
  revocation_reason?: string;
}

export interface JwtClaims {
  sub: string; // user id
  username: string;
  role: UserRoleType;
  jti: string; // unique session/token id
  iss: string;
  aud: string;
  iat: number;
  nbf: number;
  exp: number;
}

export interface MfaChallengeSession {
  id: string;
  userId: string;
  username: string;
  role: UserRoleType;
  attemptsLeft: number;
  expiresAt: number;
  phoneMasked: string;
  emailMasked: string;
  totpSecret: string;
}

export interface ApiResponse<T = any> {
  success: boolean;
  data?: T;
  message?: string;
  meta?: {
    traceId?: string;
    latencyMs?: number;
    timestamp?: string;
  };
}

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance: string;
  errorCode: string;
  traceId?: string;
}
