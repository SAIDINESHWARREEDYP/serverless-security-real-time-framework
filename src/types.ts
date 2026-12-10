export type UserApprovalStatus = 'APPROVED' | 'PENDING_APPROVAL' | 'REJECTED' | 'SUSPENDED';

export type CanonicalRole =
  | 'Super Administrator'
  | 'Security Administrator'
  | 'Security Analyst'
  | 'Developer'
  | 'Auditor'
  | 'Viewer';

export type UserRole = CanonicalRole | 'Admin' | 'Developer' | 'Guest' | string;

export interface User {
  id: string;
  username: string;
  password_hash: string;
  role: UserRole;
  base_risk_score: number;
  status?: UserApprovalStatus;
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
  deliveryState?: string;
  auth_email_renewal_requested_at?: string | null;
  emailMfaAvailable?: boolean;
  phone?: string;
  mfa_enabled?: boolean;
  mfa_enrolled?: boolean;
  totp_enrolled?: boolean;
  mfa_secret?: string;
  mfa_backup_codes?: string[];
  mfa_backup_codes_remaining?: number;
  recoveryCodesExpiresAt?: string | null;
  recoveryCodesExpired?: boolean;
  createdAt?: string;
  approvedAt?: string;
  approvedBy?: string;
  lastLoginAt?: string;
  requestJustification?: string;
}

export interface MfaPendingChallenge {
  mfaSessionId: string;
  username: string;
  user: User;
  phoneMasked: string;
  emailMasked?: string;
  authEmailMasked?: string | null;
  emailMfaAvailable?: boolean;
  emailMfaUnavailableReason?: string | null;
  authEmailApprovalExpiresAt?: string | null;
  authEmailMonthlyExpired?: boolean;
  totpAvailable?: boolean;
  totpEnrolled?: boolean;
  adminSecretConfigured?: boolean;
  providerStatus?: any;
  methods: Array<'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret'>;
  preferredMethod?: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret';
  recoveryCodesRemaining?: number;
  recoveryCodesExpiresAt?: string | null;
  emailCooldownSeconds?: number;
  enrollmentRequired?: boolean;
  demoTotpCode?: string;
  totpSecret?: string;
  serverTime?: string;
  stepSeconds?: number;
  clockOffsetSeconds?: number;
  message?: string;
  attemptsLeft?: number;
  expiresInSeconds?: number;
}

export interface AuthSession {
  user: User;
  token: string;
  loginTime: string;
  expiresInSeconds: number;
  mfaMethod?: 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret' | 'hardware_token';
  adminSessionId?: string | null;
}

export interface SecurityPolicyConfig {
  maxRiskThreshold: number; // default 75
  sequenceViolationPenalty: number; // default 40
  enforceStrictSequence: boolean; // default true
  globalLockdown?: boolean; // emergency kill-switch
  requireAdminApprovalForNewLogins?: boolean; // zero-trust onboarding gate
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

export type TelemetrySourceKind = 'LOCAL_EXPRESS_SQLITE' | 'CLOUDFLARE_WORKER' | 'SYNTHETIC_DEMO';

export interface TelemetrySourceMetadata {
  source: TelemetrySourceKind;
  verified?: boolean;
  label?: string;
  endpoint?: string;
}

export interface RealtimeTelemetrySnapshot {
  connectionStatus: 'LIVE_STREAMING' | 'POLLING_FALLBACK' | 'RECONNECTING';
  uiConnectionStatus?: 'connected' | 'syncing' | 'reconnecting';
  lastServerTime: string;
  streamEventsCount: number;
  reconnectAttempts: number;
  nextRetryDelayMs?: number | null;
  nextRetryInSeconds?: number | null;
  reconnectionIn?: number | null;
  retryDeadlineAt?: number | null;
  isOnline?: boolean;
  reconnectNow?: () => void;
  isLive: boolean;
}

export type AuditEvent = SecurityAuditLog;

export interface DailyActivityPoint {
  date: string; // YYYY-MM-DD (UTC)
  dayLabel: string; // e.g., "Nov 24"
  activeSessions: number;
  sessionsStarted: number;
  blockedRequests: number;
  allowedRequests: number;
  totalRequests: number;
}

export interface SystemOverview {
  users: User[];
  rules: FunctionRule[];
  logs: SecurityAuditLog[];
  auditEvents?: SecurityAuditLog[];
  dailyActivitySeries?: DailyActivityPoint[];
  stats: {
    totalUsers: number;
    totalRules: number;
    totalLogs: number;
    totalAuditEvents?: number;
    blockedCount: number;
    allowedCount: number;
    avgVerificationLatencyMs?: number;
  };
  policyConfig?: SecurityPolicyConfig;
}

export interface AiServiceStatus {
  configured: boolean;
  provider: string;
  model: string;
  capabilities: string[];
  message: string;
}

export interface AiDeepInspectResult {
  model: string;
  threatDetected: boolean;
  threatCategory: 'PROMPT_INJECTION' | 'CLOUD_METADATA_SSRF' | 'CREDENTIAL_EXFILTRATION' | 'MODEL_INVERSION' | 'LATERAL_MOVEMENT' | 'BENIGN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidencePct: number;
  riskScore: number;
  mitreAttackTechnique: string;
  bypassVectors: string[];
  indicators: string[];
  executiveSummary: string;
  recommendedMitigation: string;
  cloudflareWafExpression: string;
  analyzedAt: string;
}

export interface AiPolicyRecommendation {
  model: string;
  postureRating: 'HARDENED' | 'MODERATE' | 'AT_RISK' | 'CRITICAL';
  recommendedMaxRiskThreshold: number;
  recommendedSequencePenalty: number;
  recommendedStrictSequence: boolean;
  keyFindings: string[];
  suggestedMarkovRules: Array<{
    current_function: string;
    allowed_next_function: string;
    rationale: string;
  }>;
  complianceControls: string[];
  analyzedAt: string;
}

export interface AiExecutiveBriefResult {
  model: string;
  headline: string;
  defconAssessment: string;
  executiveNarrative: string;
  topAttackedFunctions: Array<{
    endpoint: string;
    threatCount: number;
    assessment: string;
  }>;
  priorityActions: string[];
  auditChainIntegrityNote: string;
  generatedAt: string;
}

export interface TerminalLogEntry {
  id: string;
  timestamp: string;
  type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric';
  text: string;
}

export interface AnomalyAlert {
  id: string;
  timestamp: string;
  type: 'CRITICAL_RISK' | 'PRIVILEGE_ESCALATION' | 'SEQUENCE_VIOLATION' | 'BRUTE_FORCE_ATTEMPT';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  username: string;
  endpoint: string;
  riskScore: number;
  message: string;
  mitigation: string;
  acknowledged: boolean;
}

export type AuditVerificationStatus =
  | 'FULL_LEDGER_VERIFIED'
  | 'VERIFIED_EPOCH_WITH_ARCHIVED_LEGACY'
  | 'LEGACY_SNAPSHOT_TAMPERED'
  | 'INTEGRITY_DISCREPANCY'
  | 'EMPTY_LEDGER';

export interface AuditLedgerEpoch {
  id: number;
  epochLabel: string;
  legacyCutoffMaxId: number;
  legacyRecordCount: number;
  legacySnapshotSha256: string;
  epochStartId: number;
  epochGenesisHash: string;
  reason: string | null;
  createdBy: string;
  createdAt: string;
  keyId: string;
  snapshotVerified: boolean;
  epochHmacVerified: boolean;
}

export interface AuditChainAnchorStatus {
  present: boolean;
  verified: boolean;
  keyId: string | null;
  previousKeyId: string | null;
  rotatedAt: string | null;
  activeKeyId: string;
  keySource: string;
  keyFingerprint: string;
  activeEpoch: AuditLedgerEpoch | null;
  genesisHash: string;
  headId: number;
  headHash: string | null;
  recordCount: number;
  updatedAt: string | null;
}

export interface AuditChainVerificationResult {
  chainIntact: boolean;
  fullLedgerVerified?: boolean;
  verifiedEpochIntact?: boolean;
  verificationStatus?: AuditVerificationStatus;
  genesisVerified?: boolean;
  trustedGenesisHash?: string;
  anchorPresent?: boolean;
  anchorVerified?: boolean;
  anchorKeyId?: string | null;
  anchorPreviousKeyId?: string | null;
  anchorRotatedAt?: string | null;
  keySource?: string;
  keyFingerprint?: string;
  legacyRecordsCount?: number;
  legacyCutoffMaxId?: number;
  legacySnapshotVerified?: boolean | null;
  verifiedEpochCount?: number;
  suggestedLegacyCutoffMaxId?: number | null;
  epochLabel?: string | null;
  activeEpoch?: AuditLedgerEpoch | null;
  totalInLedger?: number;
  totalChecked: number;
  verifiedCount: number;
  brokenLinks: Array<{ id: number; reason: string; detail?: string }>;
  headHash: string | null;
  verifiedAt: string;
}


