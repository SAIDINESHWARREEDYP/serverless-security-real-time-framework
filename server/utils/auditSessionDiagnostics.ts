import crypto from 'node:crypto';
import { db as defaultDb } from '../db.ts';
import { TRUSTED_AUDIT_GENESIS_HASH } from '../repositories/audit.repository.ts';

export interface SqliteReadable {
  prepare(sql: string): {
    bind(...params: any[]): any;
    first<T = any>(colName?: string): T | null;
    all<T = any>(): { results: T[]; success?: boolean };
  };
}

export const CANONICAL_SEEDED_USERNAMES = new Set([
  'secops_admin',
  'cloud_dev',
  'sarah_infra',
  'auditor_guest',
  'alex_contractor',
  'threat_actor'
]);

export interface LegacyAuditContinuityReport {
  analyzedAt: string;
  totalAuditRecords: number;
  minAuditId: number | null;
  currentHeadId: number | null;
  currentHeadHash: string | null;
  legacyNullHashCount: number;
  legacyNullHashIds: number[];
  legacyNullHashRange: { minId: number; maxId: number } | null;
  legacyNullSnapshotSha256: string;
  firstPostLegacyRecordId: number | null;
  firstPostLegacyPrevHashMatchesGenesis: boolean;
  transitionCreatedAtHashCount: number;
  transitionCreatedAtHashIds: number[];
  timestampMatchedHashCount: number;
  unexplainedHashMismatchIds: number[];
  chainLinkBreaks: Array<{ id: number; prevRowId: number; detail: string }>;
  continuousTailStartId: number | null;
  continuousTailCount: number;
  continuousTailReachesHead: boolean;
  anchorPresent: boolean;
  anchorHeadId: number | null;
  anchorHeadHashMatchesLedger: boolean;
  anchorRecordCountMatchesLedger: boolean;
  anchorKeyId: string | null;
  anchorPreviousKeyId: string | null;
  anchorRotatedAt: string | null;
  epochSealed: boolean;
  sealedEpochCount: number;
  suggestedLegacyCutoffMaxId: number | null;
  continuityStatus:
    | 'FULL_CONTINUOUS_TO_HEAD'
    | 'CONTINUOUS_TAIL_WITH_LEGACY_BASELINE_REQUIRED'
    | 'EMPTY_LEDGER'
    | 'TAMPERED_OR_DISCONTINUOUS';
  integrityPolicySummary: string;
}

export interface AuditedSessionFinding {
  sessionId: string;
  tableSource: 'active_sessions' | 'sessions';
  username: string;
  userId: string | null;
  role: string;
  userStatus: string;
  isTestAccount: boolean;
  mfaEnabled: boolean;
  mfaEnrolled: boolean;
  totpEnrolled: boolean;
  authEmailVerified: boolean;
  hasValidMfaEnrollment: boolean;
  revoked: boolean;
  expired: boolean;
  expiresAt: string;
  createdAt: string;
  revokedAt: string | null;
  revokedBy: string | null;
  revocationReason: string | null;
  revocationEpoch: number | null;
  hasValidRevocationTrigger: boolean;
  flags: string[];
}

export interface TestAccountSessionsAuditReport {
  analyzedAt: string;
  totalUsers: number;
  canonicalUsersCount: number;
  testAccountsCount: number;
  testAccountUsernames: string[];
  totalActiveSessionRows: number;
  totalNormalizedSessionRows: number;
  validUnrevokedActiveSessionsCount: number;
  testAccountActiveSessionsCount: number;
  testAccountNormalizedSessionsCount: number;
  testAccountSessionsMissingMfaEnrollment: AuditedSessionFinding[];
  testAccountSessionsMissingRevocationTrigger: AuditedSessionFinding[];
  allFlaggedActiveSessions: AuditedSessionFinding[];
  testAccountGovernanceSummary: Array<{
    id: string;
    username: string;
    role: string;
    status: string;
    hasValidMfaEnrollment: boolean;
    activeSessionRowsCount: number;
    unrevokedActiveSessionRowsCount: number;
    normalizedSessionRowsCount: number;
    mfaChallengesCount: number;
    passwordChangeRequestsCount: number;
    usernameChangeRequestsCount: number;
    adminApprovalsCount: number;
    auditEventsCount: number;
  }>;
}

function safeHexEqual(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  if (!/^[0-9a-f]{64}$/i.test(a) || !/^[0-9a-f]{64}$/i.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a.toLowerCase(), 'hex'), Buffer.from(b.toLowerCase(), 'hex'));
}

function sha256Payload(ts: string, row: any): string {
  const payload = `${ts}|${row.username}|${row.requested_function}|${row.calculated_risk}|${row.status}|${row.reason}|${row.prev_hash || ''}`;
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Pure read-only utility to inspect legacy NULL-hash `audit_events` rows,
 * transition-format rows, historical chain gaps, anchor state, and unbroken tail continuity
 * against the current head ID — without modifying or rewriting any historical records.
 */
export function analyzeLegacyAuditContinuity(sqliteDb: SqliteReadable = defaultDb): LegacyAuditContinuityReport {
  const rows =
    sqliteDb
      .prepare(
        `SELECT id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, event_type, integrity_hash, prev_hash
         FROM audit_events
         ORDER BY id ASC`
      )
      .all<any>().results || [];

  const analyzedAt = new Date().toISOString();
  const totalAuditRecords = rows.length;
  if (totalAuditRecords === 0) {
    return {
      analyzedAt,
      totalAuditRecords: 0,
      minAuditId: null,
      currentHeadId: null,
      currentHeadHash: null,
      legacyNullHashCount: 0,
      legacyNullHashIds: [],
      legacyNullHashRange: null,
      legacyNullSnapshotSha256: crypto.createHash('sha256').update('').digest('hex'),
      firstPostLegacyRecordId: null,
      firstPostLegacyPrevHashMatchesGenesis: false,
      transitionCreatedAtHashCount: 0,
      transitionCreatedAtHashIds: [],
      timestampMatchedHashCount: 0,
      unexplainedHashMismatchIds: [],
      chainLinkBreaks: [],
      continuousTailStartId: null,
      continuousTailCount: 0,
      continuousTailReachesHead: false,
      anchorPresent: false,
      anchorHeadId: null,
      anchorHeadHashMatchesLedger: false,
      anchorRecordCountMatchesLedger: false,
      anchorKeyId: null,
      anchorPreviousKeyId: null,
      anchorRotatedAt: null,
      epochSealed: false,
      sealedEpochCount: 0,
      suggestedLegacyCutoffMaxId: null,
      continuityStatus: 'EMPTY_LEDGER',
      integrityPolicySummary: 'Ledger is empty.'
    };
  }

  const legacyNullHashRows: any[] = [];
  const legacyNullHashIds: number[] = [];
  const transitionCreatedAtHashIds: number[] = [];
  const timestampMatchedHashIds: number[] = [];
  const unexplainedHashMismatchIds: number[] = [];
  const chainLinkBreaks: Array<{ id: number; prevRowId: number; detail: string }> = [];

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const rowId = Number(r.id);
    const hashStr = r.integrity_hash ? String(r.integrity_hash) : '';

    if (!/^[0-9a-f]{64}$/i.test(hashStr)) {
      legacyNullHashRows.push(r);
      legacyNullHashIds.push(rowId);
      continue;
    }

    const tsPrimary = String(r.timestamp || r.created_at || '');
    const tsCreatedAt = String(r.created_at || '');
    const expectedPrimary = sha256Payload(tsPrimary, r);
    const expectedCreatedAt = tsCreatedAt ? sha256Payload(tsCreatedAt, r) : '';

    if (safeHexEqual(hashStr, expectedPrimary)) {
      timestampMatchedHashIds.push(rowId);
    } else if (expectedCreatedAt && safeHexEqual(hashStr, expectedCreatedAt)) {
      transitionCreatedAtHashIds.push(rowId);
    } else {
      unexplainedHashMismatchIds.push(rowId);
    }

    if (i > 0) {
      const prevRow = rows[i - 1];
      const prevHashValid = /^[0-9a-f]{64}$/i.test(String(prevRow.integrity_hash || ''));
      if (!prevHashValid) {
        if (!safeHexEqual(String(r.prev_hash || ''), TRUSTED_AUDIT_GENESIS_HASH)) {
          chainLinkBreaks.push({
            id: rowId,
            prevRowId: Number(prevRow.id),
            detail: `First hashed record after legacy row ${prevRow.id} has non-genesis prev_hash`
          });
        }
      } else if (!safeHexEqual(String(r.prev_hash || ''), String(prevRow.integrity_hash || ''))) {
        chainLinkBreaks.push({
          id: rowId,
          prevRowId: Number(prevRow.id),
          detail: `prev_hash mismatch after preceding row id ${prevRow.id}`
        });
      }
    }
  }

  // Reproducible baseline digest over NULL-hash legacy rows (read-only tamper detection)
  const snapshotLines = legacyNullHashRows.map((r) =>
    [
      Number(r.id),
      String(r.timestamp || ''),
      String(r.created_at || ''),
      String(r.username || ''),
      String(r.requested_function || ''),
      Number(r.calculated_risk ?? 0),
      String(r.status || ''),
      String(r.reason || ''),
      String(r.integrity_hash || ''),
      String(r.prev_hash || '')
    ].join('|')
  );
  const legacyNullSnapshotSha256 = crypto.createHash('sha256').update(snapshotLines.join('\n')).digest('hex');

  const firstPostLegacy = rows.find((r) => /^[0-9a-f]{64}$/i.test(String(r.integrity_hash || '')));
  const firstPostLegacyRecordId = firstPostLegacy ? Number(firstPostLegacy.id) : null;
  const firstPostLegacyPrevHashMatchesGenesis = Boolean(
    firstPostLegacy && safeHexEqual(String(firstPostLegacy.prev_hash || ''), TRUSTED_AUDIT_GENESIS_HASH)
  );

  // Measure continuous uninterrupted cryptographic tail ending at current head ID
  let continuousTailCount = 0;
  let continuousTailStartId: number | null = null;
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i];
    const hashStr = r.integrity_hash ? String(r.integrity_hash) : '';
    if (!/^[0-9a-f]{64}$/i.test(hashStr)) break;
    const expectedPrimary = sha256Payload(String(r.timestamp || r.created_at || ''), r);
    const expectedCreatedAt = r.created_at ? sha256Payload(String(r.created_at), r) : '';
    if (!safeHexEqual(hashStr, expectedPrimary) && !(expectedCreatedAt && safeHexEqual(hashStr, expectedCreatedAt))) {
      break;
    }

    continuousTailCount += 1;
    continuousTailStartId = Number(r.id);

    if (i > 0) {
      const prevRow = rows[i - 1];
      if (!/^[0-9a-f]{64}$/i.test(String(prevRow.integrity_hash || ''))) {
        break;
      }
      if (!safeHexEqual(String(r.prev_hash || ''), String(prevRow.integrity_hash || ''))) {
        break;
      }
    }
  }

  const headRow = rows[rows.length - 1];
  const currentHeadId = Number(headRow.id);
  const currentHeadHash = headRow.integrity_hash ? String(headRow.integrity_hash) : null;

  let anchorRow: any = null;
  let sealedEpochCount = 0;
  try {
    anchorRow = sqliteDb.prepare('SELECT * FROM audit_chain_anchor WHERE id = 1').first<any>();
  } catch {
    anchorRow = null;
  }
  try {
    const epochCntRow = sqliteDb.prepare('SELECT COUNT(*) as c FROM audit_ledger_epochs').first<{ c: number }>();
    sealedEpochCount = Number(epochCntRow?.c ?? 0);
  } catch {
    sealedEpochCount = 0;
  }

  const anchorPresent = Boolean(anchorRow);
  const anchorHeadId = anchorRow ? Number(anchorRow.head_id) : null;
  const anchorHeadHashMatchesLedger = Boolean(
    anchorRow && currentHeadHash && anchorHeadId === currentHeadId && safeHexEqual(String(anchorRow.head_hash), currentHeadHash)
  );
  const anchorRecordCountMatchesLedger = Boolean(anchorRow && Number(anchorRow.record_count) === totalAuditRecords);

  const continuousTailReachesHead = Boolean(
    continuousTailCount > 0 && currentHeadHash && anchorHeadHashMatchesLedger
  );

  // Suggest sealing right before continuous tail start if legacy discrepancies exist above it
  const suggestedLegacyCutoffMaxId =
    continuousTailStartId !== null && continuousTailStartId > Number(rows[0].id)
      ? Number(rows[rows.length - continuousTailCount - 1].id)
      : null;

  let continuityStatus: LegacyAuditContinuityReport['continuityStatus'] = 'TAMPERED_OR_DISCONTINUOUS';
  if (
    legacyNullHashCountCheck(legacyNullHashIds.length) &&
    transitionCreatedAtHashIds.length === 0 &&
    unexplainedHashMismatchIds.length === 0 &&
    chainLinkBreaks.length === 0 &&
    continuousTailReachesHead
  ) {
    continuityStatus = 'FULL_CONTINUOUS_TO_HEAD';
  } else if (
    unexplainedHashMismatchIds.length === 0 &&
    continuousTailCount > 0 &&
    anchorHeadHashMatchesLedger &&
    anchorRecordCountMatchesLedger
  ) {
    continuityStatus = 'CONTINUOUS_TAIL_WITH_LEGACY_BASELINE_REQUIRED';
  }

  const integrityPolicySummary =
    legacyNullHashIds.length > 0 || chainLinkBreaks.length > 0 || transitionCreatedAtHashIds.length > 0
      ? `Append-only non-destructive baseline policy: ${legacyNullHashIds.length} pre-chain NULL-hash rows` +
        (legacyNullHashIds.length > 0 ? ` (id ${legacyNullHashIds[0]}..${legacyNullHashIds[legacyNullHashIds.length - 1]})` : '') +
        `, ${transitionCreatedAtHashIds.length} legacy created_at-formatted rows, and ${chainLinkBreaks.length} historical cleanup gaps must NOT be retroactively modified or deleted. ` +
        `Unbroken SHA-256 tail covers ${continuousTailCount} records (id ${continuousTailStartId}..${currentHeadId}).`
      : `Full ledger verified continuously from genesis to current head id ${currentHeadId}.`;

  return {
    analyzedAt,
    totalAuditRecords,
    minAuditId: Number(rows[0].id),
    currentHeadId,
    currentHeadHash,
    legacyNullHashCount: legacyNullHashIds.length,
    legacyNullHashIds,
    legacyNullHashRange:
      legacyNullHashIds.length > 0
        ? { minId: legacyNullHashIds[0], maxId: legacyNullHashIds[legacyNullHashIds.length - 1] }
        : null,
    legacyNullSnapshotSha256,
    firstPostLegacyRecordId,
    firstPostLegacyPrevHashMatchesGenesis,
    transitionCreatedAtHashCount: transitionCreatedAtHashIds.length,
    transitionCreatedAtHashIds,
    timestampMatchedHashCount: timestampMatchedHashIds.length,
    unexplainedHashMismatchIds,
    chainLinkBreaks,
    continuousTailStartId,
    continuousTailCount,
    continuousTailReachesHead,
    anchorPresent,
    anchorHeadId,
    anchorHeadHashMatchesLedger,
    anchorRecordCountMatchesLedger,
    anchorKeyId: anchorRow?.key_id || null,
    anchorPreviousKeyId: anchorRow?.previous_key_id || null,
    anchorRotatedAt: anchorRow?.rotated_at || null,
    epochSealed: sealedEpochCount > 0,
    sealedEpochCount,
    suggestedLegacyCutoffMaxId,
    continuityStatus,
    integrityPolicySummary
  };
}

function legacyNullHashCountCheck(count: number): boolean {
  return count === 0;
}

/**
 * Pure read-only diagnostic auditing all `active_sessions` (and normalized `sessions`)
 * to identify every session belonging to non-canonical/test accounts and flag records
 * lacking valid MFA enrollment or lacking proper session revocation triggers.
 */
export function auditTestAccountSessions(
  sqliteDb: SqliteReadable = defaultDb,
  nowMs: number = Date.now()
): TestAccountSessionsAuditReport {
  const users = sqliteDb.prepare('SELECT * FROM users ORDER BY username ASC').all<any>().results || [];
  const activeSessions = sqliteDb.prepare('SELECT * FROM active_sessions ORDER BY created_at ASC').all<any>().results || [];
  const normalizedSessions = sqliteDb.prepare('SELECT * FROM sessions ORDER BY created_at ASC').all<any>().results || [];

  const safeCountMap = (sql: string, keyCol: string): Map<string, number> => {
    const out = new Map<string, number>();
    try {
      const rows = sqliteDb.prepare(sql).all<any>().results || [];
      for (const r of rows) {
        out.set(String(r[keyCol] || '').toLowerCase(), Number(r.c ?? 0));
      }
    } catch {
      // ignore optional table differences
    }
    return out;
  };

  const mfaByUser = safeCountMap('SELECT user_id AS k, COUNT(*) as c FROM mfa_challenges GROUP BY user_id', 'k');
  const pwReqByUser = safeCountMap('SELECT LOWER(username) AS k, COUNT(*) as c FROM password_change_requests GROUP BY LOWER(username)', 'k');
  const unReqByUser = safeCountMap('SELECT LOWER(current_username) AS k, COUNT(*) as c FROM username_change_requests GROUP BY LOWER(current_username)', 'k');
  const approvalsByUser = safeCountMap('SELECT LOWER(target_identifier) AS k, COUNT(*) as c FROM administrative_approval_records GROUP BY LOWER(target_identifier)', 'k');
  const auditByUser = safeCountMap('SELECT LOWER(username) AS k, COUNT(*) as c FROM audit_events GROUP BY LOWER(username)', 'k');

  const userByUsername = new Map<string, any>();
  const userById = new Map<string, any>();
  for (const u of users) {
    userByUsername.set(String(u.username || '').toLowerCase(), u);
    userById.set(String(u.id || '').toLowerCase(), u);
  }

  const canonicalUsers = users.filter((u) => CANONICAL_SEEDED_USERNAMES.has(String(u.username || '').toLowerCase()));
  const testUsers = users.filter((u) => !CANONICAL_SEEDED_USERNAMES.has(String(u.username || '').toLowerCase()));

  const hasValidMfa = (u: any | undefined): boolean => {
    if (!u) return false;
    return Boolean(Number(u.mfa_enrolled) === 1 || Number(u.totp_enrolled) === 1 || Number(u.auth_email_verified) === 1);
  };

  const allFlaggedActiveSessions: AuditedSessionFinding[] = [];
  const testAccountSessionsMissingMfaEnrollment: AuditedSessionFinding[] = [];
  const testAccountSessionsMissingRevocationTrigger: AuditedSessionFinding[] = [];
  let validUnrevokedActiveSessionsCount = 0;
  let testAccountActiveSessionsCount = 0;

  for (const s of activeSessions) {
    const uname = String(s.username || '');
    const u = userByUsername.get(uname.toLowerCase());
    const isTestAccount = !CANONICAL_SEEDED_USERNAMES.has(uname.toLowerCase());
    if (isTestAccount) testAccountActiveSessionsCount += 1;

    const validMfa = hasValidMfa(u);
    const revoked = Number(s.revoked) === 1;
    const expMs = Date.parse(String(s.expires_at || ''));
    const expired = !Number.isFinite(expMs) || expMs <= nowMs;
    if (!revoked && !expired) validUnrevokedActiveSessionsCount += 1;

    const hasValidRevocationTrigger =
      revoked && Boolean(s.revoked_at) && Boolean(s.revocation_reason) && Boolean(s.revoked_by);

    const flags: string[] = [];
    if (isTestAccount) flags.push('TEST_ACCOUNT_SESSION');
    if (!validMfa) flags.push('MISSING_VALID_MFA_ENROLLMENT');
    if (!revoked) flags.push(expired ? 'EXPIRED_WITHOUT_REVOCATION_TRIGGER' : 'UNREVOKED_ACTIVE_SESSION');
    else if (!hasValidRevocationTrigger) flags.push('REVOKED_MISSING_AUDIT_METADATA');

    const finding: AuditedSessionFinding = {
      sessionId: String(s.id),
      tableSource: 'active_sessions',
      username: uname,
      userId: u?.id || null,
      role: String(s.role || u?.role || 'unknown'),
      userStatus: String(u?.status || 'UNKNOWN'),
      isTestAccount,
      mfaEnabled: Boolean(Number(u?.mfa_enabled) === 1),
      mfaEnrolled: Boolean(Number(u?.mfa_enrolled) === 1),
      totpEnrolled: Boolean(Number(u?.totp_enrolled) === 1),
      authEmailVerified: Boolean(Number(u?.auth_email_verified) === 1),
      hasValidMfaEnrollment: validMfa,
      revoked,
      expired,
      expiresAt: String(s.expires_at || ''),
      createdAt: String(s.created_at || ''),
      revokedAt: s.revoked_at || null,
      revokedBy: s.revoked_by || null,
      revocationReason: s.revocation_reason || null,
      revocationEpoch: s.revocation_epoch !== undefined && s.revocation_epoch !== null ? Number(s.revocation_epoch) : null,
      hasValidRevocationTrigger,
      flags
    };

    if (flags.length > 0) {
      allFlaggedActiveSessions.push(finding);
    }
    if (isTestAccount && !validMfa) {
      testAccountSessionsMissingMfaEnrollment.push(finding);
    }
    if (isTestAccount && !hasValidRevocationTrigger) {
      testAccountSessionsMissingRevocationTrigger.push(finding);
    }
  }

  let testAccountNormalizedSessionsCount = 0;
  for (const ns of normalizedSessions) {
    const u = userById.get(String(ns.user_id || '').toLowerCase()) || userByUsername.get(String(ns.user_id || '').toLowerCase());
    if (u && !CANONICAL_SEEDED_USERNAMES.has(String(u.username || '').toLowerCase())) {
      testAccountNormalizedSessionsCount += 1;
    }
  }

  const testAccountGovernanceSummary = testUsers.map((u) => {
    const unameLower = String(u.username || '').toLowerCase();
    const uidLower = String(u.id || '').toLowerCase();
    const uActiveRows = activeSessions.filter((s) => String(s.username || '').toLowerCase() === unameLower);
    const uUnrevokedRows = uActiveRows.filter((s) => Number(s.revoked) !== 1);
    const uNormRows = normalizedSessions.filter(
      (s) => String(s.user_id || '').toLowerCase() === uidLower || String(s.user_id || '').toLowerCase() === unameLower
    );
    return {
      id: String(u.id),
      username: String(u.username),
      role: String(u.role),
      status: String(u.status),
      hasValidMfaEnrollment: hasValidMfa(u),
      activeSessionRowsCount: uActiveRows.length,
      unrevokedActiveSessionRowsCount: uUnrevokedRows.length,
      normalizedSessionRowsCount: uNormRows.length,
      mfaChallengesCount: mfaByUser.get(uidLower) || 0,
      passwordChangeRequestsCount: pwReqByUser.get(unameLower) || 0,
      usernameChangeRequestsCount: unReqByUser.get(unameLower) || 0,
      adminApprovalsCount: approvalsByUser.get(unameLower) || 0,
      auditEventsCount: auditByUser.get(unameLower) || 0
    };
  });

  return {
    analyzedAt: new Date(nowMs).toISOString(),
    totalUsers: users.length,
    canonicalUsersCount: canonicalUsers.length,
    testAccountsCount: testUsers.length,
    testAccountUsernames: testUsers.map((u) => String(u.username)),
    totalActiveSessionRows: activeSessions.length,
    totalNormalizedSessionRows: normalizedSessions.length,
    validUnrevokedActiveSessionsCount,
    testAccountActiveSessionsCount,
    testAccountNormalizedSessionsCount,
    testAccountSessionsMissingMfaEnrollment,
    testAccountSessionsMissingRevocationTrigger,
    allFlaggedActiveSessions,
    testAccountGovernanceSummary
  };
}
