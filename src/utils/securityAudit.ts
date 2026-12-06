/**
 * Portable Read-Only Security & Audit Integrity Diagnostics
 * Works across Node.js (Express + SQLite) and Cloudflare Workers (D1 + Web Crypto).
 * Strictly read-only: NEVER mutates, backfills, or deletes historical audit or session rows.
 */

export const GENESIS_AUDIT_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
export const DEFAULT_REFERENCE_ANCHOR_HEAD_ID = 5243;

export const CANONICAL_SEEDED_ACCOUNT_USERNAMES = new Set([
  'secops_admin',
  'cloud_dev',
  'sarah_infra',
  'auditor_guest',
  'alex_contractor',
  'threat_actor'
]);

export interface SecurityAuditDbReadable {
  prepare(sql: string): {
    bind(...params: any[]): any;
    first<T = any>(colName?: string): Promise<T | null> | T | null;
    all<T = any>(): Promise<{ results: T[]; success?: boolean }> | { results: T[]; success?: boolean };
  };
}

export interface ProspectiveLegacyHashRecord {
  id: number;
  timestampUsed: string;
  username: string;
  requestedFunction: string;
  prospectivePrevHash: string;
  prospectiveIntegrityHash: string;
  storedIntegrityHash: string | null;
  storedPrevHash: string | null;
}

export interface AuditChainGapOrBreak {
  type:
    | 'LEGACY_NULL_HASH_PREFIX'
    | 'LEGACY_TO_CURRENT_GENESIS_RESET'
    | 'TRANSITION_CREATED_AT_FORMAT'
    | 'HISTORICAL_CLEANUP_GAP'
    | 'UNEXPLAINED_HASH_MISMATCH'
    | 'ANCHOR_HEAD_DRIFT';
  startId: number;
  endId: number;
  recordCount: number;
  detail: string;
}

export interface LegacyAuditIntegrityReport {
  analyzedAt: string;
  readOnly: true;
  totalAuditRecords: number;
  minAuditId: number | null;
  currentHeadId: number | null;
  targetAnchorHeadId: number;
  targetAnchorRecordPresent: boolean;
  targetAnchorHeadHash: string | null;
  anchorTableHeadId: number | null;
  anchorTableHeadHash: string | null;
  anchorTableRecordCount: number | null;
  anchorMatchesCurrentHead: boolean;
  legacyNullHashCount: number;
  legacyNullHashIds: number[];
  prospectiveLegacyHashes: ProspectiveLegacyHashRecord[];
  prospectiveTailHashAtLastNull: string | null;
  firstHashedRecordId: number | null;
  firstHashedPrevHash: string | null;
  continuityBridgeFromProspectiveToHashed: boolean;
  firstHashedAnchorsToGenesis: boolean;
  transitionCreatedAtHashCount: number;
  transitionCreatedAtHashIds: number[];
  unexplainedMismatchIds: number[];
  continuousTailStartId: number | null;
  continuousTailCount: number;
  continuousTailReachesTargetAnchor: boolean;
  continuousTailReachesCurrentHead: boolean;
  epochSealed: boolean;
  sealedEpochCount: number;
  gapsAndChainBreaks: AuditChainGapOrBreak[];
  overallStatus:
    | 'CONTINUOUS_FULL_CHAIN'
    | 'CONTINUOUS_TAIL_TO_ANCHOR_WITH_LEGACY_BASELINE_NEEDED'
    | 'DISCONTINUITY_OR_TAMPER_DETECTED'
    | 'EMPTY_LEDGER';
  policyRecommendation: string;
}

export interface CategorizedSessionDiagnostic {
  sessionId: string;
  username: string;
  userId: string | null;
  accountType: 'CANONICAL_SEEDED' | 'TEST_CREATED';
  role: string;
  userStatus: string;
  mfaEnabled: boolean;
  mfaEnrolled: boolean;
  totpEnrolled: boolean;
  authEmailVerified: boolean;
  hasValidMfaEnrollment: boolean;
  revoked: boolean;
  expired: boolean;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  revokedBy: string | null;
  revocationReason: string | null;
  hasValidRevocationCleanup: boolean;
  securityFlags: string[];
}

export interface AccountTypeSessionSummary {
  accountCount: number;
  totalActiveSessionRows: number;
  unrevokedSessionRows: number;
  expiredUnrevokedSessionRows: number;
  lackingMfaEnrollmentSessions: number;
  missingRevocationCleanupSessions: number;
  sessions: CategorizedSessionDiagnostic[];
}

export interface TestSessionSecurityReport {
  analyzedAt: string;
  readOnly: true;
  totalUsersScanned: number;
  canonicalSeededAccountsCount: number;
  testCreatedAccountsCount: number;
  totalActiveSessionsScanned: number;
  categorizedByAccountType: {
    canonicalSeeded: AccountTypeSessionSummary;
    testCreated: AccountTypeSessionSummary;
  };
  testAccountsWithoutMfaEnrollment: Array<{
    id: string;
    username: string;
    role: string;
    status: string;
    activeSessionCount: number;
  }>;
  flaggedTestSessionsLackingMfa: CategorizedSessionDiagnostic[];
  flaggedTestSessionsMissingRevocationCleanup: CategorizedSessionDiagnostic[];
  allFlaggedTestAccountSessions: CategorizedSessionDiagnostic[];
}

async function sha256HexWeb(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function constantTimeHexEqual(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normA) || !/^[0-9a-f]{64}$/.test(normB)) return false;
  let diff = 0;
  for (let i = 0; i < 64; i++) {
    diff |= normA.charCodeAt(i) ^ normB.charCodeAt(i);
  }
  return diff === 0;
}

function buildAuditPayload(ts: string, row: any, prevHash: string): string {
  return `${ts}|${row.username ?? ''}|${row.requested_function ?? ''}|${row.calculated_risk ?? 0}|${row.status ?? ''}|${row.reason ?? ''}|${prevHash}`;
}

/**
 * Iterates through legacy audit_events records with NULL integrity_hash,
 * computes prospective SHA-256 hashes chained from genesis (read-only),
 * checks continuity against the anchor head ID (default reference 5243 or active anchor),
 * and reports all discovered gaps or chain breaks.
 */
export async function analyzeLegacyAuditIntegrity(
  db: SecurityAuditDbReadable,
  options: { targetAnchorHeadId?: number } = {}
): Promise<LegacyAuditIntegrityReport> {
  const analyzedAt = new Date().toISOString();
  const res = await Promise.resolve(
    db
      .prepare(
        `SELECT id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, event_type, integrity_hash, prev_hash
         FROM audit_events
         ORDER BY id ASC`
      )
      .all<any>()
  );
  const rows = res?.results || [];

  let anchorRow: any = null;
  let sealedEpochCount = 0;
  try {
    anchorRow = await Promise.resolve(db.prepare('SELECT * FROM audit_chain_anchor WHERE id = 1').first<any>());
  } catch {
    anchorRow = null;
  }
  try {
    const epochRow = await Promise.resolve(
      db.prepare('SELECT COUNT(*) as c FROM audit_ledger_epochs').first<{ c: number }>()
    );
    sealedEpochCount = Number(epochRow?.c ?? 0);
  } catch {
    sealedEpochCount = 0;
  }

  const targetAnchorHeadId = options.targetAnchorHeadId ?? DEFAULT_REFERENCE_ANCHOR_HEAD_ID;
  const anchorTableHeadId = anchorRow ? Number(anchorRow.head_id) : null;
  const anchorTableHeadHash = anchorRow?.head_hash ? String(anchorRow.head_hash) : null;
  const anchorTableRecordCount = anchorRow?.record_count !== undefined ? Number(anchorRow.record_count) : null;

  if (rows.length === 0) {
    return {
      analyzedAt,
      readOnly: true,
      totalAuditRecords: 0,
      minAuditId: null,
      currentHeadId: null,
      targetAnchorHeadId,
      targetAnchorRecordPresent: false,
      targetAnchorHeadHash: null,
      anchorTableHeadId,
      anchorTableHeadHash,
      anchorTableRecordCount,
      anchorMatchesCurrentHead: false,
      legacyNullHashCount: 0,
      legacyNullHashIds: [],
      prospectiveLegacyHashes: [],
      prospectiveTailHashAtLastNull: null,
      firstHashedRecordId: null,
      firstHashedPrevHash: null,
      continuityBridgeFromProspectiveToHashed: false,
      firstHashedAnchorsToGenesis: false,
      transitionCreatedAtHashCount: 0,
      transitionCreatedAtHashIds: [],
      unexplainedMismatchIds: [],
      continuousTailStartId: null,
      continuousTailCount: 0,
      continuousTailReachesTargetAnchor: false,
      continuousTailReachesCurrentHead: false,
      epochSealed: sealedEpochCount > 0,
      sealedEpochCount,
      gapsAndChainBreaks: [],
      overallStatus: 'EMPTY_LEDGER',
      policyRecommendation: 'Ledger has no records to audit.'
    };
  }

  const legacyNullRows: any[] = [];
  const legacyNullHashIds: number[] = [];
  const transitionCreatedAtHashIds: number[] = [];
  const unexplainedMismatchIds: number[] = [];
  const gapsAndChainBreaks: AuditChainGapOrBreak[] = [];

  // 1. Identify NULL-hash legacy rows and compute their prospective SHA-256 chain
  const prospectiveLegacyHashes: ProspectiveLegacyHashRecord[] = [];
  let prospectivePrevHash = GENESIS_AUDIT_HASH;

  for (const r of rows) {
    const rowId = Number(r.id);
    const storedHash = r.integrity_hash ? String(r.integrity_hash) : '';
    if (!/^[0-9a-f]{64}$/i.test(storedHash)) {
      legacyNullRows.push(r);
      legacyNullHashIds.push(rowId);
      const ts = String(r.timestamp || r.created_at || '');
      const prospectiveHash = await sha256HexWeb(buildAuditPayload(ts, r, prospectivePrevHash));
      prospectiveLegacyHashes.push({
        id: rowId,
        timestampUsed: ts,
        username: String(r.username || ''),
        requestedFunction: String(r.requested_function || ''),
        prospectivePrevHash,
        prospectiveIntegrityHash: prospectiveHash,
        storedIntegrityHash: r.integrity_hash ? String(r.integrity_hash) : null,
        storedPrevHash: r.prev_hash ? String(r.prev_hash) : null
      });
      prospectivePrevHash = prospectiveHash;
    }
  }

  const prospectiveTailHashAtLastNull =
    prospectiveLegacyHashes.length > 0
      ? prospectiveLegacyHashes[prospectiveLegacyHashes.length - 1].prospectiveIntegrityHash
      : null;

  if (legacyNullHashIds.length > 0) {
    gapsAndChainBreaks.push({
      type: 'LEGACY_NULL_HASH_PREFIX',
      startId: legacyNullHashIds[0],
      endId: legacyNullHashIds[legacyNullHashIds.length - 1],
      recordCount: legacyNullHashIds.length,
      detail: `${legacyNullHashIds.length} pre-hash-chain records (id ${legacyNullHashIds[0]}..${legacyNullHashIds[legacyNullHashIds.length - 1]}) carry NULL integrity_hash; prospective SHA-256 chain computed read-only without mutating evidence.`
    });
  }

  // 2. Verify hashed rows, format transitions, and prev_hash links across entire ledger
  const firstHashedRow = rows.find((r) => /^[0-9a-f]{64}$/i.test(String(r.integrity_hash || '')));
  const firstHashedRecordId = firstHashedRow ? Number(firstHashedRow.id) : null;
  const firstHashedPrevHash = firstHashedRow?.prev_hash ? String(firstHashedRow.prev_hash) : null;
  const firstHashedAnchorsToGenesis = Boolean(
    firstHashedPrevHash && constantTimeHexEqual(firstHashedPrevHash, GENESIS_AUDIT_HASH)
  );
  const continuityBridgeFromProspectiveToHashed = Boolean(
    firstHashedPrevHash &&
      prospectiveTailHashAtLastNull &&
      constantTimeHexEqual(firstHashedPrevHash, prospectiveTailHashAtLastNull)
  );

  if (prospectiveTailHashAtLastNull && firstHashedRow && !continuityBridgeFromProspectiveToHashed) {
    gapsAndChainBreaks.push({
      type: 'LEGACY_TO_CURRENT_GENESIS_RESET',
      startId: legacyNullHashIds[legacyNullHashIds.length - 1],
      endId: Number(firstHashedRow.id),
      recordCount: 1,
      detail: firstHashedAnchorsToGenesis
        ? `Record id ${firstHashedRow.id} started a fresh genesis prev_hash (000...000) instead of linking to prospective legacy hash ${prospectiveTailHashAtLastNull.slice(0, 12)}... from id ${legacyNullHashIds[legacyNullHashIds.length - 1]}.`
        : `Record id ${firstHashedRow.id} prev_hash does not match prospective legacy hash or genesis.`
    });
  }

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const rowId = Number(r.id);
    const hashStr = r.integrity_hash ? String(r.integrity_hash) : '';
    if (!/^[0-9a-f]{64}$/i.test(hashStr)) continue;

    const tsPrimary = String(r.timestamp || r.created_at || '');
    const tsCreatedAt = String(r.created_at || '');
    const expectedPrimary = await sha256HexWeb(buildAuditPayload(tsPrimary, r, String(r.prev_hash || '')));
    const expectedCreatedAt = tsCreatedAt
      ? await sha256HexWeb(buildAuditPayload(tsCreatedAt, r, String(r.prev_hash || '')))
      : '';

    if (constantTimeHexEqual(hashStr, expectedPrimary)) {
      // Valid standard hash
    } else if (expectedCreatedAt && constantTimeHexEqual(hashStr, expectedCreatedAt)) {
      transitionCreatedAtHashIds.push(rowId);
    } else {
      unexplainedMismatchIds.push(rowId);
    }

    if (i > 0) {
      const prevRow = rows[i - 1];
      const prevHashValid = /^[0-9a-f]{64}$/i.test(String(prevRow.integrity_hash || ''));
      if (prevHashValid && !constantTimeHexEqual(String(r.prev_hash || ''), String(prevRow.integrity_hash || ''))) {
        gapsAndChainBreaks.push({
          type: 'HISTORICAL_CLEANUP_GAP',
          startId: Number(prevRow.id),
          endId: rowId,
          recordCount: 1,
          detail: `Chain link break between stored id ${prevRow.id} and id ${rowId} (prev_hash=${String(r.prev_hash || '').slice(0, 12)}... != prev.integrity_hash=${String(prevRow.integrity_hash || '').slice(0, 12)}...).`
        });
      }
    }
  }

  if (transitionCreatedAtHashIds.length > 0) {
    gapsAndChainBreaks.push({
      type: 'TRANSITION_CREATED_AT_FORMAT',
      startId: transitionCreatedAtHashIds[0],
      endId: transitionCreatedAtHashIds[transitionCreatedAtHashIds.length - 1],
      recordCount: transitionCreatedAtHashIds.length,
      detail: `${transitionCreatedAtHashIds.length} early transition rows (id ${transitionCreatedAtHashIds[0]}..${transitionCreatedAtHashIds[transitionCreatedAtHashIds.length - 1]}) hashed using created_at format prior to standard timestamp canonicalization.`
    });
  }

  if (unexplainedMismatchIds.length > 0) {
    gapsAndChainBreaks.push({
      type: 'UNEXPLAINED_HASH_MISMATCH',
      startId: unexplainedMismatchIds[0],
      endId: unexplainedMismatchIds[unexplainedMismatchIds.length - 1],
      recordCount: unexplainedMismatchIds.length,
      detail: `Unexplained integrity_hash mismatches detected at record IDs: ${unexplainedMismatchIds.join(', ')}.`
    });
  }

  // 3. Verify unbroken continuous tail back from current head ID and check target Anchor head ID (e.g. 5243)
  let continuousTailCount = 0;
  let continuousTailStartId: number | null = null;
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i];
    const hashStr = r.integrity_hash ? String(r.integrity_hash) : '';
    if (!/^[0-9a-f]{64}$/i.test(hashStr)) break;

    const tsPrimary = String(r.timestamp || r.created_at || '');
    const tsCreatedAt = String(r.created_at || '');
    const expectedPrimary = await sha256HexWeb(buildAuditPayload(tsPrimary, r, String(r.prev_hash || '')));
    const expectedCreatedAt = tsCreatedAt
      ? await sha256HexWeb(buildAuditPayload(tsCreatedAt, r, String(r.prev_hash || '')))
      : '';
    if (!constantTimeHexEqual(hashStr, expectedPrimary) && !(expectedCreatedAt && constantTimeHexEqual(hashStr, expectedCreatedAt))) {
      break;
    }

    continuousTailCount += 1;
    continuousTailStartId = Number(r.id);

    if (i > 0) {
      const prevRow = rows[i - 1];
      if (!/^[0-9a-f]{64}$/i.test(String(prevRow.integrity_hash || ''))) break;
      if (!constantTimeHexEqual(String(r.prev_hash || ''), String(prevRow.integrity_hash || ''))) break;
    }
  }

  const headRow = rows[rows.length - 1];
  const currentHeadId = Number(headRow.id);
  const currentHeadHash = headRow.integrity_hash ? String(headRow.integrity_hash) : null;

  const targetAnchorRow = rows.find((r) => Number(r.id) === targetAnchorHeadId) || null;
  const targetAnchorRecordPresent = Boolean(targetAnchorRow);
  const targetAnchorHeadHash = targetAnchorRow?.integrity_hash ? String(targetAnchorRow.integrity_hash) : null;

  const anchorMatchesCurrentHead = Boolean(
    anchorRow &&
      currentHeadHash &&
      anchorTableHeadId === currentHeadId &&
      anchorTableHeadHash &&
      constantTimeHexEqual(anchorTableHeadHash, currentHeadHash) &&
      anchorTableRecordCount === rows.length
  );

  if (anchorRow && !anchorMatchesCurrentHead) {
    gapsAndChainBreaks.push({
      type: 'ANCHOR_HEAD_DRIFT',
      startId: anchorTableHeadId ?? currentHeadId,
      endId: currentHeadId,
      recordCount: 1,
      detail: `Anchor table (head_id=${anchorTableHeadId}, count=${anchorTableRecordCount}) differs from ledger tail (head_id=${currentHeadId}, count=${rows.length}).`
    });
  }

  const continuousTailReachesCurrentHead = Boolean(continuousTailCount > 0 && currentHeadHash);
  const continuousTailReachesTargetAnchor = Boolean(
    targetAnchorRecordPresent &&
      continuousTailStartId !== null &&
      targetAnchorHeadId >= continuousTailStartId &&
      targetAnchorHeadId <= currentHeadId
  );

  let overallStatus: LegacyAuditIntegrityReport['overallStatus'] = 'DISCONTINUITY_OR_TAMPER_DETECTED';
  if (
    legacyNullHashIds.length === 0 &&
    transitionCreatedAtHashIds.length === 0 &&
    unexplainedMismatchIds.length === 0 &&
    gapsAndChainBreaks.length === 0 &&
    continuousTailReachesCurrentHead
  ) {
    overallStatus = 'CONTINUOUS_FULL_CHAIN';
  } else if (
    unexplainedMismatchIds.length === 0 &&
    continuousTailReachesCurrentHead &&
    (targetAnchorRecordPresent ? continuousTailReachesTargetAnchor : true)
  ) {
    overallStatus = 'CONTINUOUS_TAIL_TO_ANCHOR_WITH_LEGACY_BASELINE_NEEDED';
  }

  const policyRecommendation =
    overallStatus === 'CONTINUOUS_FULL_CHAIN'
      ? 'Full cryptographic hash continuity verified from genesis to current head.'
      : `Preserve all ${legacyNullHashIds.length} NULL-hash rows and ${gapsAndChainBreaks.length} historical discontinuities untouched. Prospective hashes for rows ${legacyNullHashIds[0] ?? 'N/A'}..${legacyNullHashIds[legacyNullHashIds.length - 1] ?? 'N/A'} demonstrate why retroactive rewriting is unsafe because row ${firstHashedRecordId ?? 'N/A'} resets prev_hash to genesis; use non-destructive epoch sealing (npm run audit:baseline -- --apply) while continuous tail (id ${continuousTailStartId}..${currentHeadId}) remains intact${targetAnchorRecordPresent ? ` through target anchor ID ${targetAnchorHeadId}` : ''}.`;

  return {
    analyzedAt,
    readOnly: true,
    totalAuditRecords: rows.length,
    minAuditId: Number(rows[0].id),
    currentHeadId,
    targetAnchorHeadId,
    targetAnchorRecordPresent,
    targetAnchorHeadHash,
    anchorTableHeadId,
    anchorTableHeadHash,
    anchorTableRecordCount,
    anchorMatchesCurrentHead,
    legacyNullHashCount: legacyNullHashIds.length,
    legacyNullHashIds,
    prospectiveLegacyHashes,
    prospectiveTailHashAtLastNull,
    firstHashedRecordId,
    firstHashedPrevHash,
    continuityBridgeFromProspectiveToHashed,
    firstHashedAnchorsToGenesis,
    transitionCreatedAtHashCount: transitionCreatedAtHashIds.length,
    transitionCreatedAtHashIds,
    unexplainedMismatchIds,
    continuousTailStartId,
    continuousTailCount,
    continuousTailReachesTargetAnchor,
    continuousTailReachesCurrentHead,
    epochSealed: sealedEpochCount > 0,
    sealedEpochCount,
    gapsAndChainBreaks,
    overallStatus,
    policyRecommendation
  };
}

/**
 * Scans `active_sessions`, cross-references against test-created vs canonical seeded accounts,
 * identifies test-account sessions lacking valid MFA enrollment or missing revocation cleanup
 * after flagging/expiry/suspension, and returns diagnostics categorized by account type.
 */
export async function auditTestSessionSecurity(
  db: SecurityAuditDbReadable,
  options: { nowMs?: number } = {}
): Promise<TestSessionSecurityReport> {
  const nowMs = options.nowMs ?? Date.now();
  const analyzedAt = new Date(nowMs).toISOString();

  const usersRes = await Promise.resolve(db.prepare('SELECT * FROM users ORDER BY username ASC').all<any>());
  const sessionsRes = await Promise.resolve(db.prepare('SELECT * FROM active_sessions ORDER BY created_at ASC').all<any>());
  const users = usersRes?.results || [];
  const activeSessions = sessionsRes?.results || [];

  const userByUsername = new Map<string, any>();
  for (const u of users) {
    userByUsername.set(String(u.username || '').toLowerCase(), u);
  }

  const hasValidMfa = (u: any | undefined): boolean => {
    if (!u) return false;
    return Boolean(Number(u.mfa_enrolled) === 1 || Number(u.totp_enrolled) === 1 || Number(u.auth_email_verified) === 1);
  };

  const canonicalUsers = users.filter((u) => CANONICAL_SEEDED_ACCOUNT_USERNAMES.has(String(u.username || '').toLowerCase()));
  const testUsers = users.filter((u) => !CANONICAL_SEEDED_ACCOUNT_USERNAMES.has(String(u.username || '').toLowerCase()));

  const canonicalSessions: CategorizedSessionDiagnostic[] = [];
  const testSessions: CategorizedSessionDiagnostic[] = [];
  const flaggedTestSessionsLackingMfa: CategorizedSessionDiagnostic[] = [];
  const flaggedTestSessionsMissingRevocationCleanup: CategorizedSessionDiagnostic[] = [];
  const allFlaggedTestAccountSessions: CategorizedSessionDiagnostic[] = [];

  for (const s of activeSessions) {
    const uname = String(s.username || '');
    const unameLower = uname.toLowerCase();
    const u = userByUsername.get(unameLower);
    const isCanonical = CANONICAL_SEEDED_ACCOUNT_USERNAMES.has(unameLower);
    const accountType: CategorizedSessionDiagnostic['accountType'] = isCanonical ? 'CANONICAL_SEEDED' : 'TEST_CREATED';

    const validMfa = hasValidMfa(u);
    const revoked = Number(s.revoked) === 1;
    const expMs = Date.parse(String(s.expires_at || ''));
    const expired = !Number.isFinite(expMs) || expMs <= nowMs;
    const hasValidRevocationCleanup =
      revoked && Boolean(s.revoked_at) && Boolean(s.revocation_reason) && Boolean(s.revoked_by);

    const userStatus = String(u?.status || 'ORPHANED');
    const accountFlaggedOrDisabled = userStatus !== 'APPROVED';

    const securityFlags: string[] = [];
    if (!isCanonical) securityFlags.push('TEST_ACCOUNT_SESSION');
    if (!validMfa) securityFlags.push('LACKS_VALID_MFA_ENROLLMENT');
    if (accountFlaggedOrDisabled && !revoked) securityFlags.push(`UNREVOKED_ON_${userStatus}_ACCOUNT`);
    if (expired && !revoked) securityFlags.push('EXPIRED_WITHOUT_REVOCATION_CLEANUP');
    if (!expired && !revoked && (!validMfa || !isCanonical)) securityFlags.push('ACTIVE_UNREVOKED_FLAGGED_SESSION');
    if (revoked && !hasValidRevocationCleanup) securityFlags.push('REVOKED_WITHOUT_AUDIT_CLEANUP_METADATA');

    const diagnostic: CategorizedSessionDiagnostic = {
      sessionId: String(s.id),
      username: uname,
      userId: u?.id ? String(u.id) : null,
      accountType,
      role: String(s.role || u?.role || 'unknown'),
      userStatus,
      mfaEnabled: Boolean(Number(u?.mfa_enabled) === 1),
      mfaEnrolled: Boolean(Number(u?.mfa_enrolled) === 1),
      totpEnrolled: Boolean(Number(u?.totp_enrolled) === 1),
      authEmailVerified: Boolean(Number(u?.auth_email_verified) === 1),
      hasValidMfaEnrollment: validMfa,
      revoked,
      expired,
      createdAt: String(s.created_at || ''),
      expiresAt: String(s.expires_at || ''),
      revokedAt: s.revoked_at ? String(s.revoked_at) : null,
      revokedBy: s.revoked_by ? String(s.revoked_by) : null,
      revocationReason: s.revocation_reason ? String(s.revocation_reason) : null,
      hasValidRevocationCleanup,
      securityFlags
    };

    if (isCanonical) {
      canonicalSessions.push(diagnostic);
    } else {
      testSessions.push(diagnostic);
      if (!validMfa) {
        flaggedTestSessionsLackingMfa.push(diagnostic);
      }
      if (!hasValidRevocationCleanup) {
        flaggedTestSessionsMissingRevocationCleanup.push(diagnostic);
      }
      if (!validMfa || !hasValidRevocationCleanup) {
        allFlaggedTestAccountSessions.push(diagnostic);
      }
    }
  }

  const summarize = (accountCount: number, list: CategorizedSessionDiagnostic[]): AccountTypeSessionSummary => ({
    accountCount,
    totalActiveSessionRows: list.length,
    unrevokedSessionRows: list.filter((s) => !s.revoked).length,
    expiredUnrevokedSessionRows: list.filter((s) => s.expired && !s.revoked).length,
    lackingMfaEnrollmentSessions: list.filter((s) => !s.hasValidMfaEnrollment).length,
    missingRevocationCleanupSessions: list.filter((s) => !s.hasValidRevocationCleanup).length,
    sessions: list
  });

  const testAccountsWithoutMfaEnrollment = testUsers
    .filter((u) => !hasValidMfa(u))
    .map((u) => ({
      id: String(u.id),
      username: String(u.username),
      role: String(u.role),
      status: String(u.status),
      activeSessionCount: activeSessions.filter(
        (s) => String(s.username || '').toLowerCase() === String(u.username || '').toLowerCase()
      ).length
    }));

  return {
    analyzedAt,
    readOnly: true,
    totalUsersScanned: users.length,
    canonicalSeededAccountsCount: canonicalUsers.length,
    testCreatedAccountsCount: testUsers.length,
    totalActiveSessionsScanned: activeSessions.length,
    categorizedByAccountType: {
      canonicalSeeded: summarize(canonicalUsers.length, canonicalSessions),
      testCreated: summarize(testUsers.length, testSessions)
    },
    testAccountsWithoutMfaEnrollment,
    flaggedTestSessionsLackingMfa,
    flaggedTestSessionsMissingRevocationCleanup,
    allFlaggedTestAccountSessions
  };
}
