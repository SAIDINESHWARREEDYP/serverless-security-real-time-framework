/**
 * P1 Read-Only Audit Integrity Verifier — Isolated Gate 1 Test Suite
 *
 * Uses ONLY isolated temporary SQLite databases under os.tmpdir().
 * Never touches server/data/security_framework.sqlite or production configuration.
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { execFileSync } from 'node:child_process';

import {
  TRUSTED_AUDIT_GENESIS_HASH,
  computeAnchorHmac,
  computeEpochHmac,
  computeLegacySnapshotSha256,
  computeRowIntegrityHash,
  deriveAnchorHmacKey,
  parsePreviousKeysRing,
  readSecretFromTty,
  verifyAuditDatabase
} from '../scripts/p1-readonly-audit-verifier.mjs';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1-audit-verifier-test-'));
const repoIsolatedDbPath = path.join(tmpDir, 'repo_isolated.sqlite');

// Configure isolated environment BEFORE dynamically importing application DB/repository modules
const TEST_JWT_SECRET = 'p1_test_jwt_secret_minimum_32_characters_long_001';
const TEST_PRIMARY_SECRET = 'p1_test_primary_anchor_secret_minimum_32_chars_001';
process.env.SECURITY_DB_PATH = repoIsolatedDbPath;
process.env.JWT_SECRET = TEST_JWT_SECRET;
process.env.AUDIT_ANCHOR_KEY = TEST_PRIMARY_SECRET;
process.env.AUDIT_ANCHOR_KEY_ID = 'anchor-v1';
delete process.env.AUDIT_ANCHOR_PREVIOUS_KEYS;

const { db } = await import('../server/db.ts');
const { auditRepository } = await import('../server/repositories/audit.repository.ts');

// Independent raw-SQL + node:crypto oracle helpers (three-way cryptographic parity check)
function oracleDeriveHmacKey(secret: string, keyId: string, mode: 'v1' | 'versioned'): string {
  const domain =
    mode === 'v1' || keyId === 'anchor-v1'
      ? 'serverless-security:audit-chain-anchor:v1'
      : `serverless-security:audit-chain-anchor:${keyId}`;
  return crypto.createHmac('sha256', secret).update(domain).digest('hex');
}

function oracleComputeRowHash(r: {
  timestamp: string;
  username: string;
  requested_function: string;
  calculated_risk: number;
  status: string;
  reason: string;
  prev_hash: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(`${r.timestamp}|${r.username}|${r.requested_function}|${r.calculated_risk}|${r.status}|${r.reason}|${r.prev_hash}`)
    .digest('hex');
}

function createCleanStandaloneSqlite(name: string): string {
  const filePath = path.join(tmpDir, name);
  const raw = new DatabaseSync(filePath);
  try {
    raw.exec(`
      PRAGMA journal_mode = DELETE;
      CREATE TABLE audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        username TEXT NOT NULL,
        requested_function TEXT NOT NULL,
        calculated_risk INTEGER NOT NULL,
        status TEXT NOT NULL,
        reason TEXT NOT NULL,
        verification_latency_ms REAL NOT NULL,
        event_type TEXT,
        integrity_hash TEXT,
        prev_hash TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE audit_chain_anchor (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        genesis_hash TEXT NOT NULL,
        head_id INTEGER NOT NULL,
        head_hash TEXT NOT NULL,
        record_count INTEGER NOT NULL,
        anchor_hmac TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        key_id TEXT NOT NULL DEFAULT 'anchor-v1',
        previous_key_id TEXT,
        rotated_at TEXT
      );
      CREATE TABLE audit_ledger_epochs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        epoch_label TEXT NOT NULL,
        legacy_cutoff_max_id INTEGER NOT NULL,
        legacy_record_count INTEGER NOT NULL,
        legacy_snapshot_sha256 TEXT NOT NULL,
        epoch_start_id INTEGER NOT NULL,
        epoch_genesis_hash TEXT NOT NULL,
        reason TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        key_id TEXT NOT NULL DEFAULT 'anchor-v1',
        epoch_hmac TEXT NOT NULL
      );
    `);
  } finally {
    raw.close();
  }
  return filePath;
}

function cloneDb(srcPath: string, dstName: string): string {
  const dstPath = path.join(tmpDir, dstName);
  fs.copyFileSync(srcPath, dstPath);
  return dstPath;
}

function seedOracleChain(
  dbPath: string,
  count: number,
  options: { keyId: string; secret: string; mode: 'v1' | 'versioned' }
) {
  const raw = new DatabaseSync(dbPath);
  try {
    let prevHash = TRUSTED_AUDIT_GENESIS_HASH;
    let lastId = 0;
    const baseMs = Date.parse('2026-01-01T00:00:00.000Z');
    const insertEvent = raw.prepare(
      `INSERT INTO audit_events (
        timestamp, username, requested_function, calculated_risk, status, reason, verification_latency_ms, event_type, integrity_hash, prev_hash, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (let i = 1; i <= count; i++) {
      const ts = new Date(baseMs + i * 1000).toISOString();
      const row = {
        timestamp: ts,
        username: i % 2 === 0 ? 'cloud_dev' : 'secops_admin',
        requested_function: i % 2 === 0 ? '/api/getDashboardMetrics' : '/api/viewSecurityLogs',
        calculated_risk: i * 5,
        status: 'ALLOWED',
        reason: `Oracle event #${i}`,
        prev_hash: prevHash
      };
      const hash = oracleComputeRowHash(row);
      const res = insertEvent.run(
        ts,
        row.username,
        row.requested_function,
        row.calculated_risk,
        row.status,
        row.reason,
        0.5,
        'STANDARD_VERIFICATION',
        hash,
        prevHash,
        ts
      );
      lastId = Number(res.lastInsertRowid);
      prevHash = hash;
    }

    const derived = oracleDeriveHmacKey(options.secret, options.keyId, options.mode);
    const hmac = crypto
      .createHmac('sha256', derived)
      .update(`${TRUSTED_AUDIT_GENESIS_HASH}|${lastId}|${prevHash}|${count}|${options.keyId}`)
      .digest('hex');

    raw
      .prepare(
        `INSERT INTO audit_chain_anchor (id, genesis_hash, head_id, head_hash, record_count, anchor_hmac, updated_at, key_id, previous_key_id, rotated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`
      )
      .run(
        TRUSTED_AUDIT_GENESIS_HASH,
        lastId,
        prevHash,
        count,
        hmac,
        new Date(baseMs + (count + 1) * 1000).toISOString(),
        options.keyId
      );

    return { lastId, headHash: prevHash, count };
  } finally {
    raw.close();
  }
}

async function runTests() {
  let passed = 0;

  // 1. Valid audit chain generated by real AuditRepository + three-way oracle parity
  {
    auditRepository.clear();
    auditRepository.record({
      username: 'secops_admin',
      requested_function: '/api/getDashboardMetrics',
      calculated_risk: 10,
      status: 'ALLOWED',
      reason: 'Baseline allowed event 1',
      verification_latency_ms: 0.4
    });
    auditRepository.record({
      username: 'cloud_dev',
      requested_function: '/api/viewSecurityLogs',
      calculated_risk: 25,
      status: 'ALLOWED',
      reason: 'Baseline allowed event 2',
      verification_latency_ms: 0.6
    });

    const repoCheck = auditRepository.verifyIntegrityChain();
    assert.strictEqual(repoCheck.chainIntact, true);

    const snapshotPath = cloneDb(repoIsolatedDbPath, '01_valid_repo_snapshot.sqlite');
    const result = await verifyAuditDatabase({
      dbPath: snapshotPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });

    assert.strictEqual(result.EXECUTION_STATUS, 'COMPLETED');
    assert.strictEqual(result.AUDIT_INTEGRITY_STATUS, 'VERIFIED');
    assert.strictEqual(result.DATABASE_STABILITY_STATUS, 'UNCHANGED');
    assert.strictEqual(result.exitCode, 0);
    assert.strictEqual(result.summary.anchorVerified, true);
    assert.strictEqual(result.securityControls.queryOnlyEnforced, true);
    assert.strictEqual(result.securityControls.dbConnectionClosed, true);
    assert.strictEqual(result.securityControls.secretBuffersZeroed, true);
    assert.strictEqual(result.securityControls.fdIdentity.status, 'CORROBORATED_LINUX_FD_LIFECYCLE');
    passed++;
  }

  // 2. Invalid row hash (HASH_MISMATCH)
  {
    const dbPath = cloneDb(path.join(tmpDir, '01_valid_repo_snapshot.sqlite'), '02_bad_row_hash.sqlite');
    const raw = new DatabaseSync(dbPath);
    raw.prepare("UPDATE audit_events SET reason = 'Tampered reason' WHERE id = 1").run();
    raw.close();

    const result = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(result.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.strictEqual(result.exitCode, 1);
    assert.ok(result.findings.some((f: any) => f.reason === 'HASH_MISMATCH'));
    passed++;
  }

  // 3. Invalid previous hash (CHAIN_LINK_BREAK and GENESIS_MISMATCH)
  {
    const dbPath = createCleanStandaloneSqlite('03_bad_prev_hash.sqlite');
    seedOracleChain(dbPath, 3, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const raw = new DatabaseSync(dbPath);
    const row2 = raw.prepare('SELECT * FROM audit_events WHERE id = 2').get() as any;
    const badPrev = 'a'.repeat(64);
    const rehashed2 = oracleComputeRowHash({
      timestamp: row2.timestamp,
      username: row2.username,
      requested_function: row2.requested_function,
      calculated_risk: row2.calculated_risk,
      status: row2.status,
      reason: row2.reason,
      prev_hash: badPrev
    });
    raw.prepare('UPDATE audit_events SET prev_hash = ?, integrity_hash = ? WHERE id = 2').run(badPrev, rehashed2);
    raw.close();

    const result = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(result.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(result.findings.some((f: any) => f.reason === 'CHAIN_LINK_BREAK'));

    const genesisPath = createCleanStandaloneSqlite('03b_bad_genesis.sqlite');
    seedOracleChain(genesisPath, 2, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const gRaw = new DatabaseSync(genesisPath);
    const row1 = gRaw.prepare('SELECT * FROM audit_events WHERE id = 1').get() as any;
    const forgedGenesis = 'f'.repeat(64);
    const r1Hash = oracleComputeRowHash({
      timestamp: row1.timestamp,
      username: row1.username,
      requested_function: row1.requested_function,
      calculated_risk: row1.calculated_risk,
      status: row1.status,
      reason: row1.reason,
      prev_hash: forgedGenesis
    });
    gRaw.prepare('UPDATE audit_events SET prev_hash = ?, integrity_hash = ? WHERE id = 1').run(forgedGenesis, r1Hash);
    gRaw.close();

    const gResult = await verifyAuditDatabase({
      dbPath: genesisPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(gResult.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(gResult.findings.some((f: any) => f.reason === 'GENESIS_MISMATCH'));
    passed++;
  }

  // 4. Invalid anchor HMAC
  {
    const dbPath = createCleanStandaloneSqlite('04_bad_anchor_hmac.sqlite');
    seedOracleChain(dbPath, 3, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const raw = new DatabaseSync(dbPath);
    raw.prepare('UPDATE audit_chain_anchor SET anchor_hmac = ? WHERE id = 1').run('b'.repeat(64));
    raw.close();

    const result = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(result.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(result.findings.some((f: any) => f.reason === 'ANCHOR_HMAC_MISMATCH'));
    passed++;
  }

  // 5. Invalid epoch HMAC & legacy snapshot tampering
  {
    auditRepository.clear();
    const rec1 = auditRepository.record({
      username: 'secops_admin',
      requested_function: '/api/login',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: 'Legacy row 1',
      verification_latency_ms: 0.3
    });
    const rec2 = auditRepository.record({
      username: 'secops_admin',
      requested_function: '/api/getDashboardMetrics',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: 'Legacy row 2',
      verification_latency_ms: 0.3
    });
    // Introduce unchained pre-epoch edit before sealing baseline
    db.prepare('UPDATE audit_events SET reason = ? WHERE id = ?').bind('Pre-epoch legacy text', rec1.id).run();
    const sealed = auditRepository.baselineLegacyRecords({
      adminUsername: 'secops_admin',
      cutoffMaxId: rec2.id,
      epochLabel: 'epoch-test-1'
    });
    assert.strictEqual(sealed.success, true);

    const epochValidPath = cloneDb(repoIsolatedDbPath, '05_epoch_valid.sqlite');
    const validEpochRes = await verifyAuditDatabase({
      dbPath: epochValidPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(validEpochRes.AUDIT_INTEGRITY_STATUS, 'VERIFIED');
    assert.strictEqual(validEpochRes.summary.verifiedEpochs, 1);

    const badEpochHmacPath = cloneDb(epochValidPath, '05b_bad_epoch_hmac.sqlite');
    const r1 = new DatabaseSync(badEpochHmacPath);
    r1.prepare('UPDATE audit_ledger_epochs SET epoch_hmac = ? WHERE id = 1').run('c'.repeat(64));
    r1.close();
    const badHmacRes = await verifyAuditDatabase({
      dbPath: badEpochHmacPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(badHmacRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(badHmacRes.findings.some((f: any) => f.reason === 'EPOCH_HMAC_MISMATCH'));

    const badSnapPath = cloneDb(epochValidPath, '05c_tampered_legacy_snap.sqlite');
    const r2 = new DatabaseSync(badSnapPath);
    r2.prepare('UPDATE audit_events SET reason = ? WHERE id = ?').run('Altered after baseline', rec1.id);
    r2.close();
    const badSnapRes = await verifyAuditDatabase({
      dbPath: badSnapPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(badSnapRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(badSnapRes.findings.some((f: any) => f.reason === 'LEGACY_SNAPSHOT_TAMPERED'));
    passed++;
  }

  // 6. Missing and mismatched key IDs + missing derivation mode (never inferred from DB)
  {
    const dbPath = createCleanStandaloneSqlite('06_key_provenance.sqlite');
    seedOracleChain(dbPath, 2, { keyId: 'anchor-custom-k9', secret: TEST_PRIMARY_SECRET, mode: 'v1' });

    const missingKeyId = await verifyAuditDatabase({
      dbPath,
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(missingKeyId.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(missingKeyId.unresolvedReasons.some((u: any) => u.code === 'KEY_PROVENANCE_MISSING'));

    const missingMode = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-custom-k9',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(missingMode.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(missingMode.unresolvedReasons.some((u: any) => u.code === 'KEY_DERIVATION_REQUIRED'));

    const mismatchKeyId = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-wrong-id',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(mismatchKeyId.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(mismatchKeyId.unresolvedReasons.some((u: any) => u.code === 'PRIMARY_KEY_ID_MISMATCH_WITH_DB_ANCHOR'));
    passed++;
  }

  // 7. Legacy (v1) vs Versioned key derivation modes (Express vs Worker domain divergence)
  {
    const v1CustomDb = createCleanStandaloneSqlite('07_v1_custom.sqlite');
    seedOracleChain(v1CustomDb, 2, { keyId: 'express-custom-k1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });

    const v1Pass = await verifyAuditDatabase({
      dbPath: v1CustomDb,
      keyId: 'express-custom-k1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(v1Pass.AUDIT_INTEGRITY_STATUS, 'VERIFIED');

    const v1WrongMode = await verifyAuditDatabase({
      dbPath: v1CustomDb,
      keyId: 'express-custom-k1',
      keyDerivation: 'versioned',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(v1WrongMode.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(v1WrongMode.findings.some((f: any) => f.reason === 'ANCHOR_HMAC_MISMATCH'));

    const versionedDb = createCleanStandaloneSqlite('07b_versioned.sqlite');
    seedOracleChain(versionedDb, 2, { keyId: 'anchor-v2', secret: TEST_PRIMARY_SECRET, mode: 'versioned' });

    const verPass = await verifyAuditDatabase({
      dbPath: versionedDb,
      keyId: 'anchor-v2',
      keyDerivation: 'versioned',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(verPass.AUDIT_INTEGRITY_STATUS, 'VERIFIED');

    const verWrongMode = await verifyAuditDatabase({
      dbPath: versionedDb,
      keyId: 'anchor-v2',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(verWrongMode.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(verWrongMode.findings.some((f: any) => f.reason === 'ANCHOR_HMAC_MISMATCH'));
    passed++;
  }

  // 8. Key rotation across multiple epochs (custom rotated key + previous keys JSON ring + deterministic master versioned)
  {
    auditRepository.clear();
    process.env.AUDIT_ANCHOR_KEY = TEST_PRIMARY_SECRET;
    process.env.AUDIT_ANCHOR_KEY_ID = 'anchor-v1';
    auditRepository.reloadAnchorKeysFromConfig();

    const preRotRec = auditRepository.record({
      username: 'secops_admin',
      requested_function: '/api/login',
      calculated_risk: 5,
      status: 'ALLOWED',
      reason: 'Pre-rotation legacy row',
      verification_latency_ms: 0.2
    });
    db.prepare('UPDATE audit_events SET reason = ? WHERE id = ?').bind('Legacy v1 sealed', preRotRec.id).run();
    auditRepository.baselineLegacyRecords({
      adminUsername: 'secops_admin',
      cutoffMaxId: preRotRec.id,
      epochLabel: 'epoch-key-v1'
    });

    const customSecretV2 = 'rotated_custom_secret_at_least_32_characters_002';
    auditRepository.rotateAnchorKey({
      adminUsername: 'secops_admin',
      newKeyId: 'anchor-custom-v2',
      newSecret: customSecretV2,
      reason: 'Key rotation test'
    });

    // Seal a second epoch under anchor-custom-v2 so verifier traverses 2 epochs signed by 2 distinct keys
    const maxIdRow = db.prepare('SELECT MAX(id) as maxId FROM audit_events').first<any>();
    auditRepository.baselineLegacyRecords({
      adminUsername: 'secops_admin',
      cutoffMaxId: Number(maxIdRow.maxId),
      epochLabel: 'epoch-key-v2'
    });

    // Rotate deterministically without custom secret (versioned domain)
    auditRepository.rotateAnchorKey({
      adminUsername: 'secops_admin',
      newKeyId: 'anchor-v3',
      reason: 'Deterministic versioned rotation'
    });

    const rotatedDbPath = cloneDb(repoIsolatedDbPath, '08_rotated_multi_epoch.sqlite');
    const prevRingJson = JSON.stringify({
      'anchor-v1': { secret: TEST_PRIMARY_SECRET, mode: 'v1' },
      'anchor-custom-v2': { secret: customSecretV2, mode: 'v1' }
    });

    const rotResult = await verifyAuditDatabase({
      dbPath: rotatedDbPath,
      keyId: 'anchor-v3',
      keyDerivation: 'versioned',
      secret: TEST_PRIMARY_SECRET,
      previousKeys: prevRingJson,
      noPrompt: true
    });
    assert.strictEqual(rotResult.EXECUTION_STATUS, 'COMPLETED');
    assert.strictEqual(rotResult.AUDIT_INTEGRITY_STATUS, 'VERIFIED');
    assert.strictEqual(rotResult.summary.epochCount, 2);
    assert.strictEqual(rotResult.summary.verifiedEpochs, 2);
    assert.strictEqual(rotResult.summary.anchorVerified, true);

    // Missing previous key for historical epoch must yield UNRESOLVED
    const missingHist = await verifyAuditDatabase({
      dbPath: rotatedDbPath,
      keyId: 'anchor-v3',
      keyDerivation: 'versioned',
      secret: TEST_PRIMARY_SECRET,
      previousKeys: JSON.stringify({ 'anchor-v1': { secret: TEST_PRIMARY_SECRET, mode: 'v1' } }),
      noPrompt: true
    });
    assert.strictEqual(missingHist.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(missingHist.unresolvedReasons.some((u: any) => u.code === 'EPOCH_KEY_UNRESOLVED'));
    passed++;
  }

  // 9 & 10. Duplicate key IDs & invalid previous-key configurations
  {
    const bufList: Buffer[] = [];
    try {
      assert.throws(
        () => parsePreviousKeysRing('k1:secret111111111111,k1:secret222222222222', bufList),
        (err: any) => err?.code === 'DUPLICATE_PREVIOUS_KEY_ID'
      );
      assert.throws(
        () => parsePreviousKeysRing('{"k1":"secretA","k1":"secretB"}', bufList),
        (err: any) => err?.code === 'DUPLICATE_PREVIOUS_KEY_ID'
      );
      assert.throws(
        () => parsePreviousKeysRing('{bad json', bufList),
        (err: any) => err?.code === 'INVALID_PREVIOUS_KEYS_CONFIG'
      );
      assert.throws(
        () => parsePreviousKeysRing('k1:', bufList),
        (err: any) => err?.code === 'INVALID_PREVIOUS_KEYS_CONFIG'
      );
      assert.throws(
        () => parsePreviousKeysRing('{"k1":{"secret":"abc","mode":"sha1"}}', bufList),
        (err: any) => err?.code === 'INVALID_PREVIOUS_KEYS_CONFIG'
      );
    } finally {
      for (const b of bufList) b.fill(0);
    }

    const dbPath = createCleanStandaloneSqlite('09_dup_across_primary.sqlite');
    seedOracleChain(dbPath, 1, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const dupRes = await verifyAuditDatabase({
      dbPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      previousKeys: `anchor-v1:${TEST_PRIMARY_SECRET}`,
      noPrompt: true
    });
    assert.strictEqual(dupRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(dupRes.unresolvedReasons.some((u: any) => u.code === 'DUPLICATE_KEY_ID_ACROSS_PRIMARY_AND_PREVIOUS'));
    passed++;
  }

  // 11. Malformed database records (missing schema columns, invalid status, non-64-hex, malformed anchor)
  {
    const missingColPath = path.join(tmpDir, '11a_missing_col.sqlite');
    const cRaw = new DatabaseSync(missingColPath);
    cRaw.exec('CREATE TABLE audit_events (id INTEGER PRIMARY KEY, username TEXT);');
    cRaw.close();
    const missingColRes = await verifyAuditDatabase({ dbPath: missingColPath, noPrompt: true });
    assert.strictEqual(missingColRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(missingColRes.findings.some((f: any) => f.reason === 'SCHEMA_MISSING_COLUMN'));

    const malformedRowPath = createCleanStandaloneSqlite('11b_malformed_row.sqlite');
    seedOracleChain(malformedRowPath, 1, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const mRaw = new DatabaseSync(malformedRowPath);
    mRaw.prepare("UPDATE audit_events SET status = 'HACKED', calculated_risk = 10 WHERE id = 1").run();
    mRaw.close();
    const malformedRowRes = await verifyAuditDatabase({
      dbPath: malformedRowPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(malformedRowRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(malformedRowRes.findings.some((f: any) => f.reason === 'MALFORMED_RECORD'));
    passed++;
  }

  // 12. Duplicate and nonmonotonic epochs + legacy-only epoch ledger
  {
    const baseEpochDb = cloneDb(path.join(tmpDir, '05_epoch_valid.sqlite'), '12a_dup_epoch.sqlite');
    const dRaw = new DatabaseSync(baseEpochDb);
    const firstEp = dRaw.prepare('SELECT * FROM audit_ledger_epochs WHERE id = 1').get() as any;
    dRaw
      .prepare(
        `INSERT INTO audit_ledger_epochs (
          epoch_label, legacy_cutoff_max_id, legacy_record_count, legacy_snapshot_sha256,
          epoch_start_id, epoch_genesis_hash, reason, created_by, created_at, key_id, epoch_hmac
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        firstEp.epoch_label,
        firstEp.legacy_cutoff_max_id,
        firstEp.legacy_record_count,
        firstEp.legacy_snapshot_sha256,
        firstEp.epoch_start_id,
        firstEp.epoch_genesis_hash,
        firstEp.reason,
        firstEp.created_by,
        firstEp.created_at,
        firstEp.key_id,
        firstEp.epoch_hmac
      );
    dRaw.close();

    const dupEpRes = await verifyAuditDatabase({
      dbPath: baseEpochDb,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(dupEpRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.ok(dupEpRes.findings.some((f: any) => f.reason === 'DUPLICATE_EPOCH_LABEL'));
    assert.ok(dupEpRes.findings.some((f: any) => f.reason === 'DUPLICATE_EPOCH_CUTOFF'));
    assert.ok(dupEpRes.findings.some((f: any) => f.reason === 'NON_MONOTONIC_EPOCH'));

    // Legacy-only ledger (sealed baseline with epoch_start_id = 0 and valid anchor)
    const legacyOnlyPath = createCleanStandaloneSqlite('12b_legacy_only.sqlite');
    const seeded = seedOracleChain(legacyOnlyPath, 2, { keyId: 'anchor-v1', secret: TEST_PRIMARY_SECRET, mode: 'v1' });
    const lRaw = new DatabaseSync(legacyOnlyPath);
    const lRows = lRaw.prepare('SELECT * FROM audit_events ORDER BY id ASC').all() as any[];
    const snap = computeLegacySnapshotSha256(lRows);
    const derived = deriveAnchorHmacKey(Buffer.from(TEST_PRIMARY_SECRET, 'utf8'), 'anchor-v1', 'v1');
    const createdAt = '2026-01-01T00:05:00.000Z';
    const epHmac = computeEpochHmac(
      {
        epochLabel: 'legacy-only-archive',
        legacyCutoffMaxId: seeded.lastId,
        legacyRecordCount: 2,
        legacySnapshotSha256: snap,
        epochStartId: 0,
        epochGenesisHash: TRUSTED_AUDIT_GENESIS_HASH,
        createdBy: 'secops_admin',
        createdAt,
        keyId: 'anchor-v1'
      },
      derived
    );
    lRaw
      .prepare(
        `INSERT INTO audit_ledger_epochs (
          epoch_label, legacy_cutoff_max_id, legacy_record_count, legacy_snapshot_sha256,
          epoch_start_id, epoch_genesis_hash, reason, created_by, created_at, key_id, epoch_hmac
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        'legacy-only-archive',
        seeded.lastId,
        2,
        snap,
        0,
        TRUSTED_AUDIT_GENESIS_HASH,
        'Legacy only archive',
        'secops_admin',
        createdAt,
        'anchor-v1',
        epHmac
      );
    lRaw.close();

    const legacyOnlyRes = await verifyAuditDatabase({
      dbPath: legacyOnlyPath,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(legacyOnlyRes.AUDIT_INTEGRITY_STATUS, 'VERIFIED');
    assert.strictEqual(legacyOnlyRes.summary.legacyOnlyLedger, true);
    passed++;
  }

  // 13. Database symlinks & path substitution
  {
    const realDb = path.join(tmpDir, '01_valid_repo_snapshot.sqlite');
    const symDb = path.join(tmpDir, '13_symlink_db.sqlite');
    fs.symlinkSync(realDb, symDb);
    const symRes = await verifyAuditDatabase({
      dbPath: symDb,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(symRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(symRes.unresolvedReasons.some((u: any) => u.code === 'SYMLINK_REJECTED'));

    // Path substitution detection via db.location() mismatch hook
    const altDb = cloneDb(realDb, '13b_substituted_other.sqlite');
    class SubstitutedLocationDb extends DatabaseSync {
      location() {
        return altDb;
      }
    }
    const subRes = await verifyAuditDatabase(
      {
        dbPath: realDb,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      { DatabaseSync: SubstitutedLocationDb }
    );
    assert.strictEqual(subRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(subRes.unresolvedReasons.some((u: any) => u.code === 'SQLITE_LOCATION_MISMATCH'));
    passed++;
  }

  // 14 & 15. WAL/unsupported journal modes & sidecar files
  {
    const walDb = cloneDb(path.join(tmpDir, '01_valid_repo_snapshot.sqlite'), '14_wal_mode.sqlite');
    const wRaw = new DatabaseSync(walDb);
    wRaw.exec('PRAGMA journal_mode = WAL;');
    wRaw.close();
    // Clean sidecars after closing if any remain, or test sidecar detection separately
    for (const s of ['-wal', '-shm', '-journal', '-lock']) {
      if (fs.existsSync(walDb + s)) fs.unlinkSync(walDb + s);
    }

    const walRes = await verifyAuditDatabase({
      dbPath: walDb,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(walRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(walRes.unresolvedReasons.some((u: any) => u.code === 'UNSUPPORTED_JOURNAL_MODE'));

    const sidecarDb = cloneDb(path.join(tmpDir, '01_valid_repo_snapshot.sqlite'), '15_sidecar.sqlite');
    fs.writeFileSync(`${sidecarDb}-wal`, 'dummy-wal-bytes');
    const sidecarRes = await verifyAuditDatabase({
      dbPath: sidecarDb,
      keyId: 'anchor-v1',
      keyDerivation: 'v1',
      secret: TEST_PRIMARY_SECRET,
      noPrompt: true
    });
    assert.strictEqual(sidecarRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(sidecarRes.unresolvedReasons.some((u: any) => u.code === 'SIDECAR_FILES_PRESENT_PRE_RUN'));
    passed++;
  }

  // 16 & 21. Failed database close (never discard ref; retry in outer finally; report FAILED) & cleanup failure
  {
    const dbPath = path.join(tmpDir, '01_valid_repo_snapshot.sqlite');
    let closeCalls = 0;
    let instanceRef: any = null;

    const StickyOpenDbFactory = function (p: any, opts: any) {
      const realDb = new DatabaseSync(p, opts);
      instanceRef = realDb;
      return new Proxy(realDb, {
        get(target, prop) {
          if (prop === 'close') {
            return () => {
              closeCalls++;
              throw new Error('Injected close failure');
            };
          }
          const val = Reflect.get(target, prop, target);
          return typeof val === 'function' ? val.bind(target) : val;
        }
      });
    } as any;

    let failCloseRes: any;
    try {
      failCloseRes = await verifyAuditDatabase(
        {
          dbPath,
          keyId: 'anchor-v1',
          keyDerivation: 'v1',
          secret: TEST_PRIMARY_SECRET,
          noPrompt: true
        },
        { DatabaseSync: StickyOpenDbFactory }
      );
    } finally {
      try {
        instanceRef?.close();
      } catch {
        // ignore
      }
    }

    assert.strictEqual(closeCalls, 2, 'Outer finally MUST retry closing retained connection handle');
    assert.strictEqual(failCloseRes.EXECUTION_STATUS, 'FAILED');
    assert.strictEqual(failCloseRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.strictEqual(failCloseRes.exitCode, 1);
    assert.strictEqual(failCloseRes.securityControls.dbConnectionClosed, false);
    assert.strictEqual(failCloseRes.securityControls.dbStillOpen, true);
    assert.strictEqual(failCloseRes.securityControls.connectionReferenceRetained, true);
    assert.ok(failCloseRes.cleanupErrors.some((e: string) => e.includes('DB_STILL_OPEN_AFTER_CLOSE_ERROR')));

    // Cleanup failure: post-run pinned fd closeSync throws
    let closeSyncCalls = 0;
    const pinnedCloseErrRes = await verifyAuditDatabase(
      {
        dbPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      {
        fsOps: {
          closeSync: (fd: number) => {
            closeSyncCalls++;
            fs.closeSync(fd);
            if (closeSyncCalls >= 2) {
              throw new Error('Injected pinned fd close failure');
            }
          }
        }
      }
    );
    assert.strictEqual(pinnedCloseErrRes.EXECUTION_STATUS, 'FAILED');
    assert.strictEqual(pinnedCloseErrRes.AUDIT_INTEGRITY_STATUS, 'FAILED');
    assert.strictEqual(pinnedCloseErrRes.exitCode, 1);
    assert.ok(pinnedCloseErrRes.cleanupErrors.some((e: string) => e.includes('Post-run stability check failed')));
    passed++;
  }

  // 17. Ambiguous file identity (duplicate T1/T2 fds, non-O_RDONLY flags, non-Linux platform)
  {
    const dbPath = path.join(tmpDir, '01_valid_repo_snapshot.sqlite');
    const st = fs.statSync(dbPath);
    let fdSampleRound = 0;
    const dupT1T2Hooks = {
      fsOps: {
        readdirSync: (p: any) => {
          if (p === '/proc/self/fd') {
            fdSampleRound++;
            // Round 1 (BeforeOpen) & Round 4 (T3) clean; Rounds 2 & 3 (T1 & T2) show 2 open descriptors
            return fdSampleRound === 2 || fdSampleRound === 3 ? ['90', '91'] : [];
          }
          return fs.readdirSync(p);
        },
        readlinkSync: (p: any) => (String(p).startsWith('/proc/self/fd/') ? dbPath : fs.readlinkSync(p)),
        statSync: (p: any) =>
          String(p).startsWith('/proc/self/fd/') ? ({ dev: st.dev, ino: st.ino } as any) : fs.statSync(p),
        readFileSync: (p: any, enc?: any) =>
          String(p).startsWith('/proc/self/fdinfo/') ? 'pos:\t0\nflags:\t0100000\n' : fs.readFileSync(p, enc)
      }
    };

    const ambigRes = await verifyAuditDatabase(
      {
        dbPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      dupT1T2Hooks
    );
    assert.strictEqual(ambigRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.strictEqual(ambigRes.securityControls.fdIdentity.verified, false);
    assert.strictEqual(ambigRes.securityControls.fdIdentity.status, 'AMBIGUOUS_FD_COUNT');
    assert.ok(ambigRes.securityControls.fdIdentity.limitationNote.includes('sqlite3_file_control'));

    // Non-O_RDONLY descriptor flags (0100002 = O_RDWR)
    let rwRound = 0;
    const rwFdHooks = {
      fsOps: {
        readdirSync: (p: any) => {
          if (p === '/proc/self/fd') {
            rwRound++;
            return rwRound === 2 || rwRound === 3 ? ['95'] : [];
          }
          return fs.readdirSync(p);
        },
        readlinkSync: (p: any) => (String(p).startsWith('/proc/self/fd/') ? dbPath : fs.readlinkSync(p)),
        statSync: (p: any) =>
          String(p).startsWith('/proc/self/fd/') ? ({ dev: st.dev, ino: st.ino } as any) : fs.statSync(p),
        readFileSync: (p: any, enc?: any) =>
          String(p).startsWith('/proc/self/fdinfo/') ? 'pos:\t0\nflags:\t0100002\n' : fs.readFileSync(p, enc)
      }
    };
    const rwRes = await verifyAuditDatabase(
      {
        dbPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      rwFdHooks
    );
    assert.strictEqual(rwRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.strictEqual(rwRes.securityControls.fdIdentity.status, 'NON_READONLY_DESCRIPTOR_FLAGS');

    const nonLinuxRes = await verifyAuditDatabase(
      {
        dbPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      { fsOps: { platform: 'darwin' } }
    );
    assert.strictEqual(nonLinuxRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.strictEqual(nonLinuxRes.securityControls.fdIdentity.status, 'UNSUPPORTED_PLATFORM_NO_PROC_FD');
    passed++;
  }

  // 18. Concurrent modification (both PRAGMA data_version drift AND pre/post SHA-256 drift)
  {
    const dbPath = cloneDb(path.join(tmpDir, '01_valid_repo_snapshot.sqlite'), '18_concurrent.sqlite');
    let dvCount = 0;
    class DataVersionDriftDb extends DatabaseSync {
      prepare(sql: string) {
        const stmt = super.prepare(sql);
        if (sql.trim().toUpperCase().startsWith('PRAGMA DATA_VERSION')) {
          return {
            get: () => {
              dvCount++;
              return { data_version: dvCount === 1 ? 10 : 11 };
            }
          } as any;
        }
        return stmt;
      }
    }

    const driftRes = await verifyAuditDatabase(
      {
        dbPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      { DatabaseSync: DataVersionDriftDb }
    );
    assert.strictEqual(driftRes.DATABASE_STABILITY_STATUS, 'MODIFIED_OR_CONCURRENT_ACTIVITY');
    assert.strictEqual(driftRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    assert.ok(driftRes.stability.limitations[0].includes('quiescent-writer assumption'));

    // Real concurrent file modification during DB read
    const mutPath = cloneDb(path.join(tmpDir, '01_valid_repo_snapshot.sqlite'), '18b_real_writer.sqlite');
    let mutated = false;
    class ConcurrentExternalWriteDb extends DatabaseSync {
      exec(sql: string) {
        super.exec(sql);
        if (!mutated && sql.includes('COMMIT')) {
          mutated = true;
          const writer = new DatabaseSync(mutPath);
          writer.prepare("UPDATE audit_events SET reason = 'Concurrent external update' WHERE id = 1").run();
          writer.close();
        }
      }
    }
    const extRes = await verifyAuditDatabase(
      {
        dbPath: mutPath,
        keyId: 'anchor-v1',
        keyDerivation: 'v1',
        secret: TEST_PRIMARY_SECRET,
        noPrompt: true
      },
      { DatabaseSync: ConcurrentExternalWriteDb }
    );
    assert.strictEqual(extRes.DATABASE_STABILITY_STATUS, 'MODIFIED_OR_CONCURRENT_ACTIVITY');
    assert.strictEqual(extRes.AUDIT_INTEGRITY_STATUS, 'UNRESOLVED');
    passed++;
  }

  // 19 & 20. TTY restoration, stream-owned buffer non-mutation, zeroization & throwing restorers
  {
    class MockTtyInput extends EventEmitter {
      isTTY = true;
      rawState = false;
      pausedState = true;
      setRawModeCalls: boolean[] = [];
      pauseCalls = 0;
      resumeCalls = 0;
      throwOnIsRaw = false;
      throwOnSetRawFalse = false;
      throwOnPause = false;

      get isRaw() {
        if (this.throwOnIsRaw) throw new Error('isRaw getter threw');
        return this.rawState;
      }
      isPaused() {
        return this.pausedState;
      }
      setRawMode(val: boolean) {
        this.setRawModeCalls.push(val);
        if (!val && this.throwOnSetRawFalse) throw new Error('setRawMode(false) threw');
        this.rawState = val;
      }
      resume() {
        this.resumeCalls++;
        this.pausedState = false;
      }
      pause() {
        this.pauseCalls++;
        if (this.throwOnPause) throw new Error('pause() threw');
        this.pausedState = true;
      }
    }

    // 19a: Normal TTY read preserves incoming stream chunk untouched & restores TTY
    const tty1 = new MockTtyInput();
    const out1 = { write: () => true };
    const originalStreamChunk = Buffer.from('my_super_secret_value\n', 'utf8');
    const chunkSnapshotHex = originalStreamChunk.toString('hex');

    const p1 = readSecretFromTty({ inputStream: tty1, outputStream: out1 });
    tty1.emit('data', originalStreamChunk);
    const res1 = await p1;

    assert.strictEqual(originalStreamChunk.toString('hex'), chunkSnapshotHex, 'Must NEVER mutate stream-owned buffer');
    assert.strictEqual(res1.secretBuffer.toString('utf8'), 'my_super_secret_value');
    assert.strictEqual(res1.ownershipContract, 'CALLER_MUST_ZERO_IN_FINALLY');
    res1.secretBuffer.fill(0);
    assert.strictEqual(tty1.rawState, false);
    assert.strictEqual(tty1.pausedState, true);
    assert.strictEqual(tty1.listenerCount('data'), 0);

    // 19b: Ctrl+C abort with throwing isRaw getter and throwing setRawMode(false) MUST still call pause() and preserve original error
    const tty2 = new MockTtyInput();
    tty2.throwOnIsRaw = true;
    tty2.throwOnSetRawFalse = true;
    const p2 = readSecretFromTty({ inputStream: tty2, outputStream: out1 });
    tty2.emit('data', Buffer.from([0x61, 0x03])); // 'a' + Ctrl+C
    let caughtAbort: any = null;
    try {
      await p2;
    } catch (e) {
      caughtAbort = e;
    }
    assert.ok(caughtAbort, 'Ctrl+C must reject');
    assert.strictEqual(caughtAbort.code, 'TTY_ABORTED');
    assert.ok(Array.isArray(caughtAbort.cleanupErrors) && caughtAbort.cleanupErrors.length >= 2);
    assert.strictEqual(tty2.pauseCalls, 1, 'pause() MUST still run when isRaw & setRawMode throw');
    assert.strictEqual(tty2.listenerCount('data'), 0);
    passed++;
  }

  // Bonus CLI subprocess verification (strictly against isolated temp DB via --key-stdin)
  {
    const cliDb = path.join(tmpDir, '01_valid_repo_snapshot.sqlite');
    const stdout = execFileSync(
      process.execPath,
      [
        'scripts/p1-readonly-audit-verifier.mjs',
        `--db=${cliDb}`,
        '--key-id=anchor-v1',
        '--key-derivation=v1',
        '--key-stdin',
        '--json'
      ],
      {
        input: `${TEST_PRIMARY_SECRET}\n`,
        encoding: 'utf8'
      }
    );
    const parsed = JSON.parse(stdout);
    assert.strictEqual(parsed.EXECUTION_STATUS, 'COMPLETED');
    assert.strictEqual(parsed.AUDIT_INTEGRITY_STATUS, 'VERIFIED');
    assert.strictEqual(parsed.DATABASE_STABILITY_STATUS, 'UNCHANGED');
    assert.strictEqual(parsed.exitCode, 0);
    passed++;
  }

  console.log(`ALL P1 READ-ONLY AUDIT VERIFIER TESTS PASSED (${passed} test groups)`);
}

try {
  await runTests();
} finally {
  try {
    db.close();
  } catch {
    // ignore
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
