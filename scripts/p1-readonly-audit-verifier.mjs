#!/usr/bin/env node
/**
 * P1 Read-Only Audit Integrity Verifier
 *
 * Standalone read-only forensic verifier for audit_events, audit_chain_anchor,
 * and audit_ledger_epochs. Does NOT import application runtime modules
 * (server/db.ts, server/config/env.ts, audit.repository.ts) to prevent any
 * import-time writes, migrations, or seeding.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

export const TRUSTED_AUDIT_GENESIS_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

const DEFAULT_DERIVATION_DOMAIN = 'serverless-security:audit-chain-anchor:v1';
const SUPPORTED_JOURNAL_MODES = new Set(['delete', 'truncate', 'persist']);
const SIDECAR_SUFFIXES = ['-wal', '-shm', '-journal', '-lock'];
const DETERMINISTIC_VERSION_KEY_RE = /^anchor-v\d+(?:[-_][a-z0-9]+)*$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;

export class VerifierFailureError extends Error {
  constructor(status, code, message, extra = {}) {
    super(message);
    this.name = 'VerifierFailureError';
    this.status = status; // 'FAILED' | 'UNRESOLVED'
    this.code = code;
    this.extra = extra;
  }
}

export function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b) || a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a.toLowerCase(), 'hex');
  const bufB = Buffer.from(b.toLowerCase(), 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function zeroBufferSafe(buf) {
  if (buf && Buffer.isBuffer(buf) && buf.length > 0) {
    buf.fill(0);
  }
}

export function computeRowIntegrityHash(row) {
  const ts = row.timestamp ?? row.created_at ?? '';
  const payload = `${ts}|${row.username}|${row.requested_function}|${row.calculated_risk}|${row.status}|${row.reason}|${row.prev_hash ?? ''}`;
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

export function computeLegacySnapshotSha256(rows) {
  const canonical = rows
    .map((r) => {
      const ts = r.timestamp ?? r.created_at ?? '';
      return `${r.id}|${ts}|${r.username}|${r.requested_function}|${r.calculated_risk}|${r.status}|${r.reason}|${r.integrity_hash ?? ''}|${r.prev_hash ?? ''}`;
    })
    .join('\n');
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function deriveAnchorHmacKey(secretInput, keyId, mode) {
  if (!Buffer.isBuffer(secretInput) || secretInput.length === 0) {
    throw new VerifierFailureError('UNRESOLVED', 'KEY_SECRET_EMPTY', 'Secret buffer must be non-empty.');
  }
  if (mode !== 'v1' && mode !== 'versioned') {
    throw new VerifierFailureError(
      'UNRESOLVED',
      'INVALID_KEY_DERIVATION_MODE',
      `Invalid key derivation mode '${String(mode)}'. Expected 'v1' or 'versioned'.`
    );
  }
  const domain =
    mode === 'v1' || keyId === 'anchor-v1'
      ? DEFAULT_DERIVATION_DOMAIN
      : `serverless-security:audit-chain-anchor:${keyId}`;
  return crypto.createHmac('sha256', secretInput).update(domain, 'utf8').digest('hex');
}

export function computeAnchorHmac(genesisHash, headId, headHash, recordCount, keyId, derivedHmacKey) {
  return crypto
    .createHmac('sha256', derivedHmacKey)
    .update(`${genesisHash}|${headId}|${headHash}|${recordCount}|${keyId}`, 'utf8')
    .digest('hex');
}

export function computeEpochHmac(epoch, derivedHmacKey) {
  const payload = [
    epoch.epochLabel,
    epoch.legacyCutoffMaxId,
    epoch.legacyRecordCount,
    epoch.legacySnapshotSha256,
    epoch.epochStartId,
    epoch.epochGenesisHash,
    epoch.createdBy,
    epoch.createdAt,
    epoch.keyId
  ].join('|');
  return crypto.createHmac('sha256', derivedHmacKey).update(payload, 'utf8').digest('hex');
}

/**
 * Parses --previous-keys / AUDIT_ANCHOR_PREVIOUS_KEYS without guessing derivation mode
 * for structured entries and rejecting duplicate or malformed entries.
 */
export function parsePreviousKeysRing(rawValue, ownedSecretBuffers) {
  const ring = new Map();
  if (rawValue === undefined || rawValue === null) return ring;
  if (typeof rawValue !== 'string') {
    throw new VerifierFailureError('UNRESOLVED', 'INVALID_PREVIOUS_KEYS_CONFIG', 'Previous keys config must be a string.');
  }
  const trimmed = rawValue.trim();
  if (!trimmed) return ring;

  const addEntry = (rawKeyId, rawSecret, rawMode = 'v1') => {
    const keyId = typeof rawKeyId === 'string' ? rawKeyId.trim() : '';
    const secret = typeof rawSecret === 'string' ? rawSecret.trim() : '';
    const mode = typeof rawMode === 'string' ? rawMode.trim().toLowerCase() : '';
    if (!keyId || !secret) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        'Previous key entry must have non-empty keyId and secret.'
      );
    }
    if (mode !== 'v1' && mode !== 'versioned') {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        `Previous key '${keyId}' has invalid derivation mode '${rawMode}'.`
      );
    }
    if (ring.has(keyId)) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'DUPLICATE_PREVIOUS_KEY_ID',
        `Duplicate previous key ID '${keyId}' detected in previous keys configuration.`
      );
    }
    const secretBuf = Buffer.from(secret, 'utf8');
    ownedSecretBuffers.push(secretBuf);
    ring.set(keyId, {
      keyId,
      mode,
      derivedKey: deriveAnchorHmacKey(secretBuf, keyId, mode)
    });
  };

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        'Malformed JSON in previous keys configuration.'
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        'Previous keys JSON configuration must be a plain object mapping keyId -> secret or { secret, mode }.'
      );
    }
    // Check raw duplicate keys in JSON text
    const rawKeyMatches = [...trimmed.matchAll(/"((?:[^"\\]|\\.)*)"\s*:/g)].map((m) => m[1]);
    const seenJsonKeys = new Set();
    for (const k of rawKeyMatches) {
      if (Object.prototype.hasOwnProperty.call(parsed, k)) {
        const normalized = k.trim();
        if (seenJsonKeys.has(normalized)) {
          throw new VerifierFailureError(
            'UNRESOLVED',
            'DUPLICATE_PREVIOUS_KEY_ID',
            `Duplicate JSON key ID '${normalized}' detected in previous keys configuration.`
          );
        }
        seenJsonKeys.add(normalized);
      }
    }

    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string') {
        addEntry(k, v, 'v1');
      } else if (v && typeof v === 'object' && !Array.isArray(v)) {
        addEntry(k, v.secret, v.mode || 'v1');
      } else {
        throw new VerifierFailureError(
          'UNRESOLVED',
          'INVALID_PREVIOUS_KEYS_CONFIG',
          `Previous key entry '${k}' has invalid value type.`
        );
      }
    }
    return ring;
  }

  for (const rawItem of trimmed.split(',')) {
    const clean = rawItem.trim();
    if (!clean) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        'Empty entry detected in comma-delimited previous keys configuration.'
      );
    }
    const sepIdx = clean.indexOf(':');
    if (sepIdx <= 0 || sepIdx === clean.length - 1) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_PREVIOUS_KEYS_CONFIG',
        'Comma-delimited previous keys entries must follow keyId:secret format.'
      );
    }
    const keyId = clean.slice(0, sepIdx);
    const secret = clean.slice(sepIdx + 1);
    addEntry(keyId, secret, 'v1');
  }

  return ring;
}

/**
 * Reads a secret cleanly from TTY without mutating stream-owned buffers,
 * isolating terminal restoration/cleanup steps so errors in one cleanup step
 * never skip pause(), listener removal, or buffer zeroization.
 *
 * Caller contract (CALLER_MUST_ZERO_IN_FINALLY):
 * The returned `secretBuffer` is newly allocated and owned by the caller,
 * who MUST zeroize it in a finally block.
 */
export async function readSecretFromTty(options = {}) {
  const inputStream = options.inputStream ?? process.stdin;
  const outputStream = options.outputStream ?? process.stderr;
  const promptText = options.prompt ?? 'Enter audit anchor secret (hidden): ';
  const ownedChunks = [];
  const cleanupErrors = [];

  let wasRaw = false;
  let wasPaused = false;
  let rawModeChanged = false;
  let resumed = false;
  let handler = null;

  const zeroAllOwnedBuffers = () => {
    for (const chunk of ownedChunks) {
      zeroBufferSafe(chunk);
    }
    ownedChunks.length = 0;
  };

  let rawResultBuf = null;
  let primaryError = null;

  try {
    if (!inputStream || !inputStream.isTTY) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'TTY_UNAVAILABLE',
        'Interactive TTY secret prompt requested, but stdin is not a TTY.'
      );
    }

    try {
      wasRaw = Boolean(inputStream.isRaw);
    } catch (err) {
      cleanupErrors.push(`Read isRaw failed: ${err?.message || String(err)}`);
    }

    try {
      wasPaused = typeof inputStream.isPaused === 'function' ? Boolean(inputStream.isPaused()) : false;
    } catch (err) {
      cleanupErrors.push(`Read isPaused failed: ${err?.message || String(err)}`);
    }

    if (outputStream && typeof outputStream.write === 'function') {
      outputStream.write(promptText);
    }

    if (typeof inputStream.setRawMode === 'function' && !wasRaw) {
      inputStream.setRawMode(true);
      rawModeChanged = true;
    }
    if (typeof inputStream.resume === 'function') {
      inputStream.resume();
      resumed = true;
    }

    rawResultBuf = await new Promise((resolve, reject) => {
      let settled = false;
      const failWith = (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      };
      const finishWithBuf = () => {
        if (settled) return;
        settled = true;
        const combined = Buffer.concat(ownedChunks);
        ownedChunks.push(combined);
        const trimmedStr = combined.toString('utf8').trim();
        const trimmedBuf = Buffer.from(trimmedStr, 'utf8');
        resolve(trimmedBuf);
      };

      const onError = (err) => {
        failWith(err instanceof Error ? err : new Error(String(err)));
      };

      const onEnd = () => {
        finishWithBuf();
      };

      const onData = (rawChunk) => {
        // Copy incoming chunk immediately; NEVER mutate stream-owned buffers
        const copied = Buffer.isBuffer(rawChunk)
          ? Buffer.from(rawChunk)
          : Buffer.from(String(rawChunk), 'utf8');
        ownedChunks.push(copied);

        for (let i = 0; i < copied.length; i++) {
          const byte = copied[i];
          if (byte === 3) {
            failWith(
              new VerifierFailureError('UNRESOLVED', 'TTY_ABORTED', 'Secret entry aborted by Ctrl+C.')
            );
            return;
          }
          if (byte === 4) {
            finishWithBuf();
            return;
          }
          if (byte === 10 || byte === 13) {
            if (outputStream && typeof outputStream.write === 'function') {
              outputStream.write('\n');
            }
            finishWithBuf();
            return;
          }
        }
      };

      handler = { onData, onError, onEnd };
      inputStream.on('data', onData);
      inputStream.on('error', onError);
      inputStream.on('end', onEnd);
    });
  } catch (err) {
    primaryError = err;
  } finally {
    if (handler && inputStream) {
      try {
        if (typeof inputStream.removeListener === 'function') {
          inputStream.removeListener('data', handler.onData);
          inputStream.removeListener('error', handler.onError);
          inputStream.removeListener('end', handler.onEnd);
        } else if (typeof inputStream.off === 'function') {
          inputStream.off('data', handler.onData);
          inputStream.off('error', handler.onError);
          inputStream.off('end', handler.onEnd);
        }
      } catch (err) {
        cleanupErrors.push(`removeListener failed: ${err?.message || String(err)}`);
      }
    }

    try {
      if (rawModeChanged && inputStream && typeof inputStream.setRawMode === 'function') {
        inputStream.setRawMode(Boolean(wasRaw));
      }
    } catch (err) {
      cleanupErrors.push(`setRawMode restore failed: ${err?.message || String(err)}`);
    }

    try {
      if ((resumed || wasPaused) && inputStream && typeof inputStream.pause === 'function') {
        inputStream.pause();
      }
    } catch (err) {
      cleanupErrors.push(`pause restore failed: ${err?.message || String(err)}`);
    }

    try {
      zeroAllOwnedBuffers();
    } catch (err) {
      cleanupErrors.push(`zero owned buffers failed: ${err?.message || String(err)}`);
    }
  }

  if (primaryError) {
    if (rawResultBuf) {
      zeroBufferSafe(rawResultBuf);
    }
    if (cleanupErrors.length > 0 && typeof primaryError === 'object') {
      primaryError.cleanupErrors = cleanupErrors;
    }
    throw primaryError;
  }

  if (cleanupErrors.length > 0) {
    if (rawResultBuf) {
      zeroBufferSafe(rawResultBuf);
    }
    throw new VerifierFailureError(
      'FAILED',
      'TTY_CLEANUP_FAILED',
      `TTY cleanup failed: ${cleanupErrors.join('; ')}`,
      { cleanupErrors }
    );
  }

  return {
    secretBuffer: rawResultBuf, // CALLER_MUST_ZERO_IN_FINALLY
    ownershipContract: 'CALLER_MUST_ZERO_IN_FINALLY',
    cleanupErrors
  };
}

export async function readSecretFromStdin(inputStream = process.stdin) {
  const ownedChunks = [];
  try {
    const buf = await new Promise((resolve, reject) => {
      const onData = (rawChunk) => {
        const copy = Buffer.isBuffer(rawChunk)
          ? Buffer.from(rawChunk)
          : Buffer.from(String(rawChunk), 'utf8');
        ownedChunks.push(copy);
      };
      const onError = (err) => reject(err);
      const onEnd = () => {
        const joined = Buffer.concat(ownedChunks);
        ownedChunks.push(joined);
        const trimmed = Buffer.from(joined.toString('utf8').trim(), 'utf8');
        resolve(trimmed);
      };
      inputStream.on('data', onData);
      inputStream.on('error', onError);
      inputStream.on('end', onEnd);
    });
    return {
      secretBuffer: buf, // CALLER_MUST_ZERO_IN_FINALLY
      ownershipContract: 'CALLER_MUST_ZERO_IN_FINALLY'
    };
  } finally {
    for (const c of ownedChunks) zeroBufferSafe(c);
  }
}

function getDefaultFsOps() {
  return {
    lstatSync: fs.lstatSync,
    realpathSync: fs.realpathSync,
    existsSync: fs.existsSync,
    openSync: fs.openSync,
    fstatSync: fs.fstatSync,
    readSync: fs.readSync,
    closeSync: fs.closeSync,
    readdirSync: fs.readdirSync,
    readlinkSync: fs.readlinkSync,
    readFileSync: fs.readFileSync,
    statSync: fs.statSync,
    platform: process.platform
  };
}

function checkSidecarPresence(resolvedDbPath, fsOps) {
  const present = [];
  for (const suffix of SIDECAR_SUFFIXES) {
    const candidate = `${resolvedDbPath}${suffix}`;
    try {
      if (fsOps.existsSync(candidate)) {
        present.push(candidate);
      }
    } catch {
      present.push(`${candidate} (unreadable)`);
    }
  }
  return present;
}

function openAndHashPinnedDatabaseFile(targetPath, fsOps) {
  let lstatRes;
  try {
    lstatRes = fsOps.lstatSync(targetPath);
  } catch (err) {
    throw new VerifierFailureError(
      'UNRESOLVED',
      'DB_STAT_FAILED',
      `Failed to lstat target database path: ${err?.message || String(err)}`
    );
  }

  if (lstatRes.isSymbolicLink()) {
    throw new VerifierFailureError(
      'UNRESOLVED',
      'SYMLINK_REJECTED',
      `Database path '${targetPath}' is a symbolic link; O_NOFOLLOW verification rejects symlinks.`
    );
  }

  const realResolvedPath = fsOps.realpathSync(targetPath);
  if (realResolvedPath !== path.resolve(targetPath)) {
    throw new VerifierFailureError(
      'UNRESOLVED',
      'PATH_ALIAS_OR_SYMLINK_DETECTED',
      `Target path '${targetPath}' resolved to '${realResolvedPath}'.`
    );
  }

  // Validate parent directories are not symlinks either
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  let closed = false;
  try {
    fd = fsOps.openSync(realResolvedPath, flags);
    const fstat = fsOps.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'NOT_REGULAR_FILE',
        `Target database '${realResolvedPath}' is not a regular file.`
      );
    }

    const hash = crypto.createHash('sha256');
    const chunk = Buffer.alloc(65536);
    try {
      let bytesRead = 0;
      let offset = 0;
      do {
        bytesRead = fsOps.readSync(fd, chunk, 0, chunk.length, offset);
        if (bytesRead > 0) {
          hash.update(chunk.subarray(0, bytesRead));
          offset += bytesRead;
        }
      } while (bytesRead > 0);
    } finally {
      zeroBufferSafe(chunk);
    }

    const sidecars = checkSidecarPresence(realResolvedPath, fsOps);

    return {
      resolvedPath: realResolvedPath,
      dev: Number(fstat.dev),
      ino: Number(fstat.ino),
      size: Number(fstat.size),
      mtimeMs: Number(fstat.mtimeMs),
      sha256: hash.digest('hex'),
      sidecars,
      fdClosed: true // will close in finally
    };
  } finally {
    if (fd !== null) {
      fsOps.closeSync(fd);
      closed = true;
    }
    if (!closed && fd !== null) {
      throw new VerifierFailureError('FAILED', 'PINNED_FD_CLOSE_FAILED', 'Pinned file descriptor failed to close.');
    }
  }
}

/**
 * Inspects /proc/self/fd on Linux with double-readlink bracketing around statSync
 * and checks fdinfo flags access mode (O_RDONLY === 0).
 *
 * Explicit limitation: /proc/self/fd is a process-level file descriptor table
 * correlation check, NOT a C-level sqlite3_file_control ownership proof.
 */
function sampleLinuxProcSelfFd(pinnedDev, pinnedIno, resolvedPath, fsOps) {
  const limitationNote =
    'Process-level /proc/self/fd correlation only; does not constitute C-level sqlite3_file_control ownership proof.';

  if (fsOps.platform !== 'linux') {
    return {
      supported: false,
      reason: 'NON_LINUX_PLATFORM',
      matches: [],
      limitationNote
    };
  }

  let fdNames;
  try {
    fdNames = fsOps.readdirSync('/proc/self/fd');
  } catch (err) {
    return {
      supported: false,
      reason: `PROC_FD_UNREADABLE: ${err?.message || String(err)}`,
      matches: [],
      limitationNote
    };
  }

  const matches = [];
  let ambiguityDetected = false;
  let ambiguityReason = null;

  for (const name of fdNames) {
    if (!/^\d+$/.test(name)) continue;
    const fdNum = Number(name);
    const linkPath = `/proc/self/fd/${name}`;
    const infoPath = `/proc/self/fdinfo/${name}`;

    try {
      const targetBefore = fsOps.readlinkSync(linkPath);
      const st = fsOps.statSync(linkPath);
      const targetAfter = fsOps.readlinkSync(linkPath);

      if (targetBefore !== targetAfter) {
        if (targetBefore === resolvedPath || targetAfter === resolvedPath) {
          ambiguityDetected = true;
          ambiguityReason = `Descriptor ${fdNum} target changed during readlink bracketing.`;
        }
        continue;
      }

      if (Number(st.dev) === pinnedDev && Number(st.ino) === pinnedIno) {
        let accessMode = null;
        let flagsOctal = null;
        try {
          const infoText = fsOps.readFileSync(infoPath, 'utf8');
          const m = infoText.match(/^flags:\s*([0-7]+)/m);
          if (m) {
            flagsOctal = m[1];
            accessMode = parseInt(flagsOctal, 8) & 3;
          }
        } catch {
          ambiguityDetected = true;
          ambiguityReason = `Unable to read fdinfo flags for descriptor ${fdNum}.`;
        }
        matches.push({
          fd: fdNum,
          target: targetBefore,
          dev: Number(st.dev),
          ino: Number(st.ino),
          flagsOctal,
          accessMode,
          isReadOnly: accessMode === 0
        });
      }
    } catch {
      // Transient FD closed during enumeration (e.g., opendir handle itself); skip
    }
  }

  return {
    supported: true,
    reason: ambiguityReason,
    ambiguityDetected,
    matches,
    limitationNote
  };
}

function evaluateProcFdLifecycle({ before, t1, t2, t3, resolvedPath }) {
  const limitationNote =
    'Process-level /proc/self/fd correlation only; does not constitute C-level sqlite3_file_control ownership proof.';

  if (!before.supported || !t1.supported || !t2.supported || !t3.supported) {
    return {
      status: 'UNSUPPORTED_PLATFORM_NO_PROC_FD',
      verified: false,
      newFd: null,
      limitationNote,
      detail: before.reason || t1.reason || t2.reason || t3.reason || '/proc/self/fd unavailable'
    };
  }

  if (before.ambiguityDetected || t1.ambiguityDetected || t2.ambiguityDetected || t3.ambiguityDetected) {
    return {
      status: 'AMBIGUOUS_FD_IDENTITY',
      verified: false,
      newFd: null,
      limitationNote,
      detail:
        before.reason ||
        t1.reason ||
        t2.reason ||
        t3.reason ||
        'Concurrent descriptor mutation observed in /proc/self/fd.'
    };
  }

  if (before.matches.length > 0 || t3.matches.length > 0) {
    return {
      status: 'AMBIGUOUS_PREEXISTING_OR_LEAKED_FD',
      verified: false,
      newFd: null,
      limitationNote,
      detail: `Unexpected descriptors matching target inode before open (${before.matches.length}) or after close (${t3.matches.length}).`
    };
  }

  if (t1.matches.length !== 1 || t2.matches.length !== 1) {
    return {
      status: 'AMBIGUOUS_FD_COUNT',
      verified: false,
      newFd: null,
      limitationNote,
      detail: `Expected exactly 1 open descriptor matching target inode during verification; observed T1=${t1.matches.length}, T2=${t2.matches.length}.`
    };
  }

  const fd1 = t1.matches[0];
  const fd2 = t2.matches[0];
  if (fd1.fd !== fd2.fd) {
    return {
      status: 'AMBIGUOUS_FD_REUSE',
      verified: false,
      newFd: null,
      limitationNote,
      detail: `Descriptor number changed between T1 (${fd1.fd}) and T2 (${fd2.fd}).`
    };
  }

  if (!fd1.isReadOnly || !fd2.isReadOnly) {
    return {
      status: 'NON_READONLY_DESCRIPTOR_FLAGS',
      verified: false,
      newFd: fd1.fd,
      limitationNote,
      detail: `Descriptor ${fd1.fd} accessMode=${fd1.accessMode} is not O_RDONLY (0).`
    };
  }

  if (fd1.target !== resolvedPath || fd2.target !== resolvedPath) {
    return {
      status: 'FD_PATH_MISMATCH',
      verified: false,
      newFd: fd1.fd,
      limitationNote,
      detail: `Descriptor ${fd1.fd} target '${fd1.target}' differs from resolved path '${resolvedPath}'.`
    };
  }

  return {
    status: 'CORROBORATED_LINUX_FD_LIFECYCLE',
    verified: true,
    newFd: fd1.fd,
    limitationNote,
    detail: `Observed single newly opened O_RDONLY descriptor fd=${fd1.fd} across T1/T2 and closed by T3.`
  };
}

function safeReadDbIsOpen(db) {
  if (!db) return false;
  try {
    return Boolean(db.isOpen);
  } catch {
    return null; // Unknown / getter threw
  }
}

function safeReadDbIsTransaction(db) {
  if (!db) return false;
  try {
    return Boolean(db.isTransaction);
  } catch {
    return null;
  }
}

function validateSchemaStrict(db) {
  const tableRows = db
    .prepare("SELECT name FROM sqlite_master WHERE type='table'")
    .all()
    .map((r) => String(r.name));
  const tables = new Set(tableRows);

  if (!tables.has('audit_events')) {
    throw new VerifierFailureError(
      'FAILED',
      'SCHEMA_MISSING_AUDIT_EVENTS',
      'Required table audit_events does not exist.'
    );
  }

  const getCols = (tableName) =>
    new Set(
      db
        .prepare(`PRAGMA table_info(${tableName})`)
        .all()
        .map((c) => String(c.name || '').toLowerCase())
    );

  const auditCols = getCols('audit_events');
  const requiredAuditCols = [
    'id',
    'timestamp',
    'created_at',
    'username',
    'requested_function',
    'calculated_risk',
    'status',
    'reason',
    'integrity_hash',
    'prev_hash'
  ];
  for (const col of requiredAuditCols) {
    if (!auditCols.has(col)) {
      throw new VerifierFailureError(
        'FAILED',
        'SCHEMA_MISSING_COLUMN',
        `Table audit_events is missing required column '${col}'.`
      );
    }
  }

  const hasAnchorTable = tables.has('audit_chain_anchor');
  if (hasAnchorTable) {
    const anchorCols = getCols('audit_chain_anchor');
    for (const col of [
      'id',
      'genesis_hash',
      'head_id',
      'head_hash',
      'record_count',
      'anchor_hmac',
      'key_id',
      'previous_key_id',
      'rotated_at',
      'updated_at'
    ]) {
      if (!anchorCols.has(col)) {
        throw new VerifierFailureError(
          'FAILED',
          'SCHEMA_MISSING_ANCHOR_COLUMN',
          `Table audit_chain_anchor is missing required column '${col}'.`
        );
      }
    }
  }

  const hasEpochsTable = tables.has('audit_ledger_epochs');
  if (hasEpochsTable) {
    const epochCols = getCols('audit_ledger_epochs');
    for (const col of [
      'id',
      'epoch_label',
      'legacy_cutoff_max_id',
      'legacy_record_count',
      'legacy_snapshot_sha256',
      'epoch_start_id',
      'epoch_genesis_hash',
      'created_by',
      'created_at',
      'key_id',
      'epoch_hmac'
    ]) {
      if (!epochCols.has(col)) {
        throw new VerifierFailureError(
          'FAILED',
          'SCHEMA_MISSING_EPOCH_COLUMN',
          `Table audit_ledger_epochs is missing required column '${col}'.`
        );
      }
    }
  }

  return { hasAnchorTable, hasEpochsTable };
}

function validateAuditRowFields(r) {
  const idNum = Number(r.id);
  if (!Number.isInteger(idNum) || idNum <= 0) {
    return { valid: false, reason: 'MALFORMED_RECORD', detail: `Invalid row id '${String(r.id)}'.` };
  }
  if (typeof r.username !== 'string' || typeof r.requested_function !== 'string') {
    return { valid: false, reason: 'MALFORMED_RECORD', detail: `Row #${idNum} has non-string username or requested_function.` };
  }
  if (typeof r.calculated_risk !== 'number' || !Number.isFinite(r.calculated_risk)) {
    return { valid: false, reason: 'MALFORMED_RECORD', detail: `Row #${idNum} has invalid calculated_risk.` };
  }
  if (r.status !== 'ALLOWED' && r.status !== 'BLOCKED') {
    return { valid: false, reason: 'MALFORMED_RECORD', detail: `Row #${idNum} has invalid status '${String(r.status)}'.` };
  }
  if (typeof r.reason !== 'string') {
    return { valid: false, reason: 'MALFORMED_RECORD', detail: `Row #${idNum} has non-string reason.` };
  }
  if (!HEX64_RE.test(String(r.integrity_hash ?? '')) || !HEX64_RE.test(String(r.prev_hash ?? ''))) {
    return { valid: false, reason: 'INVALID_FORMAT', detail: `Row #${idNum} missing or invalid 64-hex hash.` };
  }
  return { valid: true };
}

function verifyContiguousChainSegment(rows, expectedFirstPrevHash, requireTrustedFirstPrevHash) {
  const findings = [];
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const rowId = Number(r.id);
    const fieldCheck = validateAuditRowFields(r);
    if (!fieldCheck.valid) {
      findings.push({ id: Number.isFinite(rowId) ? rowId : 0, reason: fieldCheck.reason, detail: fieldCheck.detail });
      continue;
    }

    const expectedHash = computeRowIntegrityHash(r);
    if (!safeHexEqual(String(r.integrity_hash), expectedHash)) {
      findings.push({
        id: rowId,
        reason: 'HASH_MISMATCH',
        detail: `Stored SHA-256 digest does not match row #${rowId} contents.`
      });
      continue;
    }

    if (i === 0) {
      if (requireTrustedFirstPrevHash && !safeHexEqual(String(r.prev_hash), expectedFirstPrevHash)) {
        findings.push({
          id: rowId,
          reason: requireTrustedFirstPrevHash === 'EPOCH' ? 'EPOCH_BOUNDARY_MISMATCH' : 'GENESIS_MISMATCH',
          detail: `Segment start row #${rowId} prev_hash does not match expected boundary hash.`
        });
      }
    } else {
      const prevRow = rows[i - 1];
      if (!safeHexEqual(String(r.prev_hash), String(prevRow.integrity_hash))) {
        findings.push({
          id: rowId,
          reason: 'CHAIN_LINK_BREAK',
          detail: `prev_hash mismatch after id ${prevRow.id}.`
        });
        continue;
      }

      const prevTsMs = Date.parse(prevRow.timestamp || prevRow.created_at);
      const curTsMs = Date.parse(r.timestamp || r.created_at);
      if (Number.isFinite(prevTsMs) && Number.isFinite(curTsMs) && curTsMs + 1000 < prevTsMs) {
        findings.push({
          id: rowId,
          reason: 'ORDER_ANOMALY',
          detail: `Timestamp regression at id ${rowId} relative to id ${prevRow.id}.`
        });
      }
    }
  }
  return findings;
}

function resolveKeyForTarget({
  targetKeyId,
  explicitKeyId,
  explicitKeyDerivation,
  primarySecretBuffer,
  primaryDerivedKey,
  previousKeysRing,
  allowVersionedMasterDerivation
}) {
  if (!targetKeyId) {
    return { status: 'UNRESOLVED', reason: 'MISSING_KEY_ID', derivedKey: null };
  }

  if (explicitKeyId && targetKeyId === explicitKeyId) {
    if (!primaryDerivedKey) {
      return { status: 'UNRESOLVED', reason: 'PRIMARY_SECRET_UNAVAILABLE', derivedKey: null };
    }
    return { status: 'RESOLVED', reason: 'PRIMARY_EXPLICIT_KEY', derivedKey: primaryDerivedKey };
  }

  if (previousKeysRing.has(targetKeyId)) {
    return { status: 'RESOLVED', reason: 'PREVIOUS_KEYS_RING', derivedKey: previousKeysRing.get(targetKeyId).derivedKey };
  }

  if (
    allowVersionedMasterDerivation &&
    DETERMINISTIC_VERSION_KEY_RE.test(targetKeyId) &&
    primarySecretBuffer &&
    explicitKeyDerivation === 'versioned'
  ) {
    return {
      status: 'RESOLVED',
      reason: 'EXPLICIT_DETERMINISTIC_VERSIONED_MASTER',
      derivedKey: deriveAnchorHmacKey(primarySecretBuffer, targetKeyId, 'versioned')
    };
  }

  return {
    status: 'UNRESOLVED',
    reason: `KEY_NOT_FOUND_IN_SUPPLIED_PROVENANCE:${targetKeyId}`,
    derivedKey: null
  };
}

/**
 * Core isolated, read-only P1 verification engine.
 * Final report is built strictly AFTER cleanup and post-run stability checks.
 */
export async function verifyAuditDatabase(options = {}, hooks = {}) {
  const fsOps = { ...getDefaultFsOps(), ...(hooks.fsOps || {}) };
  const DbCtor = hooks.DatabaseSync || DatabaseSync;

  const ownedSecretBuffers = [];
  const cleanupErrors = [];
  const findings = [];
  const unresolvedReasons = [];

  let primarySecretBuffer = null;
  let primaryDerivedKey = null;
  let previousKeysRing = new Map();
  let db = null;
  let retainedConnectionRef = null;
  let dbCloseAttempted = false;
  let dbConnectionClosed = false;
  let dbStillOpen = false;
  let transactionCompleted = false;
  let queryOnlyEnforced = false;
  let journalMode = null;
  let preBaseline = null;
  let postBaseline = null;
  let procFdBefore = null;
  let procFdT1 = null;
  let procFdT2 = null;
  let procFdT3 = null;
  let fdIdentity = {
    status: 'NOT_RUN',
    verified: false,
    newFd: null,
    limitationNote: 'Process-level /proc/self/fd correlation only; does not constitute C-level sqlite3_file_control ownership proof.'
  };
  let startDataVersion = null;
  let endDataVersion = null;
  let stabilityStatus = 'UNKNOWN';
  let caughtFailure = null;

  let summary = {
    totalRows: 0,
    epochCount: 0,
    verifiedEpochs: 0,
    anchorPresent: false,
    anchorVerified: false,
    anchorKeyId: null,
    legacyOnlyLedger: false
  };

  try {
    if (!options.dbPath || typeof options.dbPath !== 'string' || !options.dbPath.trim()) {
      throw new VerifierFailureError('UNRESOLVED', 'MISSING_DB_PATH', 'Required --db=<path> argument is missing.');
    }

    const explicitKeyId =
      typeof options.keyId === 'string' && options.keyId.trim() ? options.keyId.trim() : null;
    const explicitKeyDerivation =
      typeof options.keyDerivation === 'string' && options.keyDerivation.trim()
        ? options.keyDerivation.trim().toLowerCase()
        : null;

    if (explicitKeyDerivation !== null && explicitKeyDerivation !== 'v1' && explicitKeyDerivation !== 'versioned') {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'INVALID_KEY_DERIVATION_MODE',
        `Unsupported --key-derivation '${options.keyDerivation}'. Must be 'v1' or 'versioned'.`
      );
    }

    previousKeysRing = parsePreviousKeysRing(options.previousKeys, ownedSecretBuffers);
    if (explicitKeyId && previousKeysRing.has(explicitKeyId)) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'DUPLICATE_KEY_ID_ACROSS_PRIMARY_AND_PREVIOUS',
        `Key ID '${explicitKeyId}' appears in both --key-id and --previous-keys.`
      );
    }

    // 1. Pre-run pinned hash + sidecar absence check
    preBaseline = openAndHashPinnedDatabaseFile(path.resolve(options.dbPath), fsOps);
    if (preBaseline.sidecars.length > 0) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'SIDECAR_FILES_PRESENT_PRE_RUN',
        `SQLite sidecar files detected before verification: ${preBaseline.sidecars.join(', ')}`
      );
    }

    // 2. Acquire BeforeOpen /proc/self/fd baseline
    procFdBefore = sampleLinuxProcSelfFd(preBaseline.dev, preBaseline.ino, preBaseline.resolvedPath, fsOps);

    // 3. Open read-only SQLite connection
    db = new DbCtor(preBaseline.resolvedPath, { readOnly: true, timeout: 0 });
    dbConnectionClosed = false;
    dbStillOpen = safeReadDbIsOpen(db) !== false;

    // 4. Enforce query_only & check journal_mode + db.location()
    db.exec('PRAGMA query_only = ON;');
    const qoRow = db.prepare('PRAGMA query_only;').get();
    queryOnlyEnforced = Number(qoRow?.query_only) === 1;
    if (!queryOnlyEnforced) {
      throw new VerifierFailureError(
        'FAILED',
        'QUERY_ONLY_NOT_ENFORCED',
        'Failed to enforce PRAGMA query_only = ON on SQLite connection.'
      );
    }

    const jmRow = db.prepare('PRAGMA journal_mode;').get();
    journalMode = String(jmRow?.journal_mode || '').toLowerCase();
    if (!SUPPORTED_JOURNAL_MODES.has(journalMode)) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'UNSUPPORTED_JOURNAL_MODE',
        `Unsupported SQLite journal_mode '${journalMode}'. Only delete/truncate/persist are permitted for cold read-only verification.`
      );
    }

    const reportedLocation = typeof db.location === 'function' ? db.location('main') : null;
    if (!reportedLocation || fsOps.realpathSync(reportedLocation) !== preBaseline.resolvedPath) {
      throw new VerifierFailureError(
        'UNRESOLVED',
        'SQLITE_LOCATION_MISMATCH',
        `SQLite main database location '${String(reportedLocation)}' differs from pinned path '${preBaseline.resolvedPath}'.`
      );
    }

    // 5. Capture T1 /proc/self/fd right after opening SQLite
    procFdT1 = sampleLinuxProcSelfFd(preBaseline.dev, preBaseline.ino, preBaseline.resolvedPath, fsOps);

    // 6. Read snapshot inside single DEFERRED transaction bracketed by PRAGMA data_version
    db.exec('BEGIN DEFERRED;');
    let schemaInfo;
    let auditRows;
    let anchorRows;
    let epochRows;

    try {
      const dvStartRow = db.prepare('PRAGMA data_version;').get();
      startDataVersion = Number(dvStartRow?.data_version ?? -1);

      schemaInfo = validateSchemaStrict(db);
      auditRows = db
        .prepare(
          `SELECT id, timestamp, created_at, username, requested_function, calculated_risk, status, reason, integrity_hash, prev_hash
           FROM audit_events ORDER BY id ASC`
        )
        .all();

      anchorRows = schemaInfo.hasAnchorTable
        ? db.prepare('SELECT * FROM audit_chain_anchor ORDER BY id ASC').all()
        : [];
      epochRows = schemaInfo.hasEpochsTable
        ? db.prepare('SELECT * FROM audit_ledger_epochs ORDER BY id ASC').all()
        : [];

      const dvEndRow = db.prepare('PRAGMA data_version;').get();
      endDataVersion = Number(dvEndRow?.data_version ?? -1);

      db.exec('COMMIT;');
      transactionCompleted = safeReadDbIsTransaction(db) === false;
    } finally {
      if (safeReadDbIsTransaction(db) === true) {
        try {
          db.exec('ROLLBACK;');
        } catch (rbErr) {
          cleanupErrors.push(`Inner ROLLBACK failed: ${rbErr?.message || String(rbErr)}`);
        }
      }
    }

    // 7. Capture T2 /proc/self/fd after transaction before close
    procFdT2 = sampleLinuxProcSelfFd(preBaseline.dev, preBaseline.ino, preBaseline.resolvedPath, fsOps);

    // 8. Close SQLite connection WITHOUT discarding handle if close fails or DB remains open
    if (db) {
      dbCloseAttempted = true;
      try {
        db.close();
      } catch (closeErr) {
        cleanupErrors.push(
          `DB close failed: ${closeErr?.message || String(closeErr)}${safeReadDbIsOpen(db) === true ? ' (DB_STILL_OPEN_AFTER_CLOSE_ERROR)' : ''}`
        );
      }

      const openAfterFirstClose = safeReadDbIsOpen(db);
      if (openAfterFirstClose === false) {
        dbConnectionClosed = true;
        dbStillOpen = false;
        db = null; // Clear reference ONLY after confirmed closed
      } else {
        dbConnectionClosed = false;
        dbStillOpen = true;
        retainedConnectionRef = db;
      }
    }

    // 9. Capture T3 /proc/self/fd after close
    procFdT3 = sampleLinuxProcSelfFd(preBaseline.dev, preBaseline.ino, preBaseline.resolvedPath, fsOps);
    fdIdentity = evaluateProcFdLifecycle({
      before: procFdBefore,
      t1: procFdT1,
      t2: procFdT2,
      t3: procFdT3,
      resolvedPath: preBaseline.resolvedPath
    });

    if (!fdIdentity.verified) {
      unresolvedReasons.push({ code: fdIdentity.status, detail: fdIdentity.detail });
    }

    // 10. Validate anchor cardinality and cryptographic material requirements
    summary.totalRows = auditRows.length;
    summary.epochCount = epochRows.length;
    if (anchorRows.length > 1) {
      throw new VerifierFailureError(
        'FAILED',
        'MULTIPLE_ANCHOR_ROWS',
        `audit_chain_anchor contains ${anchorRows.length} rows; expected at most 1.`
      );
    }

    const anchor = anchorRows[0] || null;
    summary.anchorPresent = Boolean(anchor);
    summary.anchorKeyId = anchor?.key_id ? String(anchor.key_id).trim() : null;

    if (auditRows.length === 0) {
      if (!options.allowEmptyLedger) {
        unresolvedReasons.push({
          code: 'EMPTY_LEDGER',
          detail: 'audit_events contains 0 rows and --allow-empty-ledger was not passed.'
        });
      }
      if (anchor) {
        findings.push({
          id: 0,
          reason: 'ANCHOR_ON_EMPTY_LEDGER',
          detail: 'audit_chain_anchor exists while audit_events is empty.'
        });
      }
    }

    const hmacVerificationRequired = Boolean(anchor || epochRows.length > 0);
    if (hmacVerificationRequired) {
      if (!explicitKeyId) {
        unresolvedReasons.push({
          code: 'KEY_PROVENANCE_MISSING',
          detail: 'Explicit --key-id is required whenever anchor or epoch HMAC verification applies.'
        });
      }
      if (!explicitKeyDerivation) {
        unresolvedReasons.push({
          code: 'KEY_DERIVATION_REQUIRED',
          detail: 'Explicit --key-derivation=v1|versioned is required whenever anchor or epoch HMAC verification applies.'
        });
      }

      if (anchor && explicitKeyId && String(anchor.key_id || '').trim() !== explicitKeyId) {
        unresolvedReasons.push({
          code: 'PRIMARY_KEY_ID_MISMATCH_WITH_DB_ANCHOR',
          detail: `Explicit --key-id '${explicitKeyId}' does not match DB anchor key_id '${String(anchor.key_id || '')}'.`
        });
      }

      if (explicitKeyId && explicitKeyDerivation && unresolvedReasons.length === 0) {
        if (typeof hooks.readSecret === 'function') {
          const res = await hooks.readSecret();
          primarySecretBuffer = Buffer.isBuffer(res) ? Buffer.from(res) : Buffer.from(res.secretBuffer);
          ownedSecretBuffers.push(primarySecretBuffer);
        } else if (options.secret !== undefined) {
          primarySecretBuffer = Buffer.isBuffer(options.secret)
            ? Buffer.from(options.secret)
            : Buffer.from(String(options.secret).trim(), 'utf8');
          ownedSecretBuffers.push(primarySecretBuffer);
        } else if (options.keyStdin) {
          const res = await readSecretFromStdin(hooks.stdinStream || process.stdin);
          primarySecretBuffer = res.secretBuffer;
          ownedSecretBuffers.push(primarySecretBuffer);
        } else if (options.allowEnvSecret && process.env.AUDIT_ANCHOR_KEY?.trim()) {
          primarySecretBuffer = Buffer.from(process.env.AUDIT_ANCHOR_KEY.trim(), 'utf8');
          ownedSecretBuffers.push(primarySecretBuffer);
        } else if (!options.noPrompt) {
          const res = await readSecretFromTty({
            inputStream: hooks.ttyInput || process.stdin,
            outputStream: hooks.ttyOutput || process.stderr
          });
          primarySecretBuffer = res.secretBuffer;
          ownedSecretBuffers.push(primarySecretBuffer);
        } else {
          unresolvedReasons.push({
            code: 'PRIMARY_SECRET_UNAVAILABLE',
            detail: 'No primary audit anchor secret supplied and interactive prompting is disabled.'
          });
        }

        if (primarySecretBuffer && primarySecretBuffer.length === 0) {
          unresolvedReasons.push({
            code: 'KEY_SECRET_EMPTY',
            detail: 'Supplied primary audit anchor secret is empty.'
          });
        } else if (primarySecretBuffer) {
          primaryDerivedKey = deriveAnchorHmacKey(primarySecretBuffer, explicitKeyId, explicitKeyDerivation);
        }
      }
    }

    // 11. Strict monotonic ID validation on all audit_events rows
    for (let i = 0; i < auditRows.length; i++) {
      const id = Number(auditRows[i].id);
      if (!Number.isInteger(id) || id <= 0) {
        findings.push({ id: 0, reason: 'MALFORMED_RECORD', detail: `Non-positive or non-integer id at index ${i}.` });
      } else if (i > 0 && id <= Number(auditRows[i - 1].id)) {
        findings.push({
          id,
          reason: 'NON_MONOTONIC_ID',
          detail: `Row id ${id} is not strictly greater than preceding id ${auditRows[i - 1].id}.`
        });
      }
    }

    // 12. Epoch verification (all epochs in chronological order)
    if (epochRows.length > 0) {
      const seenEpochLabels = new Set();
      const seenCutoffs = new Set();

      for (let eIdx = 0; eIdx < epochRows.length; eIdx++) {
        const ep = epochRows[eIdx];
        const epId = Number(ep.id);
        const cutoffMaxId = Number(ep.legacy_cutoff_max_id);
        const legacyCount = Number(ep.legacy_record_count);
        const epochStartId = Number(ep.epoch_start_id);
        const epochLabel = String(ep.epoch_label || '').trim();
        const epochKeyId = String(ep.key_id || '').trim();

        if (
          !Number.isInteger(epId) ||
          epId <= 0 ||
          !epochLabel ||
          !Number.isInteger(cutoffMaxId) ||
          cutoffMaxId <= 0 ||
          !Number.isInteger(legacyCount) ||
          legacyCount <= 0 ||
          !HEX64_RE.test(String(ep.legacy_snapshot_sha256 || '')) ||
          !HEX64_RE.test(String(ep.epoch_hmac || '')) ||
          !HEX64_RE.test(String(ep.epoch_genesis_hash || '')) ||
          !Number.isInteger(epochStartId) ||
          epochStartId < 0 ||
          !epochKeyId
        ) {
          findings.push({
            id: Number.isFinite(epId) ? epId : 0,
            reason: 'MALFORMED_EPOCH_RECORD',
            detail: `Epoch row #${ep.id} contains malformed fields.`
          });
          continue;
        }

        if (seenEpochLabels.has(epochLabel)) {
          findings.push({
            id: epId,
            reason: 'DUPLICATE_EPOCH_LABEL',
            detail: `Duplicate epoch_label '${epochLabel}' found.`
          });
        }
        seenEpochLabels.add(epochLabel);

        if (seenCutoffs.has(cutoffMaxId)) {
          findings.push({
            id: epId,
            reason: 'DUPLICATE_EPOCH_CUTOFF',
            detail: `Duplicate legacy_cutoff_max_id (${cutoffMaxId}).`
          });
        }
        seenCutoffs.add(cutoffMaxId);

        if (eIdx > 0) {
          const prevEp = epochRows[eIdx - 1];
          if (epId <= Number(prevEp.id) || cutoffMaxId <= Number(prevEp.legacy_cutoff_max_id)) {
            findings.push({
              id: epId,
              reason: 'NON_MONOTONIC_EPOCH',
              detail: `Epoch #${epId} regresses or duplicates previous epoch #${prevEp.id}.`
            });
          }
        }

        // Verify legacy snapshot <= cutoffMaxId
        const legacySlice = auditRows.filter((r) => Number(r.id) <= cutoffMaxId);
        const computedSnap = computeLegacySnapshotSha256(legacySlice);
        if (
          legacySlice.length !== legacyCount ||
          !safeHexEqual(computedSnap, String(ep.legacy_snapshot_sha256))
        ) {
          findings.push({
            id: cutoffMaxId,
            reason: 'LEGACY_SNAPSHOT_TAMPERED',
            detail: `Epoch [${epochLabel}] legacy slice count=${legacySlice.length} (expected ${legacyCount}) or SHA-256 mismatch.`
          });
        }

        // Verify epoch HMAC
        const epKeyResolution = resolveKeyForTarget({
          targetKeyId: epochKeyId,
          explicitKeyId,
          explicitKeyDerivation,
          primarySecretBuffer,
          primaryDerivedKey,
          previousKeysRing,
          allowVersionedMasterDerivation: Boolean(options.allowVersionedMasterDerivation)
        });
        if (epKeyResolution.status !== 'RESOLVED') {
          unresolvedReasons.push({
            code: 'EPOCH_KEY_UNRESOLVED',
            detail: `Cannot resolve key_id '${epochKeyId}' for epoch [${epochLabel}]: ${epKeyResolution.reason}`
          });
        } else {
          const expectedEpHmac = computeEpochHmac(
            {
              epochLabel,
              legacyCutoffMaxId: cutoffMaxId,
              legacyRecordCount: legacyCount,
              legacySnapshotSha256: String(ep.legacy_snapshot_sha256),
              epochStartId,
              epochGenesisHash: String(ep.epoch_genesis_hash),
              createdBy: String(ep.created_by),
              createdAt: String(ep.created_at),
              keyId: epochKeyId
            },
            epKeyResolution.derivedKey
          );
          if (!safeHexEqual(String(ep.epoch_hmac), expectedEpHmac)) {
            findings.push({
              id: epId,
              reason: 'EPOCH_HMAC_MISMATCH',
              detail: `Epoch [${epochLabel}] HMAC signature mismatch.`
            });
          } else {
            summary.verifiedEpochs++;
          }
        }

        // Verify modern chain segment immediately following this epoch up to next epoch cutoff (if any)
        const nextCutoff = eIdx + 1 < epochRows.length ? Number(epochRows[eIdx + 1].legacy_cutoff_max_id) : Infinity;
        const segmentRows = auditRows.filter((r) => Number(r.id) > cutoffMaxId && Number(r.id) <= nextCutoff);

        if (segmentRows.length === 0) {
          const isLastEpoch = eIdx === epochRows.length - 1;
          if (isLastEpoch && epochStartId === 0 && safeHexEqual(String(ep.epoch_genesis_hash), TRUSTED_AUDIT_GENESIS_HASH)) {
            summary.legacyOnlyLedger = true;
          } else if (epochStartId > 0) {
            findings.push({
              id: epochStartId,
              reason: 'EPOCH_BOUNDARY_MISMATCH',
              detail: `Epoch [${epochLabel}] specifies epoch_start_id=${epochStartId}, but zero modern rows exist in segment.`
            });
          }
        } else {
          const firstRow = segmentRows[0];
          if (
            Number(firstRow.id) !== epochStartId ||
            !safeHexEqual(String(firstRow.prev_hash), String(ep.epoch_genesis_hash))
          ) {
            findings.push({
              id: Number(firstRow.id),
              reason: 'EPOCH_BOUNDARY_MISMATCH',
              detail: `Segment start row #${firstRow.id} mismatch with epoch [${epochLabel}] boundary (startId=${epochStartId}).`
            });
          }
          findings.push(...verifyContiguousChainSegment(segmentRows, String(ep.epoch_genesis_hash), 'EPOCH'));
        }
      }
    } else if (auditRows.length > 0) {
      // Full-ledger verification from TRUSTED_AUDIT_GENESIS_HASH
      findings.push(...verifyContiguousChainSegment(auditRows, TRUSTED_AUDIT_GENESIS_HASH, 'GENESIS'));
    }

    // 13. Anchor verification
    if (auditRows.length > 0 && !anchor && !options.allowMissingAnchor) {
      unresolvedReasons.push({
        code: 'ANCHOR_MISSING',
        detail: 'audit_events is non-empty but audit_chain_anchor row id=1 is missing.'
      });
    } else if (anchor) {
      const aHeadId = Number(anchor.head_id);
      const aCount = Number(anchor.record_count);
      const aKeyId = anchor.key_id ? String(anchor.key_id).trim() : '';

      if (
        Number(anchor.id) !== 1 ||
        !Number.isInteger(aHeadId) ||
        aHeadId <= 0 ||
        !Number.isInteger(aCount) ||
        aCount <= 0 ||
        !HEX64_RE.test(String(anchor.genesis_hash || '')) ||
        !HEX64_RE.test(String(anchor.head_hash || '')) ||
        !HEX64_RE.test(String(anchor.anchor_hmac || '')) ||
        !aKeyId
      ) {
        findings.push({
          id: 0,
          reason: 'MALFORMED_ANCHOR_RECORD',
          detail: 'audit_chain_anchor contains malformed fields.'
        });
      } else {
        if (!safeHexEqual(String(anchor.genesis_hash), TRUSTED_AUDIT_GENESIS_HASH)) {
          findings.push({
            id: aHeadId,
            reason: 'GENESIS_MISMATCH',
            detail: 'audit_chain_anchor.genesis_hash does not match trusted genesis hash.'
          });
        }

        const anchorKeyRes = resolveKeyForTarget({
          targetKeyId: aKeyId,
          explicitKeyId,
          explicitKeyDerivation,
          primarySecretBuffer,
          primaryDerivedKey,
          previousKeysRing,
          allowVersionedMasterDerivation: Boolean(options.allowVersionedMasterDerivation)
        });

        if (anchorKeyRes.status !== 'RESOLVED') {
          unresolvedReasons.push({
            code: 'ANCHOR_KEY_UNRESOLVED',
            detail: `Unable to resolve anchor key_id '${aKeyId}': ${anchorKeyRes.reason}`
          });
        } else {
          const expectedAnchorHmac = computeAnchorHmac(
            String(anchor.genesis_hash),
            aHeadId,
            String(anchor.head_hash),
            aCount,
            aKeyId,
            anchorKeyRes.derivedKey
          );

          let matched = safeHexEqual(String(anchor.anchor_hmac), expectedAnchorHmac);

          if (
            !matched &&
            options.allowLegacy4PartAnchor &&
            aKeyId === 'anchor-v1' &&
            !anchor.previous_key_id &&
            !anchor.rotated_at
          ) {
            const legacy4 = crypto
              .createHmac('sha256', anchorKeyRes.derivedKey)
              .update(`${anchor.genesis_hash}|${aHeadId}|${anchor.head_hash}|${aCount}`, 'utf8')
              .digest('hex');
            matched = safeHexEqual(String(anchor.anchor_hmac), legacy4);
          }

          if (!matched) {
            findings.push({
              id: aHeadId,
              reason: 'ANCHOR_HMAC_MISMATCH',
              detail: `Anchor HMAC verification failed for key_id='${aKeyId}'.`
            });
          } else {
            summary.anchorVerified = true;
          }
        }

        if (auditRows.length < aCount) {
          findings.push({
            id: aHeadId,
            reason: 'TAIL_TRUNCATION',
            detail: `Ledger count (${auditRows.length}) is below anchor record_count (${aCount}).`
          });
        } else if (auditRows.length > aCount) {
          findings.push({
            id: Number(auditRows[auditRows.length - 1].id),
            reason: 'UNTRACKED_INSERTION',
            detail: `Ledger count (${auditRows.length}) exceeds anchor record_count (${aCount}).`
          });
        }

        if (auditRows.length > 0) {
          const headRow = auditRows[auditRows.length - 1];
          if (
            Number(headRow.id) !== aHeadId ||
            !safeHexEqual(String(headRow.integrity_hash), String(anchor.head_hash))
          ) {
            findings.push({
              id: Number(headRow.id),
              reason: 'HEAD_HASH_MISMATCH',
              detail: `Current head (${headRow.id}) differs from anchor head (${aHeadId}).`
            });
          }
        }
      }
    }
  } catch (err) {
    caughtFailure = err;
  } finally {
    // Guaranteed cleanup retry for any open/retained DB handle
    const handleToCheck = db || retainedConnectionRef;
    if (handleToCheck) {
      if (safeReadDbIsTransaction(handleToCheck) === true) {
        try {
          handleToCheck.exec('ROLLBACK;');
        } catch (rbErr) {
          cleanupErrors.push(`Final ROLLBACK failed: ${rbErr?.message || String(rbErr)}`);
        }
      }
      if (safeReadDbIsOpen(handleToCheck) !== false) {
        dbCloseAttempted = true;
        try {
          handleToCheck.close();
        } catch (closeErr) {
          cleanupErrors.push(`Final DB close retry failed: ${closeErr?.message || String(closeErr)}`);
        }
      }
      const openState = safeReadDbIsOpen(handleToCheck);
      if (openState === false) {
        dbConnectionClosed = true;
        dbStillOpen = false;
        db = null;
        retainedConnectionRef = null;
      } else {
        dbConnectionClosed = false;
        dbStillOpen = true;
        retainedConnectionRef = handleToCheck;
      }
    }

    // Zeroize every owned secret buffer cleanly
    for (const buf of ownedSecretBuffers) {
      try {
        zeroBufferSafe(buf);
      } catch (zErr) {
        cleanupErrors.push(`Buffer zeroization failed: ${zErr?.message || String(zErr)}`);
      }
    }
    primarySecretBuffer = null;

    // Post-run file stability check strictly AFTER cleanup
    if (preBaseline) {
      try {
        postBaseline = openAndHashPinnedDatabaseFile(preBaseline.resolvedPath, fsOps);
        const sameInode = postBaseline.dev === preBaseline.dev && postBaseline.ino === preBaseline.ino;
        const sameHash = postBaseline.sha256 === preBaseline.sha256;
        const noSidecars = postBaseline.sidecars.length === 0;
        const dvMatches =
          startDataVersion === null || endDataVersion === null || startDataVersion === endDataVersion;

        if (sameInode && sameHash && noSidecars && dvMatches) {
          stabilityStatus = 'UNCHANGED';
        } else {
          stabilityStatus = 'MODIFIED_OR_CONCURRENT_ACTIVITY';
          unresolvedReasons.push({
            code: 'DATABASE_STABILITY_CHANGED',
            detail: `sameInode=${sameInode}, sameHash=${sameHash}, sidecars=${postBaseline.sidecars.length}, dvStart=${startDataVersion}, dvEnd=${endDataVersion}`
          });
        }
      } catch (postErr) {
        stabilityStatus = 'UNKNOWN';
        cleanupErrors.push(`Post-run stability check failed: ${postErr?.message || String(postErr)}`);
      }
    }
  }

  // Final status synthesis strictly AFTER finally cleanup completes
  const secretBuffersZeroed = cleanupErrors.every((e) => !e.includes('Buffer zeroization failed'));
  const cleanupOk =
    cleanupErrors.length === 0 &&
    !dbStillOpen &&
    (!dbCloseAttempted || dbConnectionClosed) &&
    secretBuffersZeroed;

  let executionStatus = 'COMPLETED';
  let auditIntegrityStatus = 'VERIFIED';
  let exitCode = 0;

  if (caughtFailure) {
    if (caughtFailure instanceof VerifierFailureError && caughtFailure.status === 'UNRESOLVED') {
      executionStatus = 'UNRESOLVED';
      auditIntegrityStatus = 'UNRESOLVED';
      unresolvedReasons.push({ code: caughtFailure.code, detail: caughtFailure.message });
    } else {
      executionStatus = 'FAILED';
      auditIntegrityStatus = 'FAILED';
      findings.push({
        id: 0,
        reason: caughtFailure?.code || 'VERIFIER_EXECUTION_ERROR',
        detail: caughtFailure?.message || String(caughtFailure)
      });
    }
    exitCode = 1;
  }

  if (!cleanupOk || dbStillOpen || (dbCloseAttempted && !dbConnectionClosed)) {
    executionStatus = 'FAILED';
    auditIntegrityStatus = 'FAILED';
    exitCode = 1;
  } else if (findings.length > 0) {
    auditIntegrityStatus = 'FAILED';
    exitCode = 1;
  } else if (
    unresolvedReasons.length > 0 ||
    stabilityStatus !== 'UNCHANGED' ||
    !fdIdentity.verified ||
    !transactionCompleted ||
    !queryOnlyEnforced
  ) {
    if (auditIntegrityStatus !== 'FAILED') {
      auditIntegrityStatus = 'UNRESOLVED';
    }
    exitCode = 1;
  }

  return {
    EXECUTION_STATUS: executionStatus,
    AUDIT_INTEGRITY_STATUS: auditIntegrityStatus,
    DATABASE_STABILITY_STATUS: stabilityStatus,
    exitCode,
    summary,
    findings,
    unresolvedReasons,
    securityControls: {
      readOnlyOpen: true,
      queryOnlyEnforced,
      journalMode,
      transactionCompleted,
      dbConnectionClosed: !dbStillOpen && (!dbCloseAttempted || dbConnectionClosed),
      dbStillOpen,
      connectionReferenceRetained: Boolean(retainedConnectionRef),
      secretBuffersZeroed,
      fdIdentity
    },
    stability: {
      scope: 'BOUNDED_STABILITY_CHECK_UNDER_QUIESCENT_WRITER_ASSUMPTION',
      startDataVersion,
      endDataVersion,
      preSha256: preBaseline?.sha256 || null,
      postSha256: postBaseline?.sha256 || null,
      preInode: preBaseline?.ino ?? null,
      postInode: postBaseline?.ino ?? null,
      limitations: [
        'Pre/post SHA-256 hashing and PRAGMA data_version verify quiescence across execution under a quiescent-writer assumption; they do not provide an OS-level atomic filesystem snapshot and cannot detect reverted external writes.'
      ]
    },
    cleanupErrors
  };
}

export function parseCliArgs(argv) {
  const opts = {
    dbPath: null,
    keyId: null,
    keyDerivation: null,
    previousKeys: undefined,
    allowLegacy4PartAnchor: false,
    allowVersionedMasterDerivation: false,
    allowEnvSecret: false,
    allowEmptyLedger: false,
    allowMissingAnchor: false,
    keyStdin: false,
    noPrompt: false,
    json: false
  };

  for (const arg of argv) {
    if (arg.startsWith('--db=')) opts.dbPath = arg.slice('--db='.length);
    else if (arg.startsWith('--key-id=')) opts.keyId = arg.slice('--key-id='.length);
    else if (arg.startsWith('--key-derivation=')) opts.keyDerivation = arg.slice('--key-derivation='.length);
    else if (arg.startsWith('--previous-keys=')) opts.previousKeys = arg.slice('--previous-keys='.length);
    else if (arg === '--allow-legacy-4part-anchor') opts.allowLegacy4PartAnchor = true;
    else if (arg === '--allow-versioned-master-derivation') opts.allowVersionedMasterDerivation = true;
    else if (arg === '--allow-env-secret') opts.allowEnvSecret = true;
    else if (arg === '--allow-empty-ledger') opts.allowEmptyLedger = true;
    else if (arg === '--allow-missing-anchor') opts.allowMissingAnchor = true;
    else if (arg === '--key-stdin') opts.keyStdin = true;
    else if (arg === '--no-prompt') opts.noPrompt = true;
    else if (arg === '--json') opts.json = true;
    else if (arg.startsWith('--')) {
      throw new VerifierFailureError('UNRESOLVED', 'UNKNOWN_CLI_FLAG', `Unknown option '${arg}'.`);
    }
  }
  return opts;
}

const isCliEntry = (() => {
  try {
    if (!process.argv[1]) return false;
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isCliEntry) {
  (async () => {
    let report;
    try {
      const opts = parseCliArgs(process.argv.slice(2));
      if (!opts.previousKeys && opts.allowEnvSecret && process.env.AUDIT_ANCHOR_PREVIOUS_KEYS) {
        opts.previousKeys = process.env.AUDIT_ANCHOR_PREVIOUS_KEYS;
      }
      report = await verifyAuditDatabase(opts);
    } catch (err) {
      report = {
        EXECUTION_STATUS: 'FAILED',
        AUDIT_INTEGRITY_STATUS: 'FAILED',
        DATABASE_STABILITY_STATUS: 'UNKNOWN',
        exitCode: 1,
        findings: [{ id: 0, reason: err?.code || 'CLI_ERROR', detail: err?.message || String(err) }],
        unresolvedReasons: []
      };
    }

    if (process.argv.includes('--json')) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`EXECUTION_STATUS=${report.EXECUTION_STATUS}`);
      console.log(`AUDIT_INTEGRITY_STATUS=${report.AUDIT_INTEGRITY_STATUS}`);
      console.log(`DATABASE_STABILITY_STATUS=${report.DATABASE_STABILITY_STATUS}`);
      if (report.findings?.length) {
        console.log('FINDINGS:', JSON.stringify(report.findings));
      }
      if (report.unresolvedReasons?.length) {
        console.log('UNRESOLVED:', JSON.stringify(report.unresolvedReasons));
      }
      if (report.cleanupErrors?.length) {
        console.log('CLEANUP_ERRORS:', JSON.stringify(report.cleanupErrors));
      }
    }
    process.exitCode = report.exitCode;
  })();
}
