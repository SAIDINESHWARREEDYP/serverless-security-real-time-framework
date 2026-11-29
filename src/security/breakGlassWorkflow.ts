import {
  HIGH_RISK_ADMIN_ACTIONS,
  HighRiskAdminAction,
  SecurityDbAdapter,
  base64DecodeBytes,
  constantTimeEqualStr,
  randomHexWeb,
  sha256HexWeb
} from './types.ts';
import { AdminAuditService, MainAuditForwarder } from './adminAuditService.ts';
import { AdminSessionManager } from '../durableObjects/AdminSessionDO.ts';

export const BREAK_GLASS_TTL_MS = 60 * 1000; // Strictly 60 seconds

export interface TrustedDeviceRecord {
  id: string;
  userId: string;
  username: string;
  deviceLabel: string;
  publicKeySpkiB64: string;
  keyFingerprint: string;
  keyAlgorithm: string;
  createdAt: string;
  lastUsedAt: string | null;
  revoked: boolean;
}

export interface BreakGlassRequestRecord {
  id: string;
  action: HighRiskAdminAction;
  targetResource: string;
  params: Record<string, any>;
  actionHash: string;
  nonce: string;
  requesterUserId: string;
  requesterUsername: string;
  requesterSessionId: string | null;
  challengePayload: string;
  status: 'PENDING' | 'APPROVED' | 'EXECUTED' | 'DENIED' | 'EXPIRED' | 'FAILED';
  createdAt: string;
  expiresAt: string;
  approvedDeviceId: string | null;
  approvedAt: string | null;
  executedAt: string | null;
  executionResult: Record<string, any> | null;
}

function canonicalSort(value: any): any {
  if (Array.isArray(value)) {
    return value.map(canonicalSort);
  }
  if (value && typeof value === 'object') {
    const sorted: Record<string, any> = {};
    for (const k of Object.keys(value).sort()) {
      if (value[k] !== undefined) {
        sorted[k] = canonicalSort(value[k]);
      }
    }
    return sorted;
  }
  return value;
}

export async function computeImmutableActionHash(input: {
  action: string;
  targetResource: string;
  params: Record<string, any>;
  requesterId: string;
  expiresAt: string;
  nonce: string;
}): Promise<string> {
  const canonical = JSON.stringify(
    canonicalSort({
      action: input.action,
      targetResource: input.targetResource,
      params: input.params || {},
      requesterId: input.requesterId,
      expiresAt: input.expiresAt,
      nonce: input.nonce
    })
  );
  return sha256HexWeb(canonical);
}

function mapDeviceRow(row: any): TrustedDeviceRecord {
  return {
    id: row.id,
    userId: row.user_id,
    username: row.username,
    deviceLabel: row.device_label,
    publicKeySpkiB64: row.public_key_spki_b64,
    keyFingerprint: row.key_fingerprint,
    keyAlgorithm: row.key_algorithm || 'ECDSA_P256_SHA256',
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at || null,
    revoked: Boolean(row.revoked)
  };
}

function mapBreakGlassRow(row: any): BreakGlassRequestRecord {
  let params: Record<string, any> = {};
  let execResult: Record<string, any> | null = null;
  try {
    params = row.params_json ? JSON.parse(row.params_json) : {};
  } catch {
    params = {};
  }
  try {
    execResult = row.execution_result_json ? JSON.parse(row.execution_result_json) : null;
  } catch {
    execResult = null;
  }
  return {
    id: row.id,
    action: row.action,
    targetResource: row.target_resource,
    params,
    actionHash: row.action_hash,
    nonce: row.nonce,
    requesterUserId: row.requester_user_id,
    requesterUsername: row.requester_username,
    requesterSessionId: row.requester_session_id || null,
    challengePayload: row.challenge_payload,
    status: row.status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    approvedDeviceId: row.approved_device_id || null,
    approvedAt: row.approved_at || null,
    executedAt: row.executed_at || null,
    executionResult: execResult
  };
}

export const BreakGlassWorkflow = {
  async registerSecondDevice(params: {
    db: SecurityDbAdapter;
    userId: string;
    username: string;
    deviceLabel: string;
    publicKeySpkiB64: string;
    ipAddress?: string | null;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{ success: boolean; status: number; device?: TrustedDeviceRecord; error?: string }> {
    const cleanLabel = params.deviceLabel.trim().slice(0, 80);
    if (!cleanLabel) {
      return { success: false, status: 400, error: 'Device label is required.' };
    }
    const cleanSpki = params.publicKeySpkiB64.trim();
    if (!cleanSpki || cleanSpki.length < 40) {
      return { success: false, status: 400, error: 'Valid WebCrypto ECDSA P-256 SPKI public key is required.' };
    }

    // Validate SPKI public key import with WebCrypto before persisting (private key never accepted or stored)
    let keyBytes: Uint8Array;
    try {
      keyBytes = base64DecodeBytes(cleanSpki);
      await crypto.subtle.importKey(
        'spki',
        keyBytes as BufferSource,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
    } catch {
      return {
        success: false,
        status: 400,
        error: 'Invalid ECDSA P-256 SPKI public key. Only WebCrypto P-256 public keys are accepted.'
      };
    }

    const fingerprint = (await sha256HexWeb(cleanSpki)).slice(0, 32);
    const id = `dev_${Date.now().toString(36)}_${randomHexWeb(4)}`;
    const nowIso = new Date().toISOString();

    await params.db
      .prepare(
        `INSERT INTO admin_trusted_devices (
          id, user_id, username, device_label, public_key_spki_b64, key_fingerprint, key_algorithm, created_at, revoked
        ) VALUES (?, ?, ?, ?, ?, ?, 'ECDSA_P256_SHA256', ?, 0)`
      )
      .bind(id, params.userId, params.username, cleanLabel, cleanSpki, fingerprint, nowIso)
      .run();

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.username,
        category: 'BREAK_GLASS',
        action: 'SECOND_DEVICE_REGISTERED',
        outcome: 'ALLOW',
        ipAddress: params.ipAddress,
        details: {
          deviceId: id,
          deviceLabel: cleanLabel,
          keyFingerprint: fingerprint
        }
      },
      params.forwardMainAudit
    );

    const row = await params.db.prepare('SELECT * FROM admin_trusted_devices WHERE id = ? LIMIT 1').bind(id).first<any>();
    return { success: true, status: 200, device: mapDeviceRow(row) };
  },

  async listDevices(db: SecurityDbAdapter, username?: string): Promise<TrustedDeviceRecord[]> {
    try {
      const res = username
        ? await db
            .prepare('SELECT * FROM admin_trusted_devices WHERE LOWER(username) = LOWER(?) ORDER BY created_at DESC')
            .bind(username)
            .all<any>()
        : await db
            .prepare('SELECT * FROM admin_trusted_devices ORDER BY created_at DESC')
            .all<any>();
      return (res?.results || []).map(mapDeviceRow);
    } catch {
      return [];
    }
  },

  async revokeDevice(params: {
    db: SecurityDbAdapter;
    deviceId: string;
    actorUsername: string;
    ipAddress?: string | null;
    forwardMainAudit?: MainAuditForwarder;
  }) {
    const nowIso = new Date().toISOString();
    const res = await params.db
      .prepare('UPDATE admin_trusted_devices SET revoked = 1, revoked_at = ? WHERE id = ? AND revoked = 0')
      .bind(nowIso, params.deviceId)
      .run();
    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'BREAK_GLASS',
        action: 'SECOND_DEVICE_REVOKED',
        outcome: 'REVOKED',
        ipAddress: params.ipAddress,
        details: { deviceId: params.deviceId }
      },
      params.forwardMainAudit
    );
    return { success: Number(res?.changes || 0) > 0 };
  },

  async initiateChallenge(params: {
    db: SecurityDbAdapter;
    action: string;
    targetResource: string;
    params?: Record<string, any>;
    requesterUserId: string;
    requesterUsername: string;
    requesterSessionId?: string | null;
    ipAddress?: string | null;
    ttlMs?: number;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{ success: boolean; status: number; request?: BreakGlassRequestRecord; error?: string }> {
    const cleanAction = params.action.trim().toUpperCase() as HighRiskAdminAction;
    if (!HIGH_RISK_ADMIN_ACTIONS.has(cleanAction)) {
      return {
        success: false,
        status: 400,
        error: `Unsupported Break-Glass action '${params.action}'.`
      };
    }
    const cleanTarget = params.targetResource.trim();
    if (!cleanTarget) {
      return { success: false, status: 400, error: 'Target resource is required.' };
    }

    // Verify at least one active non-revoked second device is registered for this admin
    const activeDev = await params.db
      .prepare(
        'SELECT id FROM admin_trusted_devices WHERE LOWER(username) = LOWER(?) AND revoked = 0 LIMIT 1'
      )
      .bind(params.requesterUsername)
      .first<any>();
    if (!activeDev) {
      return {
        success: false,
        status: 400,
        error: 'Register at least one trusted second device (WebCrypto ECDSA P-256 public key) before initiating a Break-Glass workflow.'
      };
    }

    // Optional AdminSessionDO check if sessionId supplied
    if (params.requesterSessionId) {
      const sessCheck = await AdminSessionManager.verifyAndTouchSession({
        db: params.db,
        sessionId: params.requesterSessionId,
        requireFreshAuth: true,
        ipAddress: params.ipAddress,
        forwardMainAudit: params.forwardMainAudit
      });
      if (!sessCheck.valid) {
        return {
          success: false,
          status: sessCheck.status,
          error: sessCheck.error || 'Admin session check failed prior to Break-Glass initiation.'
        };
      }
    }

    const nowMs = Date.now();
    const ttl = Math.max(5_000, Math.min(BREAK_GLASS_TTL_MS, params.ttlMs ?? BREAK_GLASS_TTL_MS));
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttl).toISOString();
    const nonce = randomHexWeb(16);
    const requestId = `bgr_${nowMs.toString(36)}_${randomHexWeb(4)}`;
    const normalizedParams = params.params || {};

    const actionHash = await computeImmutableActionHash({
      action: cleanAction,
      targetResource: cleanTarget,
      params: normalizedParams,
      requesterId: params.requesterUserId,
      expiresAt,
      nonce
    });

    const challengePayload = `breakglass:v1:${requestId}:${actionHash}:${nonce}:${expiresAt}`;

    await params.db
      .prepare(
        `INSERT INTO break_glass_requests (
          id, action, target_resource, params_json, action_hash, nonce,
          requester_user_id, requester_username, requester_session_id,
          challenge_payload, status, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)`
      )
      .bind(
        requestId,
        cleanAction,
        cleanTarget,
        JSON.stringify(canonicalSort(normalizedParams)),
        actionHash,
        nonce,
        params.requesterUserId,
        params.requesterUsername,
        params.requesterSessionId || null,
        challengePayload,
        createdAt,
        expiresAt
      )
      .run();

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.requesterUsername,
        category: 'BREAK_GLASS',
        action: `INITIATE_${cleanAction}`,
        outcome: 'ALLOW',
        ipAddress: params.ipAddress,
        sessionId: params.requesterSessionId || null,
        actionHash,
        details: {
          requestId,
          targetResource: cleanTarget,
          expiresAt,
          ttlSeconds: Math.round(ttl / 1000)
        }
      },
      params.forwardMainAudit
    );

    const createdRow = await params.db
      .prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1')
      .bind(requestId)
      .first<any>();
    return { success: true, status: 200, request: mapBreakGlassRow(createdRow) };
  },

  async approveWithSecondDeviceSignature(params: {
    db: SecurityDbAdapter;
    requestId: string;
    deviceId: string;
    signatureB64: string;
    signedActionHash?: string;
    actorUsername: string;
    ipAddress?: string | null;
    nowMs?: number;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{ success: boolean; status: number; request?: BreakGlassRequestRecord; errorCode?: string; error?: string }> {
    const row = await params.db
      .prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1')
      .bind(params.requestId)
      .first<any>();

    if (!row) {
      return { success: false, status: 404, errorCode: 'BREAK_GLASS_NOT_FOUND', error: 'Break-Glass challenge not found.' };
    }

    const reqRec = mapBreakGlassRow(row);
    const nowMs = params.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();

    if (reqRec.status !== 'PENDING') {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `APPROVE_REPLAY_${reqRec.action}`,
          outcome: 'DENY',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, status: reqRec.status, reason: 'Replay or non-pending status' }
        },
        params.forwardMainAudit
      );
      return {
        success: false,
        status: 409,
        errorCode: 'BREAK_GLASS_NOT_PENDING',
        error: `Break-Glass challenge is already '${reqRec.status}' and cannot be re-approved.`
      };
    }

    if (Date.parse(reqRec.expiresAt) <= nowMs) {
      await params.db
        .prepare("UPDATE break_glass_requests SET status = 'EXPIRED' WHERE id = ? AND status = 'PENDING'")
        .bind(reqRec.id)
        .run();

      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `EXPIRED_${reqRec.action}`,
          outcome: 'EXPIRED',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, expiresAt: reqRec.expiresAt }
        },
        params.forwardMainAudit
      );
      return {
        success: false,
        status: 410,
        errorCode: 'BREAK_GLASS_EXPIRED',
        error: 'Break-Glass 60-second challenge window expired. Initiate a fresh challenge.'
      };
    }

    if (params.signedActionHash && !constantTimeEqualStr(params.signedActionHash, reqRec.actionHash)) {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `HASH_MISMATCH_${reqRec.action}`,
          outcome: 'DENY',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, reason: 'Supplied actionHash does not match bound challenge hash' }
        },
        params.forwardMainAudit
      );
      return {
        success: false,
        status: 403,
        errorCode: 'BREAK_GLASS_ACTION_HASH_MISMATCH',
        error: 'Action hash mismatch detected. Approval aborted.'
      };
    }

    const devRow = await params.db
      .prepare('SELECT * FROM admin_trusted_devices WHERE id = ? AND revoked = 0 LIMIT 1')
      .bind(params.deviceId)
      .first<any>();

    if (!devRow) {
      return {
        success: false,
        status: 403,
        errorCode: 'TRUSTED_DEVICE_INVALID',
        error: 'Second device is missing or revoked.'
      };
    }

    if (devRow.user_id !== reqRec.requesterUserId && devRow.username.toLowerCase() !== reqRec.requesterUsername.toLowerCase()) {
      return {
        success: false,
        status: 403,
        errorCode: 'TRUSTED_DEVICE_OWNER_MISMATCH',
        error: 'Approving second device does not belong to the requesting administrator.'
      };
    }

    // Cryptographically verify ECDSA P-256 SHA-256 signature over canonical challengePayload
    let signatureValid = false;
    try {
      const pubKeyBytes = base64DecodeBytes(devRow.public_key_spki_b64);
      const cryptoKey = await crypto.subtle.importKey(
        'spki',
        pubKeyBytes as BufferSource,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const payloadBytes = new TextEncoder().encode(reqRec.challengePayload);
      const sigBytes = base64DecodeBytes(params.signatureB64);
      signatureValid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        cryptoKey,
        sigBytes as BufferSource,
        payloadBytes as BufferSource
      );
    } catch {
      signatureValid = false;
    }

    if (!signatureValid) {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `INVALID_DEVICE_SIGNATURE_${reqRec.action}`,
          outcome: 'DENY',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, deviceId: params.deviceId, reason: 'ECDSA P-256 signature check failed' }
        },
        params.forwardMainAudit
      );
      return {
        success: false,
        status: 403,
        errorCode: 'BREAK_GLASS_INVALID_SIGNATURE',
        error: 'Cryptographic second-device ECDSA P-256 signature verification failed.'
      };
    }

    const upd = await params.db
      .prepare(
        `UPDATE break_glass_requests
         SET status = 'APPROVED', approved_device_id = ?, approver_signature_b64 = ?, approved_at = ?
         WHERE id = ? AND status = 'PENDING'`
      )
      .bind(devRow.id, params.signatureB64.trim(), nowIso, reqRec.id)
      .run();

    if (Number(upd?.changes || 0) === 0) {
      return {
        success: false,
        status: 409,
        errorCode: 'BREAK_GLASS_CONCURRENT_CONFLICT',
        error: 'Challenge state changed concurrently.'
      };
    }

    await params.db
      .prepare('UPDATE admin_trusted_devices SET last_used_at = ? WHERE id = ?')
      .bind(nowIso, devRow.id)
      .run();

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'BREAK_GLASS',
        action: `APPROVED_${reqRec.action}`,
        outcome: 'APPROVED',
        ipAddress: params.ipAddress,
        sessionId: reqRec.requesterSessionId,
        actionHash: reqRec.actionHash,
        details: {
          requestId: reqRec.id,
          deviceId: devRow.id,
          deviceLabel: devRow.device_label
        }
      },
      params.forwardMainAudit
    );

    const updated = await params.db.prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1').bind(reqRec.id).first<any>();
    return { success: true, status: 200, request: mapBreakGlassRow(updated) };
  },

  async denyChallenge(params: {
    db: SecurityDbAdapter;
    requestId: string;
    actorUsername: string;
    reason?: string;
    ipAddress?: string | null;
    forwardMainAudit?: MainAuditForwarder;
  }) {
    const row = await params.db.prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1').bind(params.requestId).first<any>();
    if (!row) return { success: false, status: 404, error: 'Break-Glass challenge not found.' };

    await params.db
      .prepare("UPDATE break_glass_requests SET status = 'DENIED' WHERE id = ? AND status IN ('PENDING', 'APPROVED')")
      .bind(params.requestId)
      .run();

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'BREAK_GLASS',
        action: `DENIED_${row.action}`,
        outcome: 'DENY',
        ipAddress: params.ipAddress,
        actionHash: row.action_hash,
        details: { requestId: params.requestId, reason: params.reason || 'Explicitly denied by operator' }
      },
      params.forwardMainAudit
    );

    return { success: true, status: 200 };
  },

  /**
   * Atomically validates approval, 60s expiry, immutable action_hash integrity,
   * active AdminSessionDO epoch/revocation state, and marks request EXECUTED (single-use).
   */
  async authorizeAndConsumeExecution(params: {
    db: SecurityDbAdapter;
    requestId: string;
    expectedAction?: HighRiskAdminAction;
    expectedTargetResource?: string;
    expectedParams?: Record<string, any>;
    actorUsername: string;
    sessionId?: string | null;
    ipAddress?: string | null;
    nowMs?: number;
    forwardMainAudit?: MainAuditForwarder;
  }): Promise<{
    authorized: boolean;
    status: number;
    errorCode?: string;
    error?: string;
    request?: BreakGlassRequestRecord;
  }> {
    const row = await params.db
      .prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1')
      .bind(params.requestId)
      .first<any>();

    if (!row) {
      return { authorized: false, status: 404, errorCode: 'BREAK_GLASS_NOT_FOUND', error: 'Break-Glass request not found.' };
    }

    const reqRec = mapBreakGlassRow(row);
    const nowMs = params.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();

    if (reqRec.status !== 'APPROVED') {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `EXECUTE_REJECTED_${reqRec.action}`,
          outcome: 'DENY',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, status: reqRec.status, reason: 'Request not in APPROVED state (replay or unapproved)' }
        },
        params.forwardMainAudit
      );
      return {
        authorized: false,
        status: reqRec.status === 'EXECUTED' ? 409 : 403,
        errorCode: reqRec.status === 'EXECUTED' ? 'BREAK_GLASS_REPLAY_REJECTED' : 'BREAK_GLASS_NOT_APPROVED',
        error:
          reqRec.status === 'EXECUTED'
            ? 'Replay Rejected: Break-Glass challenge nonce has already been consumed.'
            : `Break-Glass action cannot execute while status is '${reqRec.status}'.`
      };
    }

    if (Date.parse(reqRec.expiresAt) <= nowMs) {
      await params.db
        .prepare("UPDATE break_glass_requests SET status = 'EXPIRED' WHERE id = ? AND status = 'APPROVED'")
        .bind(reqRec.id)
        .run();
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `EXECUTE_EXPIRED_${reqRec.action}`,
          outcome: 'EXPIRED',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: { requestId: reqRec.id, expiresAt: reqRec.expiresAt }
        },
        params.forwardMainAudit
      );
      return {
        authorized: false,
        status: 410,
        errorCode: 'BREAK_GLASS_EXPIRED',
        error: 'Break-Glass challenge expired before execution.'
      };
    }

    // Recompute canonical action_hash from stored request AND any caller-supplied action/params to detect tampering
    const actionToVerify = params.expectedAction || reqRec.action;
    const targetToVerify = params.expectedTargetResource || reqRec.targetResource;
    const paramsToVerify = params.expectedParams !== undefined ? params.expectedParams : reqRec.params;
    const recomputedHash = await computeImmutableActionHash({
      action: actionToVerify,
      targetResource: targetToVerify,
      params: paramsToVerify,
      requesterId: reqRec.requesterUserId,
      expiresAt: reqRec.expiresAt,
      nonce: reqRec.nonce
    });

    if (!constantTimeEqualStr(recomputedHash, reqRec.actionHash)) {
      await AdminAuditService.record(
        params.db,
        {
          actorUsername: params.actorUsername,
          category: 'BREAK_GLASS',
          action: `TAMPER_DETECTED_${reqRec.action}`,
          outcome: 'DENY',
          ipAddress: params.ipAddress,
          actionHash: reqRec.actionHash,
          details: {
            requestId: reqRec.id,
            expectedHash: reqRec.actionHash,
            recomputedHash,
            reason: 'Action/parameter/target tampering detected prior to execution'
          }
        },
        params.forwardMainAudit
      );
      return {
        authorized: false,
        status: 403,
        errorCode: 'BREAK_GLASS_HASH_TAMPER_DETECTED',
        error: 'Action hash verification failed: request action or parameters do not match the signed Break-Glass payload.'
      };
    }

    // Re-check AdminSessionDO revocation & epoch right before executing
    const sessionIdToCheck = params.sessionId || reqRec.requesterSessionId;
    if (sessionIdToCheck) {
      const sessRes = await AdminSessionManager.verifyAndTouchSession({
        db: params.db,
        sessionId: sessionIdToCheck,
        ipAddress: params.ipAddress,
        nowMs,
        forwardMainAudit: params.forwardMainAudit
      });
      if (!sessRes.valid) {
        return {
          authorized: false,
          status: sessRes.status,
          errorCode: sessRes.errorCode,
          error: sessRes.error || 'Admin session revoked or expired prior to Break-Glass execution.'
        };
      }
    }

    const resultSummary = {
      executedBy: params.actorUsername,
      executedAt: nowIso,
      action: reqRec.action,
      targetResource: reqRec.targetResource,
      verifiedActionHash: reqRec.actionHash
    };

    const upd = await params.db
      .prepare(
        `UPDATE break_glass_requests
         SET status = 'EXECUTED', executed_at = ?, execution_result_json = ?
         WHERE id = ? AND status = 'APPROVED'`
      )
      .bind(nowIso, JSON.stringify(resultSummary), reqRec.id)
      .run();

    if (Number(upd?.changes || 0) === 0) {
      return {
        authorized: false,
        status: 409,
        errorCode: 'BREAK_GLASS_REPLAY_REJECTED',
        error: 'Replay Rejected: Break-Glass challenge already consumed.'
      };
    }

    await AdminAuditService.record(
      params.db,
      {
        actorUsername: params.actorUsername,
        category: 'BREAK_GLASS',
        action: `EXECUTED_${reqRec.action}`,
        outcome: 'ALLOW',
        ipAddress: params.ipAddress,
        sessionId: sessionIdToCheck || null,
        actionHash: reqRec.actionHash,
        details: resultSummary
      },
      params.forwardMainAudit
    );

    const updated = await params.db.prepare('SELECT * FROM break_glass_requests WHERE id = ? LIMIT 1').bind(reqRec.id).first<any>();
    return { authorized: true, status: 200, request: mapBreakGlassRow(updated) };
  },

  async listRequests(db: SecurityDbAdapter, limit = 30): Promise<BreakGlassRequestRecord[]> {
    const safeLimit = Math.max(1, Math.min(100, limit));
    try {
      const res = await db
        .prepare('SELECT * FROM break_glass_requests ORDER BY created_at DESC LIMIT ?')
        .bind(safeLimit)
        .all<any>();
      return (res?.results || []).map(mapBreakGlassRow);
    } catch {
      return [];
    }
  }
};
