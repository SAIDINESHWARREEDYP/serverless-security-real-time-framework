import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Shield,
  KeyRound,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  Trash2,
  Power,
  Radar,
  Lock,
  Play,
  XCircle
} from 'lucide-react';
import { AuthSession } from '../types.ts';
import { getAuthRequestHeaders, setActiveAdminSessionId } from '../utils/authTokenStore.ts';
import { useTheme } from '../context/ThemeContext.tsx';

interface AdminSecurityLayerPanelProps {
  currentSession: AuthSession | null;
  onAddTerminalLog?: (
    type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric',
    text: string
  ) => void;
  onRefreshParentData?: () => Promise<void> | void;
}

type LayerTab = 'perimeter' | 'sessions' | 'break-glass' | 'telemetry';

function arrayBufferToB64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export const AdminSecurityLayerPanel: React.FC<AdminSecurityLayerPanelProps> = ({
  currentSession,
  onAddTerminalLog,
  onRefreshParentData
}) => {
  const { isLight } = useTheme();
  const [activeTab, setActiveTab] = useState<LayerTab>('perimeter');
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Perimeter State
  const [adminHostname, setAdminHostname] = useState('admin.serverless-security.local');
  const [requireCfAccess, setRequireCfAccess] = useState(false);
  const [accessTeamDomain, setAccessTeamDomain] = useState('');
  const [accessAud, setAccessAud] = useState('');
  const [requireMtls, setRequireMtls] = useState(false);
  const [mtlsFingerprintsText, setMtlsFingerprintsText] = useState('');
  const [enforceHostIsolation, setEnforceHostIsolation] = useState(false);
  const [requireBreakGlass, setRequireBreakGlass] = useState(true);
  const [sessionTtlSeconds, setSessionTtlSeconds] = useState(900);
  const [idleTimeoutSeconds, setIdleTimeoutSeconds] = useState(300);
  const [panicEpoch, setPanicEpoch] = useState(1);
  const [requestHostname, setRequestHostname] = useState('');

  // AdminSessionDO State
  const [doSessions, setDoSessions] = useState<any[]>([]);
  const [activeDoSessionId, setActiveDoSessionId] = useState<string | null>(null);

  // BreakGlassWorkflow State
  const [devices, setDevices] = useState<any[]>([]);
  const [bgRequests, setBgRequests] = useState<any[]>([]);
  const [newDeviceLabel, setNewDeviceLabel] = useState('Admin Hardware Key (WebCrypto P-256)');
  const [bgAction, setBgAction] = useState<
    'ROTATE_MASTER_KEYS' | 'PURGE_COLD_STORAGE' | 'UPDATE_ADMIN_EMAIL' | 'GLOBAL_PANIC_REVOKE' | 'DELETE_USER' | 'DISABLE_PERIMETER_PROTECTION'
  >('ROTATE_MASTER_KEYS');
  const [bgTargetResource, setBgTargetResource] = useState('kms-master-ring-01');
  const [bgEmailParam, setBgEmailParam] = useState('');
  // Ephemeral in-memory second-device ECDSA P-256 private keys (never sent to backend or saved in storage)
  const devicePrivateKeysRef = useRef<Map<string, CryptoKey>>(new Map());
  const [localSignedKeyIds, setLocalSignedKeyIds] = useState<string[]>([]);

  // Audit & Honeypot State
  const [adminAuditLogs, setAdminAuditLogs] = useState<any[]>([]);
  const [auditCategoryFilter, setAuditCategoryFilter] = useState<string>('ALL');
  const [honeypotEvents, setHoneypotEvents] = useState<any[]>([]);

  const authHeaders = useCallback(
    (extra: Record<string, string> = {}) =>
      getAuthRequestHeaders({
        ...(currentSession?.token ? { Authorization: `Bearer ${currentSession.token}` } : {}),
        ...(activeDoSessionId ? { 'X-Admin-Session-ID': activeDoSessionId } : {}),
        ...extra
      }),
    [currentSession?.token, activeDoSessionId]
  );

  const loadAll = useCallback(async () => {
    if (!currentSession?.token) return;
    setLoading(true);
    try {
      const headers = authHeaders();
      const [perimRes, sessRes, devRes, reqRes, auditRes, hpRes] = await Promise.all([
        fetch('/api/admin/perimeter/config', { headers }),
        fetch('/api/admin/sessions', { headers }),
        fetch('/api/admin/break-glass/devices', { headers }),
        fetch('/api/admin/break-glass/requests', { headers }),
        fetch(`/api/admin/audit?category=${encodeURIComponent(auditCategoryFilter)}&limit=40`, { headers }),
        fetch('/api/admin/honeypot/events?limit=30', { headers })
      ]);

      if (perimRes.ok) {
        const d = await perimRes.json();
        if (d.config) {
          setAdminHostname(d.config.adminHostname || 'admin.serverless-security.local');
          setRequireCfAccess(Boolean(d.config.requireCloudflareAccess));
          setAccessTeamDomain(d.config.accessTeamDomain || '');
          setAccessAud(d.config.accessAud || '');
          setRequireMtls(Boolean(d.config.requireMtls));
          setMtlsFingerprintsText(Array.isArray(d.config.allowedMtlsFingerprints) ? d.config.allowedMtlsFingerprints.join(', ') : '');
          setEnforceHostIsolation(Boolean(d.config.enforceHostIsolation));
          setRequireBreakGlass(Boolean(d.config.requireBreakGlassForHighRisk));
          setSessionTtlSeconds(Number(d.config.sessionTtlSeconds || 900));
          setIdleTimeoutSeconds(Number(d.config.idleTimeoutSeconds || 300));
          setPanicEpoch(Number(d.config.panicRevocationEpoch || 1));
        }
        if (d.requestHostname) setRequestHostname(d.requestHostname);
      }
      if (sessRes.ok) {
        const d = await sessRes.json();
        if (typeof d.panicRevocationEpoch === 'number') setPanicEpoch(d.panicRevocationEpoch);
        if (Array.isArray(d.sessions)) setDoSessions(d.sessions);
      }
      if (devRes.ok) {
        const d = await devRes.json();
        if (Array.isArray(d.devices)) setDevices(d.devices);
      }
      if (reqRes.ok) {
        const d = await reqRes.json();
        if (Array.isArray(d.requests)) setBgRequests(d.requests);
      }
      if (auditRes.ok) {
        const d = await auditRes.json();
        if (Array.isArray(d.records)) setAdminAuditLogs(d.records);
      }
      if (hpRes.ok) {
        const d = await hpRes.json();
        if (Array.isArray(d.events)) setHoneypotEvents(d.events);
      }
    } catch {
      // ignore transient poll failures
    } finally {
      setLoading(false);
    }
  }, [currentSession?.token, authHeaders, auditCategoryFilter]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handler = (ev: Event) => {
      const t = (ev as CustomEvent)?.detail?.type;
      if (
        t === 'ADMIN_PERIMETER_UPDATED' ||
        t === 'ADMIN_PANIC_REVOKE' ||
        t === 'BREAK_GLASS_INITIATED' ||
        t === 'HONEYPOT_TRIGGERED'
      ) {
        loadAll();
      }
    };
    window.addEventListener('secops-realtime-update', handler);
    return () => window.removeEventListener('secops-realtime-update', handler);
  }, [loadAll]);

  const handleSavePerimeter = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyKey('save-perimeter');
    setNotice(null);
    try {
      const allowedMtlsFingerprints = mtlsFingerprintsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/admin/perimeter/config', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          adminHostname: adminHostname.trim(),
          requireCloudflareAccess: requireCfAccess,
          accessTeamDomain: accessTeamDomain.trim() || null,
          accessAud: accessAud.trim() || null,
          requireMtls,
          allowedMtlsFingerprints,
          enforceHostIsolation,
          requireBreakGlassForHighRisk: requireBreakGlass,
          sessionTtlSeconds,
          idleTimeoutSeconds
        })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        setNotice({ type: 'success', text: 'Admin perimeter & host isolation configuration saved.' });
        onAddTerminalLog?.('success', '[ADMIN PERIMETER] Updated Access, mTLS, and session lifecycle policy.');
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Failed to update perimeter settings.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Network error updating perimeter.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleValidatePerimeter = async () => {
    setBusyKey('validate-perimeter');
    setNotice(null);
    try {
      const res = await fetch('/api/admin/perimeter/validate', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' })
      });
      const d = await res.json();
      if (res.ok && d.validated) {
        setNotice({
          type: 'success',
          text: `Perimeter validated on host '${d.hostname}' · Revocation Epoch #${d.epoch}.`
        });
      } else {
        setNotice({ type: 'error', text: d.error || 'Perimeter check denied request.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Perimeter validation error.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleCreateDoSession = async () => {
    setBusyKey('create-do-sess');
    setNotice(null);
    try {
      const res = await fetch('/api/admin/sessions', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ttlSeconds: sessionTtlSeconds, idleSeconds: idleTimeoutSeconds })
      });
      const d = await res.json();
      if (res.ok && d.session?.id) {
        setActiveDoSessionId(d.session.id);
        setActiveAdminSessionId(d.session.id);
        setNotice({
          type: 'success',
          text: `Created AdminSessionDO session ${d.session.id} (15m max TTL, epoch #${d.session.revocationEpoch}).`
        });
        onAddTerminalLog?.('success', `[ADMIN DO SESSION] Issued short-lived session ${d.session.id}.`);
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Failed to create Admin DO session.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Error creating DO session.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleVerifyDoSession = async (sessionId: string) => {
    setBusyKey(`verify:${sessionId}`);
    setNotice(null);
    try {
      const res = await fetch('/api/admin/sessions/verify', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ sessionId, requireFreshAuth: true })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        setActiveDoSessionId(sessionId);
        setActiveAdminSessionId(sessionId);
        setNotice({ type: 'success', text: `Session ${sessionId} verified active at epoch #${d.currentEpoch}.` });
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Session verification rejected.' });
        await loadAll();
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Verification error.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeDoSession = async (sessionId: string) => {
    setBusyKey(`revoke:${sessionId}`);
    setNotice(null);
    try {
      const res = await fetch(`/api/admin/sessions/${encodeURIComponent(sessionId)}/revoke`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ reason: 'Revoked via Admin Security Console' })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        if (activeDoSessionId === sessionId) {
          setActiveDoSessionId(null);
          setActiveAdminSessionId(null);
        }
        setNotice({ type: 'success', text: `Session ${sessionId} revoked.` });
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Failed to revoke session.' });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handlePanicRevokeAll = async () => {
    setBusyKey('panic-all');
    setNotice(null);
    try {
      const res = await fetch('/api/admin/sessions/panic', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ reason: 'Global Panic Revocation triggered by Administrator' })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        setActiveDoSessionId(null);
        setActiveAdminSessionId(null);
        setPanicEpoch(d.newEpoch);
        setNotice({
          type: 'success',
          text: d.message || `Global Panic Revocation executed. Epoch bumped to #${d.newEpoch}.`
        });
        onAddTerminalLog?.('alert', `[PANIC REVOCATION] Epoch #${d.newEpoch} active; all admin DO sessions invalidated.`);
        await loadAll();
        await onRefreshParentData?.();
      } else {
        setNotice({ type: 'error', text: d.error || 'Panic revocation failed.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Panic revocation error.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRegisterWebCryptoDevice = async () => {
    setBusyKey('register-device');
    setNotice(null);
    try {
      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign', 'verify']
      );
      const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
      const publicKeySpkiB64 = arrayBufferToB64(spki);

      const res = await fetch('/api/admin/break-glass/devices', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          deviceLabel: newDeviceLabel.trim() || 'Second Device P-256 Key',
          publicKeySpkiB64
        })
      });
      const d = await res.json();
      if (res.ok && d.device?.id) {
        devicePrivateKeysRef.current.set(d.device.id, keyPair.privateKey);
        setLocalSignedKeyIds(Array.from(devicePrivateKeysRef.current.keys()));
        setNotice({
          type: 'success',
          text: `Registered second device [${d.device.deviceLabel}] (${d.device.keyFingerprint.slice(0, 12)}...). Private key held strictly in browser memory.`
        });
        onAddTerminalLog?.('success', `[BREAK-GLASS] Registered ECDSA P-256 second device ${d.device.id}.`);
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Failed to register P-256 device.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'WebCrypto P-256 key generation failed.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setBusyKey(`rev-dev:${deviceId}`);
    try {
      await fetch(`/api/admin/break-glass/devices/${encodeURIComponent(deviceId)}`, {
        method: 'DELETE',
        headers: authHeaders()
      });
      devicePrivateKeysRef.current.delete(deviceId);
      setLocalSignedKeyIds(Array.from(devicePrivateKeysRef.current.keys()));
      await loadAll();
    } finally {
      setBusyKey(null);
    }
  };

  const handleInitiateBreakGlass = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyKey('bg-initiate');
    setNotice(null);
    try {
      const params: Record<string, any> =
        bgAction === 'UPDATE_ADMIN_EMAIL' && bgEmailParam.trim()
          ? { newEmail: bgEmailParam.trim().toLowerCase() }
          : { requestedBy: currentSession?.user?.username || 'secops_admin' };
      const res = await fetch('/api/admin/break-glass/initiate', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          action: bgAction,
          targetResource: bgTargetResource.trim() || 'system-primary',
          params,
          sessionId: activeDoSessionId
        })
      });
      const d = await res.json();
      if (res.ok && d.request) {
        setNotice({
          type: 'success',
          text: `Break-Glass 60s challenge ${d.request.id} created (hash ${d.request.actionHash.slice(0, 12)}...). Approve with registered second device before expiry.`
        });
        onAddTerminalLog?.('alert', `[BREAK-GLASS] Initiated 60s challenge ${d.request.id} for ${bgAction}.`);
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Failed to initiate Break-Glass challenge.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Error initiating Break-Glass.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleApproveBreakGlassWithLocalKey = async (reqItem: any) => {
    const activeDevices = devices.filter(
      (dev) => !dev.revoked && devicePrivateKeysRef.current.has(dev.id)
    );
    if (activeDevices.length === 0) {
      setNotice({
        type: 'error',
        text: 'No active P-256 second-device private key is loaded in this browser session. Generate & Register a P-256 key first.'
      });
      return;
    }
    const chosenDevice = activeDevices[0];
    const privKey = devicePrivateKeysRef.current.get(chosenDevice.id)!;

    setBusyKey(`bg-approve:${reqItem.id}`);
    setNotice(null);
    try {
      const payloadBytes = new TextEncoder().encode(reqItem.challengePayload);
      const sigBuf = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        privKey,
        payloadBytes
      );
      const signatureB64 = arrayBufferToB64(sigBuf);

      const res = await fetch('/api/admin/break-glass/approve', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          requestId: reqItem.id,
          deviceId: chosenDevice.id,
          signatureB64,
          actionHash: reqItem.actionHash
        })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        setNotice({
          type: 'success',
          text: `Second-device ECDSA P-256 signature verified for ${reqItem.id}. Ready for single-use execution.`
        });
        await loadAll();
      } else {
        setNotice({ type: 'error', text: d.error || 'Second-device approval rejected.' });
      }
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Signing or approval error.' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleExecuteBreakGlass = async (reqItem: any) => {
    setBusyKey(`bg-exec:${reqItem.id}`);
    setNotice(null);
    try {
      const res = await fetch('/api/admin/break-glass/execute', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          requestId: reqItem.id,
          action: reqItem.action,
          targetResource: reqItem.targetResource,
          params: reqItem.params,
          sessionId: activeDoSessionId
        })
      });
      const d = await res.json();
      if (res.ok && d.success) {
        setNotice({ type: 'success', text: d.message || `Executed ${reqItem.action}.` });
        onAddTerminalLog?.('success', `[BREAK-GLASS EXECUTED] ${reqItem.action} on ${reqItem.targetResource}.`);
        await loadAll();
        await onRefreshParentData?.();
      } else {
        setNotice({ type: 'error', text: d.error || 'Break-Glass execution blocked.' });
        await loadAll();
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleDenyBreakGlass = async (requestId: string) => {
    setBusyKey(`bg-deny:${requestId}`);
    try {
      await fetch('/api/admin/break-glass/deny', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ requestId, reason: 'Denied by administrator in console' })
      });
      await loadAll();
    } finally {
      setBusyKey(null);
    }
  };

  const handleTriggerHoneypotTest = async () => {
    setBusyKey('honeypot-probe');
    setNotice(null);
    try {
      const res = await fetch('/.env', { method: 'GET' });
      setNotice({
        type: 'success',
        text: `Honeypot decoy probe (/.env) intercepted cleanly with HTTP ${res.status}. Audit & trap records updated.`
      });
      onAddTerminalLog?.('alert', `[HONEYPOT] Decoy probe /.env trapped (${res.status}).`);
      await loadAll();
    } catch (err: any) {
      setNotice({ type: 'error', text: err?.message || 'Honeypot test request failed.' });
    } finally {
      setBusyKey(null);
    }
  };

  const cardBg = isLight
    ? 'bg-white border-slate-200 text-slate-900'
    : 'bg-slate-900/85 border-slate-800 text-slate-100';
  const divider = isLight ? 'border-slate-200' : 'border-slate-800';
  const inputCls = `w-full px-3 py-2 rounded-lg border text-xs font-mono ${
    isLight
      ? 'bg-slate-50 border-slate-300 text-slate-900'
      : 'bg-slate-950 border-slate-700 text-slate-100'
  }`;
  const mutedText = isLight ? 'text-slate-600' : 'text-slate-400';

  return (
    <section
      data-testid="admin-security-layer-panel"
      className={`rounded-xl border p-6 space-y-5 ${cardBg}`}
    >
      {/* Header Row */}
      <div className={`flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b pb-4 ${divider}`}>
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <Shield className={`w-5 h-5 shrink-0 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
            <h3 className="text-base font-bold tracking-tight">
              Admin Perimeter, Durable Sessions &amp; Break-Glass Control Plane
            </h3>
          </div>
          <div className={`flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums ${mutedText}`}>
            <span>Host: {requestHostname || adminHostname}</span>
            <span aria-hidden="true">·</span>
            <span>Revocation Epoch: #{panicEpoch}</span>
            <span aria-hidden="true">·</span>
            <span>DO TTL: {Math.round(sessionTtlSeconds / 60)}m / Idle {Math.round(idleTimeoutSeconds / 60)}m</span>
            <span aria-hidden="true">·</span>
            <span>Honeypot Traps: {honeypotEvents.length}</span>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
              isLight
                ? 'bg-white hover:bg-slate-50 border-slate-300 text-slate-800'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh State</span>
          </button>

          <button
            type="button"
            data-testid="panic-revoke-all-btn"
            onClick={handlePanicRevokeAll}
            disabled={busyKey === 'panic-all'}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
          >
            <Power className="w-3.5 h-3.5" />
            <span>{busyKey === 'panic-all' ? 'Revoking...' : 'Panic Revoke All Sessions'}</span>
          </button>
        </div>
      </div>

      {/* Segmented Control Tabs */}
      <div
        className={`inline-flex flex-wrap items-center gap-1 p-1 rounded-lg border ${
          isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
        }`}
      >
        {(
          [
            { id: 'perimeter', label: 'Perimeter & Isolation' },
            { id: 'sessions', label: `AdminSessionDO (${doSessions.length})` },
            { id: 'break-glass', label: `Break-Glass P-256 (${bgRequests.length})` },
            { id: 'telemetry', label: `Honeypot & Audit (${honeypotEvents.length})` }
          ] as Array<{ id: LayerTab; label: string }>
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === tab.id
                ? isLight
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'bg-slate-800 text-white'
                : isLight
                ? 'text-slate-600 hover:text-slate-900'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {notice && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
            notice.type === 'success'
              ? isLight
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                : 'bg-emerald-950/35 border-emerald-500/35 text-emerald-200'
              : isLight
              ? 'bg-rose-50 border-rose-200 text-rose-900'
              : 'bg-rose-950/35 border-rose-500/35 text-rose-200'
          }`}
        >
          {notice.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-500" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {/* TAB 1: AdminAccessWorker Perimeter & Host Isolation */}
      {activeTab === 'perimeter' && (
        <form onSubmit={handleSavePerimeter} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="block text-xs font-semibold">Isolated Admin Hostname</label>
              <input
                type="text"
                value={adminHostname}
                onChange={(e) => setAdminHostname(e.target.value)}
                placeholder="admin.yourdomain.com"
                className={inputCls}
              />
              <p className={`text-[11px] ${mutedText}`}>
                Dedicated hostname boundary enforced when Host Isolation is enabled.
              </p>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-semibold">Cloudflare Access Team Domain</label>
              <input
                type="text"
                value={accessTeamDomain}
                onChange={(e) => setAccessTeamDomain(e.target.value)}
                placeholder="your-team.cloudflareaccess.com"
                className={inputCls}
              />
              <p className={`text-[11px] ${mutedText}`}>
                Expected issuer domain for Cf-Access-Jwt-Assertion RS256 verification.
              </p>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-semibold">Cloudflare Access Audience Tag (AUD)</label>
              <input
                type="text"
                value={accessAud}
                onChange={(e) => setAccessAud(e.target.value)}
                placeholder="Application AUD tag from Zero Trust dashboard"
                className={inputCls}
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-semibold">Allowed mTLS Client Cert SHA-256 Fingerprints</label>
              <input
                type="text"
                value={mtlsFingerprintsText}
                onChange={(e) => setMtlsFingerprintsText(e.target.value)}
                placeholder="64-hex SHA-256 fingerprints (comma-separated)"
                className={inputCls}
              />
            </div>
          </div>

          <div className={`grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t ${divider}`}>
            <label className="flex items-center gap-2 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={requireCfAccess}
                onChange={(e) => setRequireCfAccess(e.target.checked)}
                className="rounded"
              />
              <span>Require Cloudflare Access JWT</span>
            </label>

            <label className="flex items-center gap-2 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={requireMtls}
                onChange={(e) => setRequireMtls(e.target.checked)}
                className="rounded"
              />
              <span>Require mTLS Client Cert</span>
            </label>

            <label className="flex items-center gap-2 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={enforceHostIsolation}
                onChange={(e) => setEnforceHostIsolation(e.target.checked)}
                className="rounded"
              />
              <span>Enforce Host Isolation</span>
            </label>

            <label className="flex items-center gap-2 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={requireBreakGlass}
                onChange={(e) => setRequireBreakGlass(e.target.checked)}
                className="rounded"
              />
              <span>Break-Glass for High Risk</span>
            </label>
          </div>

          <div className={`flex flex-wrap items-center justify-between gap-3 pt-3 border-t ${divider}`}>
            <div className={`text-xs font-mono tabular-nums ${mutedText}`}>
              Strict Session Limits: 900s (15m) max TTL · 300s (5m) idle timeout · Direct-origin header spoofing blocked fail-closed
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleValidatePerimeter}
                disabled={busyKey === 'validate-perimeter'}
                className={`px-4 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                  isLight
                    ? 'bg-white hover:bg-slate-50 border-slate-300 text-slate-800'
                    : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                Validate Perimeter
              </button>
              <button
                type="submit"
                disabled={busyKey === 'save-perimeter'}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
              >
                {busyKey === 'save-perimeter' ? 'Saving...' : 'Save Perimeter Policy'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* TAB 2: AdminSessionDO Lifecycle & Revocation */}
      {activeTab === 'sessions' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs space-y-0.5">
              <div className="font-semibold">Durable Object Admin Sessions (15-Minute Absolute Ceiling)</div>
              <div className={`font-mono tabular-nums ${mutedText}`}>
                Active Epoch: #{panicEpoch} · Tracked Session: {activeDoSessionId || 'None in current view'}
              </div>
            </div>
            <button
              type="button"
              onClick={handleCreateDoSession}
              disabled={busyKey === 'create-do-sess'}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>{busyKey === 'create-do-sess' ? 'Issuing...' : 'Create Admin Session'}</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className={`border-b text-[11px] uppercase ${divider} ${mutedText}`}>
                  <th className="py-2 pr-3">Session ID</th>
                  <th className="py-2 pr-3">Principal / Host</th>
                  <th className="py-2 pr-3">Epoch</th>
                  <th className="py-2 pr-3">Expires At</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${divider}`}>
                {doSessions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className={`py-6 text-center ${mutedText}`}>
                      No Durable Object admin sessions recorded yet. Click Create Admin Session to issue one.
                    </td>
                  </tr>
                ) : (
                  doSessions.map((sess) => {
                    const isRevoked = Boolean(sess.revoked) || Date.parse(sess.expiresAt) <= Date.now();
                    return (
                      <tr key={sess.id}>
                        <td className="py-2.5 pr-3 tabular-nums">{sess.id}</td>
                        <td className="py-2.5 pr-3">
                          {sess.username} · {sess.hostname || 'admin'}
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums">#{sess.revocationEpoch}</td>
                        <td className="py-2.5 pr-3 tabular-nums">{new Date(sess.expiresAt).toLocaleTimeString()}</td>
                        <td className="py-2.5 pr-3">
                          <span className={isRevoked ? 'text-rose-500 font-semibold' : 'text-emerald-600 dark:text-emerald-400 font-semibold'}>
                            {sess.revoked ? 'REVOKED' : isRevoked ? 'EXPIRED' : 'ACTIVE'}
                          </span>
                        </td>
                        <td className="py-2.5 text-right">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleVerifyDoSession(sess.id)}
                              disabled={busyKey === `verify:${sess.id}`}
                              className={`px-2.5 py-1 rounded border text-[11px] whitespace-nowrap cursor-pointer ${
                                isLight ? 'border-slate-300 hover:bg-slate-50' : 'border-slate-700 hover:bg-slate-800'
                              }`}
                            >
                              Verify
                            </button>
                            {!sess.revoked && (
                              <button
                                type="button"
                                onClick={() => handleRevokeDoSession(sess.id)}
                                disabled={busyKey === `revoke:${sess.id}`}
                                className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[11px] whitespace-nowrap cursor-pointer"
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: BreakGlassWorkflow (Dual-Device ECDSA P-256 + 60s TTL + Immutable Hash) */}
      {activeTab === 'break-glass' && (
        <div className="space-y-5">
          {/* Second Device Registration */}
          <div className={`pb-4 border-b space-y-3 ${divider}`}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-blue-500" />
                  <span>Trusted Second Devices (WebCrypto ECDSA P-256 Public Keys)</span>
                </h4>
                <p className={`text-[11px] ${mutedText}`}>
                  Generates an ECDSA P-256 keypair in browser WebCrypto memory; only the SPKI public key is registered on the server.
                </p>
              </div>
              <span className={`text-xs font-mono tabular-nums ${mutedText}`}>
                Local Keys Loaded: {localSignedKeyIds.length}
              </span>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                value={newDeviceLabel}
                onChange={(e) => setNewDeviceLabel(e.target.value)}
                placeholder="Second device label (e.g. Admin YubiKey / Mobile Approver)"
                className={inputCls}
              />
              <button
                type="button"
                data-testid="register-p256-device-btn"
                onClick={handleRegisterWebCryptoDevice}
                disabled={busyKey === 'register-device'}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
              >
                {busyKey === 'register-device' ? 'Generating...' : 'Generate & Register P-256 Key'}
              </button>
            </div>

            {devices.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className={`border-b text-[11px] uppercase ${divider} ${mutedText}`}>
                      <th className="py-2 pr-3">Device ID</th>
                      <th className="py-2 pr-3">Label</th>
                      <th className="py-2 pr-3">Fingerprint</th>
                      <th className="py-2 pr-3">Signing State</th>
                      <th className="py-2 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${divider}`}>
                    {devices.map((dev) => (
                      <tr key={dev.id}>
                        <td className="py-2 pr-3">{dev.id}</td>
                        <td className="py-2 pr-3 font-sans">{dev.deviceLabel}</td>
                        <td className="py-2 pr-3 tabular-nums">{dev.keyFingerprint.slice(0, 16)}...</td>
                        <td className="py-2 pr-3">
                          {dev.revoked
                            ? 'REVOKED'
                            : localSignedKeyIds.includes(dev.id)
                            ? 'READY IN BROWSER'
                            : 'REGISTERED (EXTERNAL KEY)'}
                        </td>
                        <td className="py-2 text-right">
                          {!dev.revoked && (
                            <button
                              type="button"
                              onClick={() => handleRevokeDevice(dev.id)}
                              disabled={busyKey === `rev-dev:${dev.id}`}
                              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-rose-500 hover:underline cursor-pointer"
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>Revoke</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Initiate Break-Glass Action */}
          <form onSubmit={handleInitiateBreakGlass} className={`pb-4 border-b space-y-3 ${divider}`}>
            <h4 className="text-xs font-bold uppercase tracking-wider">Initiate 60-Second Break-Glass Challenge</h4>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <select
                value={bgAction}
                onChange={(e) => setBgAction(e.target.value as any)}
                className={inputCls}
              >
                <option value="ROTATE_MASTER_KEYS">ROTATE_MASTER_KEYS</option>
                <option value="PURGE_COLD_STORAGE">PURGE_COLD_STORAGE</option>
                <option value="UPDATE_ADMIN_EMAIL">UPDATE_ADMIN_EMAIL</option>
                <option value="GLOBAL_PANIC_REVOKE">GLOBAL_PANIC_REVOKE</option>
                <option value="DISABLE_PERIMETER_PROTECTION">DISABLE_PERIMETER_PROTECTION</option>
              </select>

              <input
                type="text"
                value={bgTargetResource}
                onChange={(e) => setBgTargetResource(e.target.value)}
                placeholder="Target resource (e.g. kms-master-ring-01)"
                className={inputCls}
              />

              {bgAction === 'UPDATE_ADMIN_EMAIL' ? (
                <input
                  type="email"
                  value={bgEmailParam}
                  onChange={(e) => setBgEmailParam(e.target.value)}
                  placeholder="New designated admin email..."
                  className={inputCls}
                />
              ) : (
                <button
                  type="submit"
                  data-testid="initiate-break-glass-btn"
                  disabled={busyKey === 'bg-initiate'}
                  className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {busyKey === 'bg-initiate' ? 'Creating...' : 'Initiate 60s Challenge'}
                </button>
              )}
            </div>
            {bgAction === 'UPDATE_ADMIN_EMAIL' && (
              <button
                type="submit"
                disabled={busyKey === 'bg-initiate'}
                className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
              >
                {busyKey === 'bg-initiate' ? 'Creating...' : 'Initiate 60s Challenge'}
              </button>
            )}
          </form>

          {/* Break-Glass Queue */}
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className={`border-b text-[11px] uppercase ${divider} ${mutedText}`}>
                  <th className="py-2 pr-3">Request / Hash</th>
                  <th className="py-2 pr-3">Action &amp; Target</th>
                  <th className="py-2 pr-3">Expires</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Workflow Controls</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${divider}`}>
                {bgRequests.length === 0 ? (
                  <tr>
                    <td colSpan={5} className={`py-6 text-center ${mutedText}`}>
                      No Break-Glass requests yet. Register a P-256 device and initiate a 60s high-risk challenge above.
                    </td>
                  </tr>
                ) : (
                  bgRequests.map((reqItem) => {
                    const expired = Date.parse(reqItem.expiresAt) <= Date.now();
                    return (
                      <tr key={reqItem.id}>
                        <td className="py-2.5 pr-3">
                          <div className="font-semibold">{reqItem.id}</div>
                          <div className={`text-[10px] ${mutedText}`}>sha256:{reqItem.actionHash.slice(0, 14)}...</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div>{reqItem.action}</div>
                          <div className={`text-[10px] ${mutedText}`}>{reqItem.targetResource}</div>
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums">
                          {new Date(reqItem.expiresAt).toLocaleTimeString()} {expired && reqItem.status === 'PENDING' ? '(Expired)' : ''}
                        </td>
                        <td className="py-2.5 pr-3 font-semibold">{reqItem.status}</td>
                        <td className="py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {reqItem.status === 'PENDING' && !expired && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => handleApproveBreakGlassWithLocalKey(reqItem)}
                                  disabled={busyKey === `bg-approve:${reqItem.id}`}
                                  className="px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white text-[11px] whitespace-nowrap cursor-pointer"
                                >
                                  Sign &amp; Approve
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDenyBreakGlass(reqItem.id)}
                                  className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-500 text-[11px] whitespace-nowrap cursor-pointer"
                                >
                                  Deny
                                </button>
                              </>
                            )}
                            {reqItem.status === 'APPROVED' && !expired && (
                              <button
                                type="button"
                                onClick={() => handleExecuteBreakGlass(reqItem)}
                                disabled={busyKey === `bg-exec:${reqItem.id}`}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] whitespace-nowrap cursor-pointer"
                              >
                                <Play className="w-3 h-3" />
                                <span>Execute</span>
                              </button>
                            )}
                            {reqItem.status === 'EXECUTED' && (
                              <span className="text-emerald-600 dark:text-emerald-400">Nonce Consumed</span>
                            )}
                            {(reqItem.status === 'DENIED' || reqItem.status === 'EXPIRED') && (
                              <span className="inline-flex items-center gap-1 text-rose-500">
                                <XCircle className="w-3 h-3" />
                                <span>Closed</span>
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: HoneypotWorker Traps & AdminAuditService Ledger */}
      {activeTab === 'telemetry' && (
        <div className="space-y-5">
          <div className={`pb-4 border-b space-y-3 ${divider}`}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <Radar className="w-4 h-4 text-rose-500" />
                  <span>Honeypot Decoy Probes (/.env, /wp-admin, /phpmyadmin, /.git/config)</span>
                </h4>
                <p className={`text-[11px] ${mutedText}`}>
                  Deceptive edge traps return clean 404/403 responses without secrets and enforce temporary IP blocks on scanners.
                </p>
              </div>
              <button
                type="button"
                onClick={handleTriggerHoneypotTest}
                disabled={busyKey === 'honeypot-probe'}
                className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                  isLight ? 'border-slate-300 hover:bg-slate-50 text-slate-800' : 'border-slate-700 hover:bg-slate-800 text-slate-200'
                }`}
              >
                {busyKey === 'honeypot-probe' ? 'Probing...' : 'Test Decoy Trap (/.env)'}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className={`border-b text-[11px] uppercase ${divider} ${mutedText}`}>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Decoy Path</th>
                    <th className="py-2 pr-3">Source IP</th>
                    <th className="py-2 pr-3">Hits</th>
                    <th className="py-2 pr-3">Action Taken</th>
                  </tr>
                </thead>
                <tbody className={`divide-y ${divider}`}>
                  {honeypotEvents.length === 0 ? (
                    <tr>
                      <td colSpan={5} className={`py-4 text-center ${mutedText}`}>
                        No suspicious decoy probes recorded yet.
                      </td>
                    </tr>
                  ) : (
                    honeypotEvents.slice(0, 12).map((hp) => (
                      <tr key={hp.id}>
                        <td className="py-2 pr-3 tabular-nums">{new Date(hp.timestamp).toLocaleTimeString()}</td>
                        <td className="py-2 pr-3 text-rose-500 font-semibold">{hp.method} {hp.path}</td>
                        <td className="py-2 pr-3 tabular-nums">{hp.sourceIp}</td>
                        <td className="py-2 pr-3 tabular-nums">{hp.hitCount}</td>
                        <td className="py-2 pr-3">{hp.actionTaken}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-bold uppercase tracking-wider">AdminAuditService Dedicated Log</h4>
              <div className="flex flex-wrap items-center gap-1">
                {['ALL', 'PERIMETER', 'SESSION', 'BREAK_GLASS', 'HONEYPOT', 'ADMIN_EMAIL', 'ISOLATION'].map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setAuditCategoryFilter(cat)}
                    className={`px-2 py-1 rounded text-[11px] font-mono cursor-pointer border ${
                      auditCategoryFilter === cat
                        ? 'bg-blue-600 text-white border-blue-600'
                        : isLight
                        ? 'bg-white border-slate-300 text-slate-700'
                        : 'bg-slate-950 border-slate-800 text-slate-400'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto max-h-64 overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className={`border-b text-[11px] uppercase ${divider} ${mutedText}`}>
                    <th className="py-2 pr-3">Time</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Action</th>
                    <th className="py-2 pr-3">Outcome</th>
                    <th className="py-2 pr-3">Actor</th>
                  </tr>
                </thead>
                <tbody className={`divide-y ${divider}`}>
                  {adminAuditLogs.length === 0 ? (
                    <tr>
                      <td colSpan={5} className={`py-4 text-center ${mutedText}`}>
                        No admin audit entries for category [{auditCategoryFilter}].
                      </td>
                    </tr>
                  ) : (
                    adminAuditLogs.map((rec) => (
                      <tr key={rec.id}>
                        <td className="py-2 pr-3 tabular-nums">{new Date(rec.timestamp).toLocaleTimeString()}</td>
                        <td className="py-2 pr-3">{rec.category}</td>
                        <td className="py-2 pr-3">{rec.action}</td>
                        <td className="py-2 pr-3 font-semibold">{rec.outcome}</td>
                        <td className="py-2 pr-3">{rec.actor_username || 'edge'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
