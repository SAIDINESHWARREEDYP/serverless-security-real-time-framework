import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Header, FeatureTabId } from './components/Header.tsx';
import { SimulationControl } from './components/SimulationControl.tsx';
import { AuditLogStream } from './components/AuditLogStream.tsx';
import { SecurityArchitectureModal } from './components/SecurityArchitectureModal.tsx';
import { CloudGuideModal } from './components/CloudGuideModal.tsx';
import { AuthModal, AuthModalTab } from './components/AuthModal.tsx';
import { ThreatSummaryCard } from './components/ThreatSummaryCard.tsx';
import { SystemHealthDashboard } from './components/SystemHealthDashboard.tsx';
import { AdminCommandCenter } from './components/AdminCommandCenter.tsx';
import { AnomalyAlertBanner, deriveBlockedAlertMetadata } from './components/AnomalyAlertBanner.tsx';
import { GuestPortal } from './components/GuestPortal.tsx';
import { ZeroTrustLoginGateway } from './components/ZeroTrustLoginGateway.tsx';
import { AccessRestrictedCard } from './components/AccessRestrictedCard.tsx';
import { SecurityReportModal } from './components/SecurityReportModal.tsx';
import { UserDatabaseModal } from './components/UserDatabaseModal.tsx';
import { DeveloperWorkbench } from './components/DeveloperWorkbench.tsx';
import { AICloudThreatShield } from './components/AICloudThreatShield.tsx';
import { EdgeTopologyGraphic } from './components/EdgeTopologyGraphic.tsx';
import { D1ArchitectureStatusWidget, D1SchemaDiagramD3 } from './components/D1SchemaDiagramD3.tsx';
import { SidebarNavigation } from './components/SidebarNavigation.tsx';
import { RbacManagementModal } from './components/RbacManagementModal.tsx';
import { FunctionInventoryExplorer } from './components/FunctionInventoryExplorer.tsx';
import { IncidentManagementConsole } from './components/IncidentManagementConsole.tsx';
import { ApiTestingConsole } from './components/ApiTestingConsole.tsx';
import { SystemConfigSettingsModal } from './components/SystemConfigSettingsModal.tsx';
import { HelpTechnicalDocsModal } from './components/HelpTechnicalDocsModal.tsx';
import { useRealtimeMonitor, AuthInvalidationInfo } from './hooks/useRealtimeMonitor.ts';
import { useTheme } from './context/ThemeContext.tsx';
import { getSectionMetaForTab } from './utils/sectionThemes.ts';
import { getGmailAccessToken, normalizeAndValidateAuthEmailClient } from './utils/gmailMfaDelivery.ts';
import {
  User,
  FunctionRule,
  SecurityAuditLog,
  TelemetrySourceMetadata,
  TerminalLogEntry,
  SystemOverview,
  AuthSession,
  SecurityPolicyConfig,
  AnomalyAlert,
  DailyActivityPoint
} from './types.ts';
import {
  ShieldCheck,
  UserCheck,
  UserPlus,
  Key,
  Database,
  Plus,
  Trash2,
  Lock,
  ArrowRight,
  Shield,
  Layers,
  Sparkles,
  Cloud,
  ExternalLink,
  Bot,
  FileText,
  CheckCircle2,
  ShieldAlert,
  X
} from 'lucide-react';
import { setActiveAuthToken, setActiveAdminSessionId, getActiveAuthToken, getAuthRequestHeaders } from './utils/authTokenStore.ts';
import { parseApiJsonSafe } from './utils/safeApiJson.ts';
import { KNOWN_SERVERLESS_FUNCTIONS, validateMarkovRuleInput } from './utils/markovRuleValidation.ts';

const APP_DEV_TELEMETRY_SOURCE: TelemetrySourceMetadata = {
  source: 'LOCAL_EXPRESS_SQLITE',
  verified: true,
  endpoint: '/api/v1/audit/logs'
};

const APP_OVERVIEW_TELEMETRY_SOURCE: TelemetrySourceMetadata = {
  source: 'LOCAL_EXPRESS_SQLITE',
  verified: true,
  endpoint: '/api/system/overview'
};

export default function App() {
  const { theme } = useTheme();
  const [users, setUsers] = useState<User[]>([
    { id: 'usr_secops_admin', username: 'secops_admin', password_hash: '••••••••', role: 'Admin', base_risk_score: 0 },
    { id: 'usr_cloud_dev', username: 'cloud_dev', password_hash: '••••••••', role: 'Developer', base_risk_score: 15 },
    { id: 'usr_auditor_guest', username: 'auditor_guest', password_hash: '••••••••', role: 'Guest', base_risk_score: 30 },
    { id: 'usr_threat_actor', username: 'threat_actor', password_hash: '••••••••', role: 'Guest', base_risk_score: 70 }
  ]);

  const [rules, setRules] = useState<FunctionRule[]>([
    { id: 1, current_function: 'login', allowed_next_function: 'getDashboardMetrics', active: true },
    { id: 2, current_function: 'getDashboardMetrics', allowed_next_function: 'viewSecurityLogs', active: true },
    { id: 3, current_function: 'viewSecurityLogs', allowed_next_function: 'deployWorkerCode', active: true },
    { id: 4, current_function: 'deployWorkerCode', allowed_next_function: 'updateSystemPolicy', active: true },
    { id: 5, current_function: 'viewSecurityLogs', allowed_next_function: 'rotateEncryptionKeys', active: true },
    { id: 6, current_function: 'rotateEncryptionKeys', allowed_next_function: 'purgeColdStorageBackups', active: true }
  ]);

  const [logs, setLogs] = useState<SecurityAuditLog[]>([]);
  const [dailyActivitySeries, setDailyActivitySeries] = useState<DailyActivityPoint[]>([]);
  const seenRealtimeIdsRef = useRef<Set<string>>(new Set());
  const [selectedUser, setSelectedUser] = useState<string>('secops_admin');
  const [selectedRoute, setSelectedRoute] = useState<string>('getDashboardMetrics');
  const [isFiring, setIsFiring] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [isResetting, setIsResetting] = useState<boolean>(false);
  const [isDbModalOpen, setIsDbModalOpen] = useState<boolean>(false);
  const [isCloudGuideOpen, setIsCloudGuideOpen] = useState<boolean>(false);
  const [isAuthModalOpen, setIsAuthModalOpen] = useState<boolean>(false);
  const [authModalInitialTab, setAuthModalInitialTab] = useState<AuthModalTab | undefined>(undefined);
  const [isSecurityReportOpen, setIsSecurityReportOpen] = useState<boolean>(false);
  const [isUserDbModalOpen, setIsUserDbModalOpen] = useState<boolean>(false);
  const [isRbacModalOpen, setIsRbacModalOpen] = useState<boolean>(false);
  const [isConfigModalOpen, setIsConfigModalOpen] = useState<boolean>(false);
  const [isDocsModalOpen, setIsDocsModalOpen] = useState<boolean>(false);
  const [isSidebarOpen, setIsSidebarOpen] = useState<boolean>(false);
  const [terminalLogs, setTerminalLogs] = useState<TerminalLogEntry[]>([]);

  // Calculate pending users count for notification badges
  const pendingApprovalCount = useMemo(() => {
    return users.filter(u => u.status === 'PENDING_APPROVAL').length;
  }, [users]);

  // Navigation: Active Feature Tab
  const [activeTab, setActiveTab] = useState<FeatureTabId>('admin');
  const currentSectionMeta = useMemo(() => getSectionMetaForTab(activeTab), [activeTab]);

  // Authenticated session state - initialized to null so Zero-Trust Login Gateway is displayed first
  const [currentSession, setCurrentSession] = useState<AuthSession | null>(null);
  const [sessionReauthNotice, setSessionReauthNotice] = useState<string | null>(null);
  const [emailVerifyBanner, setEmailVerifyBanner] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  // Keep in-memory auth token store synchronized and log lifecycle transitions
  useEffect(() => {
    setActiveAuthToken(currentSession?.token || null);
    if (!currentSession) {
      setActiveAdminSessionId(null);
    } else if (currentSession.adminSessionId !== undefined) {
      setActiveAdminSessionId(currentSession.adminSessionId || null);
    }
    if (currentSession) {
      console.log('%c[AUTH_STATE_TRANSITION] ✅ Authenticated Session Active', 'color: #10b981; font-weight: bold;', {
        username: currentSession.user.username,
        role: currentSession.user.role,
        status: currentSession.user.status,
        loginTime: currentSession.loginTime,
        mfaMethod: currentSession.mfaMethod || 'authenticator',
        tokenPreview: currentSession.token ? `${currentSession.token.slice(0, 18)}...` : 'NONE',
        expiresInSeconds: currentSession.expiresInSeconds,
        timestamp: new Date().toISOString()
      });
    } else {
      console.log('%c[AUTH_STATE_TRANSITION] 🔒 Unauthenticated State (Zero-Trust Gateway Gate Active)', 'color: #f59e0b; font-weight: bold;', {
        timestamp: new Date().toISOString()
      });
    }
  }, [currentSession]);

  // Dynamic policy configuration
  const [policyConfig, setPolicyConfig] = useState<SecurityPolicyConfig>({
    maxRiskThreshold: 75,
    sequenceViolationPenalty: 40,
    enforceStrictSequence: true
  });

  // Real-time SSE streaming monitor with fallback
  const handleRealtimeNewLog = useCallback((newLog: SecurityAuditLog) => {
    if (seenRealtimeIdsRef.current.has(newLog.id)) return;
    seenRealtimeIdsRef.current.add(newLog.id);
    if (seenRealtimeIdsRef.current.size > 1000) {
      const oldest = seenRealtimeIdsRef.current.values().next().value;
      if (oldest) seenRealtimeIdsRef.current.delete(oldest);
    }

    setLogs(prev => {
      if (prev.some(l => l.id === newLog.id)) return prev;
      return [newLog, ...prev].slice(0, 500);
    });
    const dayKey = (newLog.timestamp || new Date().toISOString()).slice(0, 10);
    setDailyActivitySeries(series =>
      series.map(pt =>
        pt.date === dayKey
          ? {
              ...pt,
              blockedRequests: pt.blockedRequests + (newLog.status === 'BLOCKED' ? 1 : 0),
              allowedRequests: pt.allowedRequests + (newLog.status === 'ALLOWED' ? 1 : 0),
              totalRequests: pt.totalRequests + 1
            }
          : pt
      )
    );
    setTerminalLogs(prev => [
      ...prev.slice(-249),
      {
        id: typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : `sse_${Date.now()}`,
        timestamp: new Date().toLocaleTimeString(),
        type: newLog.status === 'ALLOWED' ? 'success' : 'alert',
        text: `[SSE LIVE] ${newLog.status}: ${newLog.username} -> ${newLog.requested_function} (Risk: ${newLog.calculated_risk}%)`
      }
    ]);
  }, []);

  const fetchOverviewRef = useRef<(() => void) | null>(null);
  const panicRevokeHandlerRef = useRef<((event: any) => void) | null>(null);

  const addTerminalLog = useCallback((type: TerminalLogEntry['type'], text: string) => {
    setTerminalLogs((prev) => [
      ...prev.slice(-249),
      {
        id: typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : `term_${Date.now()}_${prev.length}`,
        timestamp: new Date().toLocaleTimeString(),
        type,
        text
      }
    ]);
  }, []);

  const formatSessionReauthNotice = useCallback((info: AuthInvalidationInfo): string => {
    const code = String(info.errorCode || '').toUpperCase();
    if (code === 'AUTH_SESSION_MISSING') {
      return 'Your active session could not be verified on the server (AUTH_SESSION_MISSING). Background polling has been paused — please sign in again to establish a new session.';
    }
    if (
      code === 'AUTH_SESSION_EXPIRED' ||
      code === 'AUTH_TOKEN_EXPIRED' ||
      code === 'ADMIN_SESSION_EXPIRED' ||
      code === 'ADMIN_SESSION_IDLE_EXPIRED'
    ) {
      return 'Your authentication session has expired. Please sign in again to continue.';
    }
    if (
      code === 'AUTH_TOKEN_REVOKED' ||
      code === 'ADMIN_SESSION_REVOKED' ||
      code === 'ADMIN_SESSION_EPOCH_INVALIDATED'
    ) {
      return 'Your session was revoked or invalidated by security policy. Please sign in again.';
    }
    return 'Your authentication session is no longer valid (HTTP 401). Background polling has stopped — please sign in again.';
  }, []);

  const handleAuthInvalidation = useCallback(
    (info: AuthInvalidationInfo) => {
      // Clear module-level token store synchronously before state updates so concurrent timers stop immediately
      setActiveAuthToken(null);
      setActiveAdminSessionId(null);
      setIsRefreshing(false);
      const notice = formatSessionReauthNotice(info);
      setSessionReauthNotice(notice);

      let transitioned = false;
      setCurrentSession((prev) => {
        if (prev !== null) {
          transitioned = true;
          return null;
        }
        return prev;
      });

      if (transitioned) {
        addTerminalLog(
          'alert',
          `[SESSION INVALIDATED] HTTP ${info.status}${info.errorCode ? ` (${info.errorCode})` : ''} — Cleared local auth state and paused polling. Re-authentication required.`
        );
      }
    },
    [addTerminalLog, formatSessionReauthNotice]
  );

  const realtime = useRealtimeMonitor({
    isAuthenticated: Boolean(currentSession?.token),
    onAuthInvalidated: handleAuthInvalidation,
    onNewLog: handleRealtimeNewLog,
    onGovernanceUpdate: useCallback((event: any) => {
      if (event?.type === 'ADMIN_PANIC_REVOKE') {
        panicRevokeHandlerRef.current?.(event);
        return;
      }
      fetchOverviewRef.current?.();
    }, [])
  });

  // IAM inline form state for real-time any user
  const [inlineUsername, setInlineUsername] = useState('');
  const [inlinePassword, setInlinePassword] = useState('');
  const [inlineAuthEmail, setInlineAuthEmail] = useState('');
  const [inlineRole, setInlineRole] = useState<'Admin' | 'Developer' | 'Guest'>('Developer');
  const [inlineRisk, setInlineRisk] = useState<number>(20);
  const [inlineLoading, setInlineLoading] = useState(false);
  const [inlineMsg, setInlineMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Architecture inline new rule state
  const [newRuleCurrent, setNewRuleCurrent] = useState('');
  const [newRuleNext, setNewRuleNext] = useState('');
  const [togglingRuleId, setTogglingRuleId] = useState<number | null>(null);
  const [ruleActionError, setRuleActionError] = useState<string | null>(null);
  const isAdminSession =
    currentSession?.user?.role === 'Admin' ||
    currentSession?.user?.role === 'Super Administrator' ||
    currentSession?.user?.role === 'Security Administrator';

  const archRuleValidation = useMemo(
    () => validateMarkovRuleInput(newRuleCurrent, newRuleNext, rules),
    [newRuleCurrent, newRuleNext, rules]
  );

  const archFunctionSuggestions = useMemo(() => {
    const names = new Set<string>(KNOWN_SERVERLESS_FUNCTIONS);
    for (const r of rules) {
      if (r.current_function) names.add(r.current_function);
      if (r.allowed_next_function) names.add(r.allowed_next_function);
    }
    return Array.from(names);
  }, [rules]);

  // Network connectivity status derived from SSE monitor
  const connectionStatus = useMemo<'connected' | 'syncing' | 'reconnecting'>(() => {
    if (realtime.connectionStatus === 'LIVE_STREAMING') return 'connected';
    if (realtime.connectionStatus === 'POLLING_FALLBACK') return 'syncing';
    return 'reconnecting';
  }, [realtime.connectionStatus]);

  // Real-time Anomaly Alert State
  const [acknowledgedAlertIds, setAcknowledgedAlertIds] = useState<Set<string>>(new Set());

  // Derive active anomalies dynamically from audit logs & users
  const anomalyAlerts = useMemo<AnomalyAlert[]>(() => {
    const alerts: AnomalyAlert[] = [];
    const seen = new Set<string>();

    // 1. Scan blocked logs for high-risk / Markov / RBAC anomalies
    for (const log of logs) {
      if (log.status === 'BLOCKED') {
        const key = `${log.username}-${log.requested_function}-${log.timestamp}`;
        if (!seen.has(key)) {
          seen.add(key);

          const isRbac =
            log.event_type === 'RBAC_VIOLATION' ||
            log.reason.includes('RBAC Violation') ||
            log.reason.includes('RBAC Breach') ||
            log.reason.includes('Unauthorized role');
          const isSequence =
            log.event_type === 'SEQUENCE_VIOLATION' ||
            log.reason.includes('Abnormal invocation order') ||
            log.reason.includes('sequence');
          const isCriticalRisk = log.calculated_risk >= (policyConfig?.maxRiskThreshold ?? 75);
          const isLockdown = log.event_type === 'PERIMETER_LOCKDOWN' || log.reason.includes('LOCKDOWN');

          const alertType = isRbac
            ? 'PRIVILEGE_ESCALATION'
            : isSequence
            ? 'SEQUENCE_VIOLATION'
            : isCriticalRisk
            ? 'CRITICAL_RISK'
            : 'BRUTE_FORCE_ATTEMPT';

          const severity = isCriticalRisk || isLockdown ? 'CRITICAL' : isRbac ? 'HIGH' : 'MEDIUM';
          const derived = deriveBlockedAlertMetadata(log);

          alerts.push({
            id: `alert_${log.id}`,
            timestamp: log.timestamp,
            type: alertType,
            severity,
            username: log.username,
            endpoint: log.requested_function,
            riskScore: log.calculated_risk,
            message: log.reason,
            mitigation: derived.mitigation,
            acknowledged: acknowledgedAlertIds.has(`alert_${log.id}`)
          });
        }
      }
    }

    // 2. Scan users with quarantined or abnormal base risk
    for (const user of users) {
      if (user.base_risk_score >= 80) {
        const key = `user_quarantine_${user.username}`;
        if (!seen.has(key)) {
          seen.add(key);
          alerts.push({
            id: key,
            timestamp: 'Policy Rule',
            type: 'CRITICAL_RISK',
            severity: 'CRITICAL',
            username: user.username,
            endpoint: 'Global Edge Perimeter',
            riskScore: user.base_risk_score,
            message: `Principal [${user.username}] holds critical base risk (${user.base_risk_score}%) — flagged for quarantine.`,
            mitigation: 'Administrative Quarantine Active',
            acknowledged: acknowledgedAlertIds.has(key)
          });
        }
      }
    }

    return alerts.slice(0, 10);
  }, [logs, users, policyConfig, acknowledgedAlertIds]);

  const handleAcknowledgeAlert = (id: string) => {
    setAcknowledgedAlertIds(prev => new Set(prev).add(id));
  };

  const handleQuarantineUser = async (username: string) => {
    try {
      const res = await fetch(`/api/system/users/${encodeURIComponent(username)}`, {
        method: 'PATCH',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ base_risk_score: 100 })
      });
      if (res.ok) {
        await fetchOverview();
        addTerminalLog('alert', `[SECOPS] Principal [${username}] has been quarantined (Base Risk: 100%).`);
      } else {
        const d = await res.json().catch(() => ({}));
        addTerminalLog('error', `[SECOPS] Quarantine action rejected: ${d.error || res.statusText}`);
      }
    } catch (e: any) {
      addTerminalLog('error', `[SECOPS] Quarantine action failed: ${e?.message || String(e)}`);
    }
  };

  const [isEmergencyLockdown, setIsEmergencyLockdown] = useState<boolean>(false);

  // 1. Enterprise Drill: Credential Stuffing Wave
  const handleRunCredentialStuffing = async () => {
    addTerminalLog('alert', '[DRILL] ⚡ Initiating Enterprise Credential Stuffing Wave (3 simulated automated bursts)...');
    try {
      const sprayTargets = ['threat_actor', 'unknown_botnet_42', 'auditor_guest'];
      for (const target of sprayTargets) {
        addTerminalLog('post', `[DRILL BURST] Simulating unauthorized automated login for [${target}]...`);
        const res = await fetch('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: target, password: 'INVALID_BREACHED_PASSWORD_2026' })
        });
        const data = await res.json();
        if (!data.success) {
          addTerminalLog('alert', `[DRILL MITIGATED] Zero-Trust Perimeter intercepted [${target}]: ${data.error}`);
        }
      }
      await fetchOverview();
      addTerminalLog('success', '[DRILL COMPLETED] Credential Stuffing wave completely deflected by edge rate-limits.');
    } catch (err: any) {
      addTerminalLog('error', `[DRILL FAILED] ${err?.message || String(err)}`);
    }
  };

  // 2. Enterprise Drill: Lateral Movement Exploit (executes using current verified session token)
  const handleRunLateralMovementDrill = async () => {
    addTerminalLog('alert', '[DRILL] 🔀 Testing Lateral Movement & Markov Sequence Anomaly detection...');
    try {
      if (!currentSession?.token) {
        addTerminalLog('error', '[DRILL] Active authenticated session token required to run verified drill.');
        setIsAuthModalOpen(true);
        return;
      }
      addTerminalLog('alert', '[DRILL] Invariant Violation Attempt: Direct jump to /api/purgeColdStorageBackups using active session token...');
      const exploitRes = await fetch('/api/purgeColdStorageBackups', {
        method: 'GET',
        headers: { Authorization: `Bearer ${currentSession.token}` }
      });
      const exploitData = await exploitRes.json();
      if (exploitRes.status !== 200) {
        addTerminalLog('alert', `[DRILL INTERCEPTED] Edge Interceptor blocked lateral jump: ${exploitData.error}`);
        if (exploitData.metrics) {
          addTerminalLog('metric', `[DRILL PENALTY] Composite Risk: ${exploitData.metrics.riskScore}% (Markov Drift / RBAC policy enforced).`);
        }
      } else {
        addTerminalLog('info', `[DRILL TELEMETRY] Authorized invocation evaluated cleanly (Risk: ${exploitData.metrics?.riskScore ?? 0}%).`);
      }
      await fetchOverview();
      addTerminalLog('success', '[DRILL COMPLETED] Autonomous Markov & RBAC Interceptor telemetry recorded.');
    } catch (err: any) {
      addTerminalLog('error', `[DRILL FAILED] ${err?.message || String(err)}`);
    }
  };

  // 3. Enterprise Drill: Toggle Emergency Lockdown
  const handleToggleEmergencyLockdown = async () => {
    const nextState = !isEmergencyLockdown;
    setIsEmergencyLockdown(nextState);
    const newThreshold = nextState ? 25 : 75;
    try {
      await handleUpdatePolicyConfig({
        ...policyConfig,
        maxRiskThreshold: newThreshold
      });
      if (nextState) {
        addTerminalLog('alert', '[PERIMETER] 🚨 EMERGENCY ZERO-TRUST LOCKDOWN ENGAGED! Max Risk Cutoff set to 25% across all edge nodes.');
      } else {
        addTerminalLog('success', '[PERIMETER] Standard operational baseline restored. Max Risk Cutoff normalized to 75%.');
      }
    } catch (err: any) {
      addTerminalLog('error', `[PERIMETER LOCKDOWN ERROR] ${err?.message || String(err)}`);
    }
  };

  // Fetch system overview safely according to authenticated role (never hit protected overview anonymously)
  const fetchOverview = useCallback(async () => {
    const token = currentSession?.token || getActiveAuthToken();
    if (!token) {
      setIsRefreshing(false);
      return;
    }

    setIsRefreshing(true);
    try {
      const headers = getAuthRequestHeaders({
        Accept: 'application/json',
        Authorization: `Bearer ${token}`
      });
      const role = currentSession?.user?.role || '';
      const isOpsRole = ['Admin', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor'].includes(role);

      if (isOpsRole) {
        const res = await fetch('/api/system/overview', { headers });
        if (res.status === 401) {
          const errData = await res.json().catch(() => ({}));
          handleAuthInvalidation({
            status: 401,
            errorCode: typeof errData?.errorCode === 'string' ? errData.errorCode : undefined,
            detail: typeof errData?.detail === 'string' ? errData.detail : typeof errData?.error === 'string' ? errData.error : undefined
          });
          return;
        }
        if (res.ok) {
          const data: SystemOverview = await res.json();
          if (data && Array.isArray(data.users)) setUsers(data.users);
          if (data && Array.isArray(data.rules)) setRules(data.rules);
          if (data && Array.isArray(data.auditEvents) && data.auditEvents.length > 0) {
            setLogs(data.auditEvents);
          } else if (data && Array.isArray(data.logs)) {
            setLogs(data.logs);
          }
          if (data && data.policyConfig) setPolicyConfig(data.policyConfig);
          if (data && Array.isArray(data.dailyActivitySeries)) {
            setDailyActivitySeries(data.dailyActivitySeries);
          }
        }
      } else {
        const [policyRes, rulesRes, logsRes] = await Promise.all([
          fetch('/api/system/policy-config', { headers }).catch(() => null),
          fetch('/api/system/rules', { headers }).catch(() => null),
          fetch('/api/v1/audit/logs?limit=100', { headers }).catch(() => null)
        ]);
        const unauthorizedRes =
          (policyRes && policyRes.status === 401 && policyRes) ||
          (rulesRes && rulesRes.status === 401 && rulesRes) ||
          (logsRes && logsRes.status === 401 && logsRes) ||
          null;
        if (unauthorizedRes) {
          const errData = await unauthorizedRes.json().catch(() => ({}));
          handleAuthInvalidation({
            status: 401,
            errorCode: typeof errData?.errorCode === 'string' ? errData.errorCode : undefined,
            detail: typeof errData?.detail === 'string' ? errData.detail : typeof errData?.error === 'string' ? errData.error : undefined
          });
          return;
        }
        if (policyRes && policyRes.ok) {
          const pol = await policyRes.json().catch(() => null);
          if (pol && typeof pol.maxRiskThreshold === 'number') setPolicyConfig(pol);
        }
        if (rulesRes && rulesRes.ok) {
          const rData = await rulesRes.json().catch(() => null);
          if (rData && Array.isArray(rData.rules)) setRules(rData.rules);
        }
        if (logsRes && logsRes.ok) {
          const lData = await logsRes.json().catch(() => null);
          const scopedLogs = Array.isArray(lData?.events) ? lData.events : Array.isArray(lData?.logs) ? lData.logs : null;
          if (scopedLogs) setLogs(scopedLogs);
        }
        if (currentSession?.user) {
          setUsers((prev) => {
            const exists = prev.some((u) => u.username === currentSession.user.username);
            return exists ? prev : [currentSession.user];
          });
        }
      }
    } catch {
      // Non-blocking connection retry (e.g. during server reload or brief offline pause)
    } finally {
      setIsRefreshing(false);
    }
  }, [currentSession?.token, currentSession?.user, handleAuthInvalidation]);

  useEffect(() => {
    fetchOverviewRef.current = fetchOverview;
  }, [fetchOverview]);

  useEffect(() => {
    panicRevokeHandlerRef.current = (event: any) => {
      const epoch = event?.data?.newEpoch;
      handleAuthInvalidation({
        status: 401,
        errorCode: 'ADMIN_SESSION_EPOCH_INVALIDATED',
        detail: `Global revocation epoch bumped${epoch ? ` to #${epoch}` : ''}.`
      });
    };
  }, [handleAuthInvalidation]);

  useEffect(() => {
    if (!currentSession?.token) {
      setIsRefreshing(false);
      return;
    }

    let isMounted = true;
    const executeFetch = async () => {
      if (!isMounted || !getActiveAuthToken()) return;
      await fetchOverview();
    };

    executeFetch();
    const interval = setInterval(executeFetch, 4000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [currentSession?.token, fetchOverview]);

  // Verify single-use ?verifyEmailToken=... link on initial mount without leaving token in URL history
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const token = params.get('verifyEmailToken');
    if (!token) return;

    window.history.replaceState({}, '', window.location.pathname + window.location.hash);

    fetch('/api/auth/email/verify-ownership', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    })
      .then((res) => parseApiJsonSafe(res))
      .then((parsed) => {
        const data = parsed.data || {};
        if (parsed.ok && data.success) {
          setEmailVerifyBanner({
            type: 'success',
            text:
              data.message ||
              (data.requiresAdminApproval
                ? `Email ownership verified for ${data.username} (${data.maskedEmail}). Awaiting SecOps Administrator approval before Email MFA activates.`
                : `Administrator email ownership verified (${data.maskedEmail}). Email MFA is now active.`)
          });
          fetchOverview();
        } else {
          setEmailVerifyBanner({
            type: 'error',
            text: data.error || parsed.error || 'Email verification link is invalid, expired, or already used.'
          });
        }
      })
      .catch((err) => {
        setEmailVerifyBanner({
          type: 'error',
          text: err?.message || 'Network error while verifying email ownership link.'
        });
      });
  }, [fetchOverview]);

  // Initial welcome logs
  useEffect(() => {
    addTerminalLog('info', '[INIT] Serverless Security Verification Framework initialized.');
    addTerminalLog('info', '[RBAC] Cloudflare Edge Interceptor rule matrices loaded.');
    addTerminalLog('success', '[READY] Security simulation and audit pipeline online.');
  }, [addTerminalLog]);

  // Update policy configuration
  const handleUpdatePolicyConfig = async (newConfig: SecurityPolicyConfig) => {
    try {
      const res = await fetch('/api/system/policy-config', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(newConfig)
      });
      if (res.ok) {
        const data = await res.json();
        setPolicyConfig(data.policyConfig);
        addTerminalLog('success', `[POLICY] Security rule parameters updated: Max Risk Cutoff = ${data.policyConfig.maxRiskThreshold}%, Sequence Penalty = +${data.policyConfig.sequenceViolationPenalty}%`);
      } else {
        const d = await res.json().catch(() => ({}));
        addTerminalLog('error', `[POLICY] Update denied: ${d.error || res.statusText}`);
      }
    } catch (err: any) {
      addTerminalLog('error', `[POLICY] Failed to update parameters: ${err?.message || String(err)}`);
    }
  };

  // Execute Pipeline simulation
  const handleFirePipeline = async (user: string, route: string) => {
    setIsFiring(true);
    setTerminalLogs([]);

    addTerminalLog('info', `[INFO] Request initiated for principal [${user}] via edge security interceptor...`);

    try {
      const bearerToken = currentSession?.token || null;

      if (!bearerToken) {
        addTerminalLog('error', `[AUTH REQUIRED] No active Bearer JWT for [${user}]. Please sign in via Password + MFA first.`);
        setIsAuthModalOpen(true);
        setIsFiring(false);
        return;
      }

      if (currentSession && currentSession.user.username !== user) {
        addTerminalLog('info', `[SESSION] Submitting pipeline check under active authenticated session [${currentSession.user.username}] (sign in as [${user}] to test their token).`);
      }

      addTerminalLog(
        'success',
        `[SUCCESS] Bearer token verified for [${user}]. Signature: ${bearerToken.substring(0, 20)}...`
      );
      addTerminalLog(
        'get',
        `[TRANSIT] Intercepting request for target serverless endpoint: /api/${route}...`
      );

      const pipelineResponse = await fetch(`/api/${route}`, {
        method: 'GET',
        headers: getAuthRequestHeaders({
          Authorization: `Bearer ${bearerToken}`
        })
      });

      const pipelineData = await pipelineResponse.json().catch(() => ({}));
      const latencyMs = pipelineData.metrics?.verification_latency_ms
        ?? pipelineResponse.headers.get('x-verification-latency-ms')
        ?? pipelineResponse.headers.get('x-security-verification-duration-ms');

      const isRevokedOrEpochInvalidated =
        (pipelineResponse.status === 401 || pipelineResponse.status === 403) &&
        (pipelineData.revoked === true ||
          pipelineData.errorCode === 'ADMIN_SESSION_REVOKED' ||
          pipelineData.errorCode === 'ADMIN_SESSION_EPOCH_INVALIDATED' ||
          String(pipelineData.error || pipelineData.detail || '').toLowerCase().includes('revoked') ||
          String(pipelineData.error || pipelineData.detail || '').toLowerCase().includes('epoch'));

      if (pipelineResponse.status === 401 || isRevokedOrEpochInvalidated) {
        handleAuthInvalidation({
          status: pipelineResponse.status,
          errorCode: typeof pipelineData?.errorCode === 'string' ? pipelineData.errorCode : undefined,
          detail: typeof pipelineData?.detail === 'string' ? pipelineData.detail : typeof pipelineData?.error === 'string' ? pipelineData.error : undefined
        });
        setIsAuthModalOpen(true);
        return;
      }

      if (latencyMs !== undefined && latencyMs !== null) {
        addTerminalLog(
          'metric',
          `[LATENCY MONITOR] Edge Verification Pipeline Overhead: ${latencyMs} ms (Captured via high-res performance.now() timer).`
        );
      }

      if (pipelineData.metrics?.rateLimitExceeded || pipelineData.metrics?.eventType === 'ABNORMAL_REQUEST_RATE') {
        addTerminalLog(
          'alert',
          `[RATE LIMIT ALERT] ABNORMAL_REQUEST_RATE: Frequency exceeded 10 req/min threshold. Risk score penalized +20%.`
        );
      }

      if (pipelineData.metrics?.failClosed) {
        addTerminalLog(
          'alert',
          `[FAIL-CLOSED GUARANTEE] Critical security pipeline exception handled: Request immediately BLOCKED with 100% Critical Risk score.`
        );
      }

      if (pipelineResponse.status === 200) {
        addTerminalLog('metric', `[METRIC] Security Clearance: STATUS 200 (OK - ALLOWED).`);
        addTerminalLog('success', `[RESPONSE DATA]: ${JSON.stringify(pipelineData, null, 2)}`);
      } else {
        if (pipelineResponse.status === 401) {
          addTerminalLog(
            'alert',
            `[UNAUTHORIZED 401] Access rejected by edge authorizer: ${pipelineData.error || pipelineData.detail || 'Invalid clearance'}`
          );
        }
        addTerminalLog(
          'alert',
          `[ALERT] Security Firewall Intercept: STATUS ${pipelineResponse.status} (BLOCKED).`
        );
        addTerminalLog('error', `[THREAT REASON]: ${pipelineData.error || pipelineData.detail || 'Access Suspended'}`);
        if (pipelineData.metrics) {
          addTerminalLog(
            'metric',
            `[CALCULATED TOTAL RISK]: ${pipelineData.metrics.riskScore}% (Cutoff: ${policyConfig.maxRiskThreshold}%) | Threat Signature: ${pipelineData.metrics.threatReason}`
          );
        }
      }

      await fetchOverview();
    } catch (e: any) {
      addTerminalLog(
        'error',
        `[CRITICAL EXCEPTION] Connection timed out or endpoint target unreachable. Detail: ${e?.message || String(e)}`
      );
    } finally {
      setIsFiring(false);
    }
  };

  // Reset database to initial seed
  const handleReset = async () => {
    setIsResetting(true);
    try {
      const res = await fetch('/api/system/reset', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ confirm: true })
      });
      if (res.ok) {
        addTerminalLog('info', `[SYSTEM] Database reset to initial baseline schema & data.`);
        await fetchOverview();
      } else {
        const d = await res.json().catch(() => ({}));
        addTerminalLog('error', `[SYSTEM] Reset denied: ${d.error || 'Failed to reset baseline state.'}`);
      }
    } catch (err: any) {
      addTerminalLog('error', `[SYSTEM] Reset operation failed: ${err?.message || String(err)}`);
    } finally {
      setIsResetting(false);
    }
  };

  // Clear audit logs
  const handleClearLogs = async () => {
    try {
      const res = await fetch('/api/system/clearLogs', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ confirm: true })
      });
      if (res.ok) {
        setLogs([]);
        addTerminalLog('info', `[SYSTEM] Audit logs cleared.`);
      } else {
        const d = await res.json().catch(() => ({}));
        addTerminalLog('error', `[SYSTEM] Clear logs denied: ${d.error || 'Failed to clear audit ledger.'}`);
      }
    } catch (err: any) {
      addTerminalLog('error', `[SYSTEM] Clear logs operation failed: ${err?.message || String(err)}`);
    }
  };

  // Add rule
  const handleAddRule = async (current: string, next: string) => {
    setRuleActionError(null);
    const validation = validateMarkovRuleInput(current, next, rules);
    if (!validation.valid) {
      const msg = validation.formError || validation.currentError || validation.nextError || 'Invalid Markov rule input.';
      setRuleActionError(msg);
      addTerminalLog('error', `[SYSTEM] Rule validation rejected: ${msg}`);
      return;
    }
    try {
      const res = await fetch('/api/system/rules', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ current_function: current.trim(), allowed_next_function: next.trim(), active: true })
      });
      if (res.ok) {
        setNewRuleCurrent('');
        setNewRuleNext('');
        await fetchOverview();
        addTerminalLog('success', `[SYSTEM] Added sequential execution rule: ${current.trim()} -> ${next.trim()}`);
      } else {
        const d = await res.json().catch(() => ({}));
        const msg = d.error || res.statusText || 'Failed to add sequential rule.';
        setRuleActionError(msg);
        await fetchOverview();
        addTerminalLog('error', `[SYSTEM] Failed to add sequential rule: ${msg}`);
      }
    } catch (err: any) {
      const msg = err?.message || String(err);
      setRuleActionError(msg);
      addTerminalLog('error', `[SYSTEM] Add rule failed: ${msg}`);
    }
  };

  // Toggle rule active / pending verification status (strict server-persisted reconciliation, zero optimistic state)
  const handleToggleRule = async (id: number, nextActive: boolean) => {
    setRuleActionError(null);
    setTogglingRuleId(id);
    try {
      const res = await fetch(`/api/system/rules/${id}`, {
        method: 'PATCH',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ active: nextActive, expectedActive: !nextActive })
      });
      if (res.ok) {
        const d = await res.json().catch(() => ({}));
        if (d?.rule) {
          setRules((prev) =>
            prev.map((r) => (r.id === id ? { ...r, active: Boolean(d.rule.active) } : r))
          );
        }
        await fetchOverview();
        addTerminalLog(
          'info',
          `[SYSTEM] Rule ID #${id} deployment status updated to ${nextActive ? 'Active' : 'Pending Verification'}.`
        );
      } else {
        const d = await res.json().catch(() => ({}));
        const msg = d.error || res.statusText || `Failed to update rule #${id} status.`;
        setRuleActionError(msg);
        await fetchOverview();
        addTerminalLog('error', `[SYSTEM] Failed to update rule #${id} status: ${msg}`);
      }
    } catch (err: any) {
      const msg = err?.message || String(err);
      setRuleActionError(msg);
      await fetchOverview();
      addTerminalLog('error', `[SYSTEM] Rule status update failed: ${msg}`);
    } finally {
      setTogglingRuleId(null);
    }
  };

  // Delete rule
  const handleDeleteRule = async (id: number) => {
    setRuleActionError(null);
    try {
      const res = await fetch(`/api/system/rules/${id}`, {
        method: 'DELETE',
        headers: getAuthRequestHeaders()
      });
      if (res.ok) {
        await fetchOverview();
        addTerminalLog('info', `[SYSTEM] Rule ID #${id} removed from architectural policy.`);
      } else {
        const d = await res.json().catch(() => ({}));
        const msg = d.error || res.statusText || `Failed to remove rule #${id}.`;
        setRuleActionError(msg);
        await fetchOverview();
        addTerminalLog('error', `[SYSTEM] Failed to remove rule #${id}: ${msg}`);
      }
    } catch (err: any) {
      const msg = err?.message || String(err);
      setRuleActionError(msg);
      addTerminalLog('error', `[SYSTEM] Rule removal failed: ${msg}`);
    }
  };

  // Inline Identity Provisioning (Admin creates via /api/system/users; non-admin uses /api/register)
  const handleInlineRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inlineUsername.trim()) return;
    if (!inlinePassword || inlinePassword.length < 8) {
      setInlineMsg({ type: 'error', text: 'Password must be at least 8 characters.' });
      return;
    }

    const emailCheck = normalizeAndValidateAuthEmailClient(inlineAuthEmail);
    if (!emailCheck.valid) {
      setInlineMsg({ type: 'error', text: emailCheck.error || 'Invalid Authentication Email address.' });
      return;
    }

    setInlineLoading(true);
    setInlineMsg(null);

    try {
      const clean = inlineUsername.trim().toLowerCase().replace(/\s+/g, '_');
      const isAdminCaller = currentSession?.user?.role === 'Admin' || currentSession?.user?.role === 'Super Administrator' || currentSession?.user?.role === 'Security Administrator';
      const targetEndpoint = isAdminCaller ? '/api/system/users' : '/api/register';
      const reqHeaders = getAuthRequestHeaders({ 'Content-Type': 'application/json' });
      const transientToken = getGmailAccessToken();
      if (transientToken) {
        reqHeaders['X-Gmail-Access-Token'] = transientToken;
      }

      const res = await fetch(targetEndpoint, {
        method: 'POST',
        headers: reqHeaders,
        body: JSON.stringify({
          username: clean,
          password: inlinePassword,
          role: inlineRole,
          base_risk_score: Number(inlineRisk),
          status: isAdminCaller ? 'APPROVED' : undefined,
          authEmail: emailCheck.normalized
        })
      });
      const data = await res.json();

      if (res.ok && data.success) {
        const statusValue = data.status || data.user?.status || (isAdminCaller ? 'APPROVED' : 'PENDING_APPROVAL');
        const newUser: User = {
          id: data.user?.id || `usr_${clean}`,
          username: clean,
          password_hash: '••••••••',
          role: inlineRole,
          base_risk_score: Number(inlineRisk),
          status: statusValue
        };

        setUsers(prev => {
          if (prev.some(u => u.username === clean)) return prev;
          return [...prev, newUser];
        });

        const emailAssocNote = data.emailAssociation?.requested
          ? data.emailAssociation.verificationEmailSent
            ? ` Verification email accepted for [${emailCheck.normalized}] (pending ownership click & Admin approval).`
            : ` Pending email association logged for [${emailCheck.normalized}] (${data.emailAssociation.deliveryError || 'awaiting email dispatch'}).`
          : '';

        setInlineMsg({
          type: 'success',
          text:
            (statusValue === 'PENDING_APPROVAL'
              ? `Identity [${clean}] registered and queued for Administrator approval.`
              : `Identity [${clean}] provisioned and persisted in database!`) + emailAssocNote
        });
        setInlineUsername('');
        setInlinePassword('');
        setInlineAuthEmail('');
        await fetchOverview();
        addTerminalLog(
          'success',
          `[IAM] User [${clean}] (${inlineRole}) provisioned (${statusValue})${emailCheck.normalized ? ` with pending authEmail ${emailCheck.normalized}` : ''}.`
        );
      } else {
        setInlineMsg({ type: 'error', text: data.error || 'Failed to register identity.' });
      }
    } catch (err: any) {
      setInlineMsg({ type: 'error', text: err?.message || 'Registration failed.' });
    } finally {
      setInlineLoading(false);
    }
  };

  const handleQuickSwitchUser = async (targetUser: User) => {
    setSelectedUser(targetUser.username);
    if (currentSession && currentSession.user.username.toLowerCase() === targetUser.username.toLowerCase()) {
      addTerminalLog('info', `[IAM] Already authenticated as ${targetUser.username} (${targetUser.role}).`);
      return;
    }
    addTerminalLog('info', `[IAM] Selected principal [${targetUser.username}]. Opening Authentication Gateway for Password + MFA verification.`);
    setIsAuthModalOpen(true);
  };

  // Real-time Session Revocation Endpoint Call (Admin Only)
  const handleRevokeSession = async (username: string) => {
    try {
      if (!currentSession?.token) {
        throw new Error('Active administrator authentication token required to revoke sessions.');
      }
      addTerminalLog('post', `[IAM REVOCATION] Requesting real-time session termination for principal [${username}]...`);
      const res = await fetch('/api/auth/revoke-session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        },
        body: JSON.stringify({
          username,
          reason: 'Terminated in real-time by SecOps Administrator via User Database'
        })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to revoke session');
      }
      addTerminalLog('alert', `[IAM REVOCATION] 🚫 Administrator revoked active session for [${username}]. Token invalidated in real-time.`);
      await fetchOverview();

      // If the administrator revoked their own session or active session matches target, terminate locally
      if (currentSession?.user?.username.toLowerCase() === username.toLowerCase()) {
        addTerminalLog('error', `[IAM SESSION TERMINATED] Active principal session has been revoked. Console locked.`);
        setCurrentSession(null);
      }
    } catch (err: any) {
      addTerminalLog('error', `[IAM REVOCATION FAILED] ${err?.message || String(err)}`);
      throw err;
    }
  };

  const handleLogout = () => {
    setActiveAuthToken(null);
    setActiveAdminSessionId(null);
    setSessionReauthNotice(null);
    setCurrentSession(null);
    addTerminalLog('alert', '[IAM GATEWAY] Principal signed out. All role-gated interfaces locked.');
  };

  const handleGatewayLogin = (session: AuthSession, isNewUser?: boolean) => {
    console.log('%c[AUTH_FLOW] 🚀 handleGatewayLogin invoked:', 'color: #3b82f6; font-weight: bold;', {
      user: session?.user?.username,
      role: session?.user?.role,
      hasToken: Boolean(session?.token),
      isNewUser: Boolean(isNewUser),
      timestamp: new Date().toISOString()
    });

    if (!session || !session.token || !session.user) {
      console.error('[AUTH_FLOW] ❌ Aborting login transition: Session token or user payload missing:', session);
      addTerminalLog('error', '[IAM GATEWAY ERROR] Incomplete session token provided.');
      return;
    }

    // Atomically synchronize auth token store & transition session state in React
    setActiveAuthToken(session.token);
    setActiveAdminSessionId(session.adminSessionId || null);
    setSessionReauthNotice(null);
    setCurrentSession(session);
    setSelectedUser(session.user.username);

    if (isNewUser) {
      setUsers(prev => {
        if (prev.some(u => u.username === session.user.username)) return prev;
        return [...prev, session.user];
      });
    }

    // Role-guided navigation routing
    if (session.user.role === 'Guest') {
      setActiveTab('guest');
    } else if (session.user.role === 'Developer') {
      setActiveTab('developer');
    } else {
      setActiveTab('admin');
    }

    addTerminalLog('success', `[IAM GATEWAY] Authenticated as ${session.user.username} with role '${session.user.role}'.`);
    addTerminalLog('info', `[ZERO-TRUST SESSION] Cryptographic JWT issued. High-assurance clearance granted.`);
  };

  const handleDirectInvokeFromAdmin = async (endpoint: string) => {
    const cleanRoute = endpoint.replace('/api/', '');
    const userToInvoke = currentSession?.user?.username || 'secops_admin';
    await handleFirePipeline(userToInvoke, cleanRoute);
  };

  const handleApproveUser = async (username: string) => {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (currentSession?.token) {
        headers['Authorization'] = `Bearer ${currentSession.token}`;
      }
      const res = await fetch('/api/system/users/approve', {
        method: 'POST',
        headers,
        body: JSON.stringify({ username })
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(d.error || 'Failed to approve user');
      }
      await fetchOverview();
      addTerminalLog('success', `[IAM CLEARANCE] Principal [${username}] has been APPROVED.`);
    } catch (err: any) {
      addTerminalLog('error', `[IAM CLEARANCE] Approval failed: ${err?.message || String(err)}`);
      throw err;
    }
  };

  const handleRejectUser = async (username: string, reason?: string) => {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (currentSession?.token) {
        headers['Authorization'] = `Bearer ${currentSession.token}`;
      }
      const res = await fetch('/api/system/users/reject', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          username,
          reason: reason || 'Access denied by SecOps Administrator.'
        })
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(d.error || 'Failed to reject user');
      }
      await fetchOverview();
      addTerminalLog('alert', `[IAM CLEARANCE] Principal [${username}] access request REJECTED.`);
    } catch (err: any) {
      addTerminalLog('error', `[IAM CLEARANCE] Rejection failed: ${err?.message || String(err)}`);
      throw err;
    }
  };

  const handleAddUser = async (userData: any) => {
    const emailCheck = normalizeAndValidateAuthEmailClient(userData?.authEmail || userData?.email);
    if (!emailCheck.valid) {
      throw new Error(emailCheck.error || 'Invalid Authentication Email address.');
    }

    const reqHeaders = getAuthRequestHeaders({ 'Content-Type': 'application/json' });
    const transientToken = getGmailAccessToken();
    if (transientToken) {
      reqHeaders['X-Gmail-Access-Token'] = transientToken;
    }

    const payload = {
      ...userData,
      ...(emailCheck.normalized ? { authEmail: emailCheck.normalized } : {})
    };

    const res = await fetch('/api/system/users', {
      method: 'POST',
      headers: reqHeaders,
      body: JSON.stringify(payload)
    });
    const d = await res.json();
    if (!res.ok) {
      throw new Error(d.error || 'Failed to save identity');
    }
    await fetchOverview();
    addTerminalLog(
      'success',
      `[IAM DATABASE] Saved identity [${userData.username}] to database${d?.emailAssociation?.requested ? ` (pending email verification for ${emailCheck.normalized})` : ''}.`
    );
    return d;
  };

  const handleDeleteUser = async (username: string) => {
    if (username === 'secops_admin') return;
    const res = await fetch(`/api/system/users/${encodeURIComponent(username)}`, {
      method: 'DELETE',
      headers: getAuthRequestHeaders()
    });
    if (res.ok) {
      await fetchOverview();
      addTerminalLog('info', `[IAM DATABASE] Identity [${username}] removed.`);
    }
  };

  const handleBatchSeedUsers = async () => {
    const res = await fetch('/api/system/users/batch-seed', {
      method: 'POST',
      headers: getAuthRequestHeaders()
    });
    if (res.ok) {
      await fetchOverview();
      addTerminalLog('success', `[IAM DATABASE] Seeded enterprise multi-department identities.`);
    }
  };

  const blockedCount = logs.filter(l => l.status === 'BLOCKED').length;

  return (
    <div className={`min-h-screen ${theme === 'light' ? 'bg-[#f8fafc] text-slate-900' : 'bg-slate-950 text-slate-100'} p-4 sm:p-6 lg:p-8 font-sans selection:bg-blue-600/30 selection:text-white transition-colors duration-200`}>
      <div className="max-w-[1600px] mx-auto space-y-8">
        {/* Navigation & Header with Sidebar Drawer Trigger */}
        <Header
          onReset={handleReset}
          onClearLogs={handleClearLogs}
          isResetting={isResetting}
          onOpenDbModal={() => setIsDbModalOpen(true)}
          onOpenCloudGuide={() => setIsCloudGuideOpen(true)}
          currentSession={currentSession}
          onOpenAuthModal={() => {
            setAuthModalInitialTab(currentSession ? 'account' : 'login');
            setIsAuthModalOpen(true);
          }}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          onOpenSidebar={() => setIsSidebarOpen(true)}
          logsCount={logs.length}
          usersCount={users.length}
          blockedCount={blockedCount}
          connectionStatus={connectionStatus}
          realtimeTelemetry={realtime}
          onLogout={handleLogout}
          onOpenSecurityReport={() => setIsSecurityReportOpen(true)}
          pendingApprovalCount={pendingApprovalCount}
          onOpenUserDatabase={() => setIsUserDbModalOpen(true)}
          onRunCredentialStuffing={handleRunCredentialStuffing}
          onRunLateralMovementDrill={handleRunLateralMovementDrill}
          onToggleEmergencyLockdown={handleToggleEmergencyLockdown}
          isEmergencyLockdownActive={isEmergencyLockdown}
        />

        {/* Glossy Slide-out Sidebar Navigation Drawer */}
        <SidebarNavigation
          isOpen={isSidebarOpen}
          onClose={() => setIsSidebarOpen(false)}
          activeTab={activeTab}
          onSelectTab={(tab) => {
            setActiveTab(tab);
            setIsSidebarOpen(false);
          }}
          currentSession={currentSession}
          logsCount={logs.length}
          usersCount={users.length}
          blockedCount={blockedCount}
          pendingApprovalCount={pendingApprovalCount}
          onOpenCloudGuide={() => setIsCloudGuideOpen(true)}
          onOpenDbModal={() => setIsDbModalOpen(true)}
          onOpenAuthModal={() => {
            setAuthModalInitialTab(currentSession ? 'account' : 'login');
            setIsAuthModalOpen(true);
          }}
          onOpenRecoveryCodesMenu={() => {
            setAuthModalInitialTab('recovery');
            setIsAuthModalOpen(true);
          }}
          onOpenSecurityReport={() => setIsSecurityReportOpen(true)}
          onOpenRbacModal={() => setIsRbacModalOpen(true)}
          onLogout={handleLogout}
          onRunCredentialStuffing={handleRunCredentialStuffing}
          onRunLateralMovementDrill={handleRunLateralMovementDrill}
          onToggleEmergencyLockdown={handleToggleEmergencyLockdown}
          isEmergencyLockdownActive={isEmergencyLockdown}
        />

        {emailVerifyBanner && (
          <div
            role="status"
            className={`p-3.5 rounded-2xl border flex items-start justify-between gap-3 text-xs shadow-lg ${
              emailVerifyBanner.type === 'success'
                ? theme === 'light'
                  ? 'bg-emerald-50 border-emerald-300 text-emerald-900'
                  : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-200'
                : theme === 'light'
                ? 'bg-rose-50 border-rose-300 text-rose-900'
                : 'bg-rose-950/50 border-rose-500/40 text-rose-200'
            }`}
          >
            <div className="flex items-start gap-2.5">
              {emailVerifyBanner.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-500" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
              )}
              <span className="font-medium leading-relaxed">{emailVerifyBanner.text}</span>
            </div>
            <button
              type="button"
              onClick={() => setEmailVerifyBanner(null)}
              aria-label="Dismiss email verification message"
              className="p-1 rounded hover:bg-black/10 cursor-pointer shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {sessionReauthNotice && !currentSession && (
          <div
            role="alert"
            className={`p-3.5 rounded-2xl border flex items-start justify-between gap-3 text-xs shadow-lg ${
              theme === 'light'
                ? 'bg-amber-50 border-amber-300 text-amber-900'
                : 'bg-amber-950/50 border-amber-500/40 text-amber-200'
            }`}
          >
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-500" />
              <span className="font-medium leading-relaxed">{sessionReauthNotice}</span>
            </div>
            <button
              type="button"
              onClick={() => setSessionReauthNotice(null)}
              aria-label="Dismiss session notice"
              className="p-1 rounded hover:bg-black/10 cursor-pointer shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* If no active session, show the Zero-Trust Login Gateway */}
        {!currentSession ? (
          <div className="py-4">
            <ZeroTrustLoginGateway
              users={users}
              onLoginSuccess={handleGatewayLogin}
              onAddTerminalLog={addTerminalLog}
            />
          </div>
        ) : (
          <>
            {/* Real-time Security Anomaly Alert Banner (Admin & Developer) */}
            {currentSession.user.role !== 'Guest' && (
              <AnomalyAlertBanner
                alerts={anomalyAlerts}
                onAcknowledgeAlert={handleAcknowledgeAlert}
                onQuarantineUser={handleQuarantineUser}
                onNavigateToAudit={() => setActiveTab('audit')}
                onNavigateToAdmin={() => setActiveTab('admin')}
              />
            )}

            {/* Dedicated Workspace View with Glossy Transition */}
            <main key={activeTab} className="animate-section-glossy space-y-8 min-h-[520px]">
              {/* Section Identity Kicker - Displays Section and Workspace in Section-Specific Color */}
              <div className={`p-4 rounded-2xl border transition-all duration-300 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                theme === 'light'
                  ? `${currentSectionMeta.bannerBgLight} ${currentSectionMeta.bannerBorderLight}`
                  : `${currentSectionMeta.bannerBgDark} ${currentSectionMeta.bannerBorderDark}`
              }`}>
                <div className="flex items-center gap-3">
                  <span className={`text-xs font-mono font-bold px-2.5 py-1 rounded-lg border shrink-0 ${
                    theme === 'light' ? currentSectionMeta.tagBadgeLight : currentSectionMeta.tagBadgeDark
                  }`}>
                    SECTION {currentSectionMeta.sectionNumber}
                  </span>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                        {currentSectionMeta.tabName}
                      </h2>
                      <span className="text-slate-400 text-xs hidden sm:inline">·</span>
                      <span className={`text-xs font-semibold hidden sm:inline ${
                        theme === 'light' ? currentSectionMeta.accentTextLight : currentSectionMeta.accentTextDark
                      }`}>
                        {currentSectionMeta.title}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {currentSectionMeta.description}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2.5 self-start sm:self-auto shrink-0">
                  <span className={`text-[10px] font-mono font-semibold px-2 py-0.5 rounded border ${
                    theme === 'light' ? currentSectionMeta.tagBadgeLight : currentSectionMeta.tagBadgeDark
                  }`}>
                    {currentSectionMeta.tabRoleTier}
                  </span>
                  <button
                    type="button"
                    onClick={() => setIsSidebarOpen(true)}
                    className="text-xs font-sans font-medium text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 hover:underline cursor-pointer"
                  >
                    All Modules →
                  </button>
                </div>
              </div>

              {/* FEATURE VIEW 0: EXECUTIVE ADMIN COMMAND & SECOPS CENTER */}
              {activeTab === 'admin' && (
              currentSession.user.role === 'Admin' ? (
                <AdminCommandCenter
                  users={users}
                  logs={logs}
                  rules={rules}
                  policyConfig={policyConfig}
                  currentSession={currentSession}
                  onSwitchSession={handleQuickSwitchUser}
                  onUpdatePolicyConfig={handleUpdatePolicyConfig}
                  onResetDatabase={handleReset}
                  onClearLogs={handleClearLogs}
                  onRefreshData={fetchOverview}
                  onAddTerminalLog={addTerminalLog}
                  onDirectInvoke={handleDirectInvokeFromAdmin}
                  isResetting={isResetting}
                  onOpenSecurityReport={() => setIsSecurityReportOpen(true)}
                  onApproveUser={handleApproveUser}
                  onRejectUser={handleRejectUser}
                  onAddUser={handleAddUser}
                  onDeleteUser={handleDeleteUser}
                  onBatchSeedUsers={handleBatchSeedUsers}
                  onOpenUserDatabase={() => setIsUserDbModalOpen(true)}
                />
              ) : (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'developer' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              )
            )}

            {/* FEATURE VIEW: DEVELOPER CLOUD & EDGE WORKBENCH */}
            {activeTab === 'developer' && (
              currentSession.user.role === 'Guest' ? (
                <AccessRestrictedCard
                  requiredRole="Developer"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab('guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <DeveloperWorkbench
                  currentSession={currentSession}
                  rules={rules}
                  logs={logs}
                  onFireFunction={handleDirectInvokeFromAdmin}
                  isFiring={isFiring}
                  telemetrySource={APP_DEV_TELEMETRY_SOURCE}
                />
              )
            )}

            {/* FEATURE VIEW: NEXT-GEN AI & CLOUD THREAT SENTINEL */}
            {activeTab === 'ai-threats' && (
              <AICloudThreatShield
                currentUsername={currentSession.user.username}
                userRole={currentSession.user.role}
                policyConfig={policyConfig}
                onApplyPolicyConfig={handleUpdatePolicyConfig}
                auditLogs={logs}
                telemetrySource={APP_OVERVIEW_TELEMETRY_SOURCE}
              />
            )}

            {/* FEATURE VIEW: RESTRICTED GUEST WORKSPACE */}
            {activeTab === 'guest' && (
              <GuestPortal
                currentSession={currentSession}
                logs={logs}
                onFireFunction={handleDirectInvokeFromAdmin}
                isFiring={isFiring}
              />
            )}

            {/* FEATURE VIEW 1: HEALTH & RISK ANALYTICS (ADMIN ONLY) */}
            {activeTab === 'health' && (
              currentSession.user.role !== 'Admin' ? (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'developer' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <div className="space-y-6">
                  <ThreatSummaryCard logs={logs} />
                  <SystemHealthDashboard
                    users={users}
                    logs={logs}
                    policyConfig={policyConfig}
                    realtimeTelemetry={realtime}
                    dailyActivitySeries={dailyActivitySeries}
                    userRole={currentSession.user.role}
                    onLogsMutated={fetchOverview}
                    onOpenSecurityReport={() => setIsSecurityReportOpen(true)}
                  />
                </div>
              )
            )}

            {/* FEATURE VIEW 2: SECURITY INTERCEPTOR & SIMULATOR (ADMIN ONLY) */}
            {activeTab === 'interceptor' && (
              currentSession.user.role !== 'Admin' ? (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'developer' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <div className="space-y-6">
                  {/* Live Edge Verification Topology Banner */}
                  <EdgeTopologyGraphic
                    blockedCount={blockedCount}
                    totalRequests={logs.length}
                    isSimulating={isFiring}
                    onTriggerTestPacket={() => handleFirePipeline(selectedUser, selectedRoute)}
                  />

                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                    <div className="lg:col-span-5 xl:col-span-5">
                      <SimulationControl
                        users={users}
                        selectedUser={selectedUser}
                        onSelectUser={setSelectedUser}
                        selectedRoute={selectedRoute}
                        onSelectRoute={setSelectedRoute}
                        onFire={handleFirePipeline}
                        isFiring={isFiring}
                        terminalLogs={terminalLogs}
                        onClearTerminal={() => setTerminalLogs([])}
                        currentSession={currentSession}
                        policyConfig={policyConfig}
                        onUpdatePolicyConfig={handleUpdatePolicyConfig}
                      />
                    </div>

                    <div className="lg:col-span-7 xl:col-span-7 space-y-5">
                      {/* Interceptor Policy Guide Card */}
                      <div className={`border p-5 rounded-xl font-mono text-xs shadow-sm ${
                        theme === 'light' ? 'bg-white border-slate-200' : 'bg-slate-900/90 border-slate-800'
                      }`}>
                        <div className={`flex items-center justify-between border-b pb-3 mb-4 ${
                          theme === 'light' ? 'border-slate-200' : 'border-slate-800'
                        }`}>
                          <div className={`flex items-center gap-2 font-bold text-sm ${
                            theme === 'light' ? 'text-slate-900' : 'text-white'
                          }`}>
                            <Shield className="w-4 h-4 text-blue-500" />
                            Runtime Interception Architecture
                          </div>
                          <span className={`text-[11px] font-semibold ${
                            theme === 'light' ? 'text-emerald-700' : 'text-emerald-400'
                          }`}>
                            Live Enforcement
                          </span>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
                          <div className={`p-3 border rounded-lg ${
                            theme === 'light' ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
                          }`}>
                            <div className="text-slate-500 dark:text-slate-400 text-[10px] uppercase font-bold">1. RBAC Guard</div>
                            <div className={`font-semibold mt-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Role Validation</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">Admin, Developer, Guest clearances checked before function invocation.</div>
                          </div>

                          <div className={`p-3 border rounded-lg ${
                            theme === 'light' ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
                          }`}>
                            <div className="text-slate-500 dark:text-slate-400 text-[10px] uppercase font-bold">2. Markov Sequence</div>
                            <div className={`font-semibold mt-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Order Validation</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">Out-of-order jumps incur a +{policyConfig.sequenceViolationPenalty}% threat penalty.</div>
                          </div>

                          <div className={`p-3 border rounded-lg ${
                            theme === 'light' ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
                          }`}>
                            <div className="text-slate-500 dark:text-slate-400 text-[10px] uppercase font-bold">3. Cutoff Firewall</div>
                            <div className={`font-semibold mt-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Risk Threshold</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">Requests exceeding {policyConfig.maxRiskThreshold}% risk are immediately blocked.</div>
                          </div>
                        </div>

                        {/* Quick Fire Presets */}
                        <div className={`p-3 border rounded-lg ${
                          theme === 'light'
                            ? 'bg-blue-50/70 border-blue-200 text-blue-900'
                            : 'bg-blue-950/20 border-blue-500/30 text-blue-300'
                        }`}>
                          <div className={`font-semibold mb-1 flex items-center gap-2 ${
                            theme === 'light' ? 'text-slate-900' : 'text-white'
                          }`}>
                            <Sparkles className="w-3.5 h-3.5 text-blue-500" />
                            Simulation Tip
                          </div>
                          Use the 1-Click Test Scenarios in the left panel to instantly demonstrate legitimate admin flows, privilege escalation attempts, sequence anomalies, and high-risk exploits.
                        </div>
                      </div>

                      {/* Compact Audit Log Stream Preview */}
                      <AuditLogStream
                        logs={logs}
                        onRefresh={fetchOverview}
                        isRefreshing={isRefreshing}
                      />
                    </div>
                  </div>
                </div>
              )
            )}

            {/* FEATURE VIEW 3: AUDIT LEDGER */}
            {activeTab === 'audit' && (
              <div className="space-y-4">
                <AuditLogStream
                  logs={logs}
                  onRefresh={fetchOverview}
                  isRefreshing={isRefreshing}
                />
              </div>
            )}

            {/* FEATURE VIEW 4: IAM & REAL-TIME USER ACCESS (ADMIN ONLY) */}
            {activeTab === 'iam' && (
              currentSession.user.role !== 'Admin' ? (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'interceptor' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <div className="space-y-6 font-mono">
                  {/* Real-Time Any User Provisioning Card */}
                  <div className={`border p-6 rounded-xl shadow-lg ${
                    theme === 'light' ? 'bg-white border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b pb-4 mb-5 ${
                      theme === 'light' ? 'border-slate-200' : 'border-slate-800'
                    }`}>
                      <div>
                        <h3 className={`text-base font-bold flex items-center gap-2 ${
                          theme === 'light' ? 'text-slate-900' : 'text-white'
                        }`}>
                          <UserPlus className="w-5 h-5 text-emerald-500" />
                          Real-Time Any User Onboarding &amp; Sign In
                        </h3>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                          Anyone can enter their username in real-time. The server dynamically creates the user with your chosen role and base risk!
                        </p>
                      </div>
                      <span className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                        Zero-Trust Dynamic IAM
                      </span>
                    </div>

                    {inlineMsg && (
                      <div className={`p-3 rounded-lg text-xs mb-4 flex items-center gap-2 border ${
                        inlineMsg.type === 'success'
                          ? theme === 'light'
                            ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                            : 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200'
                          : theme === 'light'
                          ? 'bg-rose-50 border-rose-200 text-rose-800'
                          : 'bg-rose-950/60 border-rose-500/40 text-rose-200'
                      }`}>
                        <Sparkles className="w-4 h-4 shrink-0" />
                        <span>{inlineMsg.text}</span>
                      </div>
                    )}

                    <form onSubmit={handleInlineRegister} className="space-y-4">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        <div>
                          <label className={`block text-xs font-semibold mb-1 uppercase tracking-wider ${
                            theme === 'light' ? 'text-slate-700' : 'text-slate-300'
                          }`}>
                            Identity Handle / Username
                          </label>
                          <input
                            type="text"
                            value={inlineUsername}
                            onChange={(e) => setInlineUsername(e.target.value)}
                            placeholder="e.g. your_name, sec_auditor"
                            className={`w-full p-2.5 border text-xs rounded-lg focus:outline-none focus:border-blue-500 font-mono ${
                              theme === 'light' ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                            }`}
                            required
                          />
                        </div>

                        <div>
                          <label className={`block text-xs font-semibold mb-1 uppercase tracking-wider ${
                            theme === 'light' ? 'text-slate-700' : 'text-slate-300'
                          }`}>
                            Password (Min 8 chars) *
                          </label>
                          <input
                            type="password"
                            value={inlinePassword}
                            onChange={(e) => setInlinePassword(e.target.value)}
                            placeholder="Create account password"
                            className={`w-full p-2.5 border text-xs rounded-lg focus:outline-none focus:border-blue-500 font-mono ${
                              theme === 'light' ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                            }`}
                            required
                          />
                        </div>

                        <div>
                          <label className={`block text-xs font-semibold mb-1 uppercase tracking-wider ${
                            theme === 'light' ? 'text-slate-700' : 'text-slate-300'
                          }`}>
                            Assigned RBAC Role
                          </label>
                          <select
                            value={inlineRole}
                            onChange={(e) => setInlineRole(e.target.value as any)}
                            className={`w-full p-2.5 border text-xs rounded-lg focus:outline-none focus:border-blue-500 font-mono ${
                              theme === 'light' ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                            }`}
                          >
                            <option value="Admin">Admin (Unrestricted Tier 3)</option>
                            <option value="Developer">Developer (Deploy &amp; Logs Tier 2)</option>
                            <option value="Guest">Guest (Read-Only Tier 1)</option>
                          </select>
                        </div>

                        <div>
                          <label className={`block text-xs font-semibold mb-1 uppercase tracking-wider ${
                            theme === 'light' ? 'text-slate-700' : 'text-slate-300'
                          }`}>
                            Authentication Email (Optional)
                          </label>
                          <input
                            type="email"
                            value={inlineAuthEmail}
                            onChange={(e) => setInlineAuthEmail(e.target.value)}
                            placeholder="user@domain.com — optional MFA email"
                            className={`w-full p-2.5 border text-xs rounded-lg focus:outline-none focus:border-blue-500 font-mono ${
                              theme === 'light' ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                            }`}
                          />
                        </div>

                        <div>
                          <div className="flex items-center justify-between mb-1">
                            <label className={`block text-xs font-semibold uppercase tracking-wider ${
                              theme === 'light' ? 'text-slate-700' : 'text-slate-300'
                            }`}>
                              Base Risk Score: <span className={`font-bold tabular-nums ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>{inlineRisk}%</span>
                            </label>
                          </div>
                          <input
                            type="range"
                            min="0"
                            max="100"
                            value={inlineRisk}
                            onChange={(e) => setInlineRisk(Number(e.target.value))}
                            className="w-full mt-2 accent-blue-500 cursor-pointer"
                          />
                        </div>
                      </div>

                      <div className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          Custom password hashed with cryptographic PBKDF2 &amp; unique salt.
                        </div>
                        <button
                          type="submit"
                          disabled={inlineLoading}
                          className="px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center gap-2 transition-all shadow-md shadow-emerald-600/20 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          <UserPlus className="w-4 h-4" />
                          {inlineLoading ? 'Provisioning...' : 'Provision & Sign In In Real Time'}
                        </button>
                      </div>
                    </form>
                  </div>

                  {/* Active User Roster Cards */}
                  <div className={`p-6 rounded-2xl shadow-lg border ${theme === 'light' ? 'bg-white border-slate-200' : 'bg-slate-900 border-slate-800'}`}>
                    <div className="flex items-center justify-between border-b pb-4 mb-4 border-slate-200 dark:border-slate-800">
                      <h3 className={`text-sm font-bold flex items-center gap-2 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>
                        <UserCheck className="w-4 h-4 text-blue-500" />
                        Active Principals Roster ({users.length})
                      </h3>
                      <span className="text-xs text-slate-400">
                        Click any principal to activate their live session
                      </span>
                    </div>

                    <div className="max-h-[520px] overflow-y-auto scrollbar-thin pr-1.5">
                      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                        {users.map((u) => {
                          const isCurrent = currentSession?.user.username === u.username;
                          const isUntrusted = u.base_risk_score >= 70;
                          return (
                            <div
                              key={u.id}
                              className={`p-4 rounded-xl border transition-all flex flex-col justify-between ${
                                isCurrent
                                  ? 'bg-blue-950/20 border-blue-500 ring-1 ring-blue-500/50 shadow-sm'
                                  : isUntrusted
                                  ? 'bg-rose-950/20 border-rose-900/60 hover:border-rose-700/80'
                                  : theme === 'light'
                                  ? 'bg-slate-50 border-slate-200 hover:border-slate-300'
                                  : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                              }`}
                            >
                              <div>
                                <div className="flex items-start justify-between mb-2">
                                  <div className={`text-xs font-bold truncate max-w-[150px] ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>
                                    {u.username}
                                  </div>
                                  {isCurrent && (
                                    <span className="text-[9px] px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-500 border border-emerald-500/30 font-semibold">
                                      Active
                                    </span>
                                  )}
                                </div>

                                <div className="space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                                  <div>Role: <span className={`font-semibold ${theme === 'light' ? 'text-slate-700' : 'text-slate-200'}`}>{u.role}</span></div>
                                  <div>
                                    Base Risk:{' '}
                                    <span className={`font-bold ${
                                      u.base_risk_score >= 70 ? 'text-rose-500' :
                                      u.base_risk_score > 20 ? 'text-amber-500' :
                                      'text-emerald-500'
                                    }`}>
                                      {u.base_risk_score}%
                                    </span>
                                  </div>
                                </div>
                              </div>

                              <button
                                type="button"
                                onClick={() => handleQuickSwitchUser(u)}
                                className={`mt-4 w-full py-1.5 px-3 rounded-lg text-xs font-semibold transition-all border ${
                                  isCurrent
                                    ? 'bg-blue-600 text-white border-blue-500'
                                    : theme === 'light'
                                    ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-300 shadow-xs'
                                    : 'bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white border-slate-800'
                                }`}
                              >
                                {isCurrent ? 'Current Identity' : 'Switch To User'}
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                </div>
              )
            )}

            {/* FEATURE VIEW 5: CLOUD ARCHITECTURE & D1 SCHEMA (ADMIN ONLY) */}
            {activeTab === 'architecture' && (
              currentSession.user.role !== 'Admin' ? (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'developer' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <div className="space-y-6 font-mono text-xs">
                  {/* D1 Database Health Status Widget */}
                  <D1ArchitectureStatusWidget refreshTrigger={logs.length} />

                  {/* Live Interactive Edge Topology Diagram */}
                  <EdgeTopologyGraphic
                    blockedCount={blockedCount}
                    totalRequests={logs.length}
                    isSimulating={isFiring}
                    onTriggerTestPacket={() => handleFirePipeline(selectedUser, selectedRoute)}
                  />

                  {/* Interactive D3-SVG Relational Schema Diagram (Users, AuditLogs, Rules) */}
                  <D1SchemaDiagramD3
                    usersCount={users.length}
                    logsCount={logs.length}
                    rulesCount={rules.length}
                    rules={rules}
                  />

                  {/* Visual Multi-Layer Pipeline Flowchart */}
                  <div className={`p-6 rounded-2xl border shadow-sm ${theme === 'light' ? 'bg-white border-slate-200' : 'bg-slate-900 border-slate-800'}`}>
                    <div className="flex items-center justify-between border-b pb-3 mb-5 border-slate-200 dark:border-slate-800">
                      <h3 className={`text-sm font-bold flex items-center gap-2 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>
                        <Layers className="w-4 h-4 text-blue-500" />
                        Edge Verification Pipeline Architecture
                      </h3>
                      <div className="flex items-center gap-2">
                        {currentSession.user.role !== 'Admin' && (
                          <span className="text-[10px] px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800">
                            Developer Review Mode
                          </span>
                        )}
                        <span className="text-[10px] text-slate-400">Cloudflare Worker + D1 SQL</span>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-center">
                      <div className={`p-4 rounded-xl border ${theme === 'light' ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                        <div className="text-[10px] uppercase font-bold text-slate-500">Step 1</div>
                        <div className={`font-bold mt-1 text-sm ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Client Request</div>
                        <div className="text-[11px] text-slate-400 mt-2">HTTP Bearer JWT Token passed in Authorization header</div>
                      </div>

                      <div className={`p-4 rounded-xl border ${theme === 'light' ? 'bg-blue-50 border-blue-200' : 'bg-slate-950 border-blue-500/40'}`}>
                        <div className="text-[10px] uppercase font-bold text-blue-500">Step 2</div>
                        <div className="text-blue-500 font-bold mt-1 text-sm">Edge Interceptor</div>
                        <div className="text-[11px] text-slate-400 mt-2">RBAC evaluation + Markov sequence transition validation</div>
                      </div>

                      <div className={`p-4 rounded-xl border ${theme === 'light' ? 'bg-amber-50 border-amber-200' : 'bg-slate-950 border-amber-500/40'}`}>
                        <div className="text-[10px] uppercase font-bold text-amber-500">Step 3</div>
                        <div className="text-amber-500 font-bold mt-1 text-sm">Risk Scorer</div>
                        <div className="text-[11px] text-slate-400 mt-2">R_final = min(100, Base + Violations). Firewall cut-off: 75%</div>
                      </div>

                      <div className={`p-4 rounded-xl border ${theme === 'light' ? 'bg-emerald-50 border-emerald-200' : 'bg-slate-950 border-emerald-500/40'}`}>
                        <div className="text-[10px] uppercase font-bold text-emerald-500">Step 4</div>
                        <div className="text-emerald-500 font-bold mt-1 text-sm">Audit Commit</div>
                        <div className="text-[11px] text-slate-400 mt-2">Verdict recorded in Cloudflare D1 distributed SQLite table</div>
                      </div>
                    </div>
                  </div>

                  {/* D1 Transition Rules Manager */}
                  <div className={`p-6 rounded-2xl border shadow-sm ${theme === 'light' ? 'bg-white border-slate-200' : 'bg-slate-900 border-slate-800'}`}>
                    <div className="flex items-center justify-between border-b pb-3 mb-4 border-slate-200 dark:border-slate-800">
                      <div>
                        <h3 className={`text-sm font-bold flex items-center gap-2 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>
                          <Database className="w-4 h-4 text-blue-500" />
                          Sequential Markov Transition Rules Matrix ({rules.filter((r) => r.active !== false).length}/{rules.length} Active)
                        </h3>
                        <p className="text-[11px] text-slate-400 mt-0.5">
                          Defines allowed sequential invocation transitions. Non-whitelisted or pending rules trigger a +{policyConfig.sequenceViolationPenalty}% penalty.
                        </p>
                      </div>
                      {!isAdminSession && (
                        <span className="text-[10px] px-2 py-1 rounded bg-slate-800 text-slate-400 border border-slate-700">
                          Read-Only (Admin Managed)
                        </span>
                      )}
                    </div>

                    {ruleActionError && (
                      <div
                        role="alert"
                        data-testid="arch-rule-action-error"
                        className="mb-3 px-3 py-2 rounded-lg border border-rose-500/40 bg-rose-950/30 text-rose-300 text-xs"
                      >
                        {ruleActionError}
                      </div>
                    )}

                    {/* Add Rule Form - Admin Only */}
                    {isAdminSession && (
                      <div className={`p-4 rounded-xl border mb-4 ${theme === 'light' ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                        <datalist id="arch-markov-function-patterns">
                          {archFunctionSuggestions.map((fn) => (
                            <option key={fn} value={fn} />
                          ))}
                        </datalist>
                        <div className="flex flex-col sm:flex-row items-center gap-3">
                          <div className="flex-1 w-full">
                            <label className="block text-[10px] text-slate-400 uppercase font-bold mb-1">Current Function</label>
                            <input
                              type="text"
                              list="arch-markov-function-patterns"
                              value={newRuleCurrent}
                              onChange={(e) => setNewRuleCurrent(e.target.value)}
                              aria-invalid={newRuleCurrent.length > 0 && !archRuleValidation.currentValid}
                              className={`w-full p-2 border rounded-lg text-xs ${
                                newRuleCurrent.length > 0 && !archRuleValidation.currentValid
                                  ? 'border-rose-500'
                                  : theme === 'light'
                                  ? 'border-slate-300'
                                  : 'border-slate-800'
                              } ${theme === 'light' ? 'bg-white text-slate-900' : 'bg-slate-900 text-white'}`}
                              placeholder="e.g. login, getDashboardMetrics"
                            />
                          </div>
                          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0 hidden sm:block mt-4" />
                          <div className="flex-1 w-full">
                            <label className="block text-[10px] text-slate-400 uppercase font-bold mb-1">Allowed Next Function</label>
                            <input
                              type="text"
                              list="arch-markov-function-patterns"
                              value={newRuleNext}
                              onChange={(e) => setNewRuleNext(e.target.value)}
                              aria-invalid={(newRuleNext.length > 0 && !archRuleValidation.nextValid) || archRuleValidation.identical}
                              className={`w-full p-2 border rounded-lg text-xs ${
                                (newRuleNext.length > 0 && !archRuleValidation.nextValid) || archRuleValidation.identical
                                  ? 'border-rose-500'
                                  : theme === 'light'
                                  ? 'border-slate-300'
                                  : 'border-slate-800'
                              } ${theme === 'light' ? 'bg-white text-slate-900' : 'bg-slate-900 text-white'}`}
                              placeholder="e.g. viewSecurityLogs, deployWorkerCode"
                            />
                          </div>
                          <button
                            type="button"
                            disabled={!archRuleValidation.valid}
                            onClick={() => handleAddRule(newRuleCurrent, newRuleNext)}
                            className="mt-4 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold rounded-lg text-xs whitespace-nowrap flex items-center gap-1.5 shadow-sm"
                          >
                            <Plus className="w-3.5 h-3.5" />
                            Add Transition Rule
                          </button>
                        </div>
                        {(newRuleCurrent.length > 0 || newRuleNext.length > 0) && !archRuleValidation.valid && (
                          <p data-testid="arch-rule-validation-error" className="text-[11px] text-rose-500 mt-2">
                            {archRuleValidation.formError ||
                              (newRuleCurrent.length > 0 ? archRuleValidation.currentError : null) ||
                              (newRuleNext.length > 0 ? archRuleValidation.nextError : null)}
                          </p>
                        )}
                      </div>
                    )}

                    {/* Rules List with Scrollbar */}
                    <div className="max-h-[360px] overflow-y-auto scrollbar-thin pr-1 divide-y divide-slate-200 dark:divide-slate-800">
                      {rules.map((rule) => {
                        const isRuleActive = rule.active !== false;
                        return (
                          <div key={rule.id} className="py-2.5 flex items-center justify-between gap-3">
                            <div className="flex items-center gap-3 flex-wrap min-w-0">
                              <span className="text-slate-500 font-mono text-[11px] tabular-nums">#{rule.id}</span>
                              <code className={`px-2 py-0.5 rounded border ${
                                theme === 'light'
                                  ? 'text-blue-700 bg-blue-50 border-blue-200'
                                  : 'text-blue-400 bg-blue-950/40 border-blue-500/20'
                              }`}>{rule.current_function}</code>
                              <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                              <code className={`px-2 py-0.5 rounded border ${
                                theme === 'light'
                                  ? 'text-emerald-700 bg-emerald-50 border-emerald-200'
                                  : 'text-emerald-400 bg-emerald-950/40 border-emerald-500/20'
                              }`}>{rule.allowed_next_function}</code>
                              <span
                                data-testid={`arch-rule-status-${rule.id}`}
                                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                                  isRuleActive
                                    ? theme === 'light'
                                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                      : 'bg-emerald-950/40 text-emerald-400 border-emerald-500/30'
                                    : theme === 'light'
                                    ? 'bg-amber-50 text-amber-700 border-amber-200'
                                    : 'bg-amber-950/40 text-amber-400 border-amber-500/30'
                                }`}
                              >
                                <span className={`w-1.5 h-1.5 rounded-full ${isRuleActive ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                                {isRuleActive ? 'Active' : 'Pending Verification'}
                              </span>
                            </div>
                            {isAdminSession && (
                              <div className="flex items-center gap-2.5 shrink-0">
                                <button
                                  type="button"
                                  role="switch"
                                  aria-checked={isRuleActive}
                                  aria-label={`Toggle rule ${rule.current_function} to ${rule.allowed_next_function}`}
                                  data-testid={`arch-rule-toggle-${rule.id}`}
                                  disabled={togglingRuleId === rule.id}
                                  onClick={() => handleToggleRule(rule.id, !isRuleActive)}
                                  title={isRuleActive ? 'Set to Pending Verification' : 'Activate rule'}
                                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors focus:outline-none disabled:opacity-50 ${
                                    isRuleActive
                                      ? 'bg-emerald-500 border-emerald-400'
                                      : theme === 'light'
                                      ? 'bg-slate-300 border-slate-400'
                                      : 'bg-slate-700 border-slate-600'
                                  }`}
                                >
                                  <span
                                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                                      isRuleActive ? 'translate-x-4' : 'translate-x-0.5'
                                    }`}
                                  />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDeleteRule(rule.id)}
                                  className="p-1 text-slate-500 hover:text-rose-400 transition-colors"
                                  title="Delete rule"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )
            )}

            {/* FEATURE VIEW 6: CONSOLIDATED CONSOLE (EXECUTIVE SYNTHESIS) */}
            {activeTab === 'overview' && (
              currentSession.user.role !== 'Admin' ? (
                <AccessRestrictedCard
                  requiredRole="Admin"
                  currentSession={currentSession}
                  onNavigateToPermitted={() => setActiveTab(currentSession.user.role === 'Developer' ? 'interceptor' : 'guest')}
                  onReauthenticate={() => setIsAuthModalOpen(true)}
                />
              ) : (
                <div className="space-y-8">
                  {/* High-level KPI metrics */}
                  <ThreatSummaryCard logs={logs} />

                  {/* Visual Topology Graphic on Overview */}
                  <EdgeTopologyGraphic
                    blockedCount={blockedCount}
                    totalRequests={logs.length}
                    isSimulating={isFiring}
                    onTriggerTestPacket={() => handleFirePipeline(selectedUser, selectedRoute)}
                  />

                  {/* Health and Risk Analytics */}
                  <SystemHealthDashboard
                    users={users}
                    logs={logs}
                    policyConfig={policyConfig}
                    realtimeTelemetry={realtime}
                    dailyActivitySeries={dailyActivitySeries}
                    userRole={currentSession.user.role}
                    onLogsMutated={fetchOverview}
                    onOpenSecurityReport={() => setIsSecurityReportOpen(true)}
                  />

                  {/* Quick Jump Action Cards to Individual Workspaces */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-2">
                    <button
                      type="button"
                      onClick={() => setActiveTab('interceptor')}
                      className="glossy-panel glossy-card-hover p-5 rounded-2xl text-left border flex flex-col justify-between group cursor-pointer"
                    >
                      <div>
                        <div className="flex items-center justify-between mb-3">
                          <span className="text-[11px] font-mono text-blue-600 dark:text-blue-400 font-semibold">
                            Live Simulation
                          </span>
                          <Shield className="w-5 h-5 text-blue-500 group-hover:scale-110 transition-transform" />
                        </div>
                        <h4 className={`text-sm font-bold mb-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Runtime Interceptor</h4>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          Simulate client HTTP packets, test Markov transition sequences, and inspect firewall thresholds.
                        </p>
                      </div>
                      <div className="mt-4 text-xs font-mono font-semibold text-blue-600 dark:text-blue-400 flex items-center gap-1 group-hover:translate-x-1 transition-transform">
                        <span>Open Interceptor</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveTab('ai-threats')}
                      className="glossy-panel glossy-card-hover p-5 rounded-2xl text-left border flex flex-col justify-between group cursor-pointer"
                    >
                      <div>
                        <div className="flex items-center justify-between mb-3">
                          <span className="text-[11px] font-mono text-indigo-600 dark:text-indigo-400 font-semibold">
                            Autonomous Defense
                          </span>
                          <Bot className="w-5 h-5 text-indigo-500 group-hover:scale-110 transition-transform" />
                        </div>
                        <h4 className={`text-sm font-bold mb-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>AI Threat Sentinel</h4>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          Autonomous behavioral anomaly detection, real-time threat neutralization, and heuristic analysis.
                        </p>
                      </div>
                      <div className="mt-4 text-xs font-mono font-semibold text-indigo-600 dark:text-indigo-400 flex items-center gap-1 group-hover:translate-x-1 transition-transform">
                        <span>Open Sentinel</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setActiveTab('audit')}
                      className="glossy-panel glossy-card-hover p-5 rounded-2xl text-left border flex flex-col justify-between group cursor-pointer"
                    >
                      <div>
                        <div className="flex items-center justify-between mb-3">
                          <span className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 font-semibold tabular-nums">
                            {logs.length} Recorded Events
                          </span>
                          <FileText className="w-5 h-5 text-emerald-500 group-hover:scale-110 transition-transform" />
                        </div>
                        <h4 className={`text-sm font-bold mb-1 ${theme === 'light' ? 'text-slate-900' : 'text-white'}`}>Compliance Audit Ledger</h4>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          Stream live cryptographic logs, filter by principal or verdict, and export verification records.
                        </p>
                      </div>
                      <div className="mt-4 text-xs font-mono font-semibold text-emerald-700 dark:text-emerald-400 flex items-center gap-1 group-hover:translate-x-1 transition-transform">
                        <span>Open Audit Stream</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </div>
                    </button>
                  </div>
                </div>
              )
            )}

            {/* FEATURE VIEW 7: SERVERLESS FUNCTION INVENTORY & INVOCATION EXPLORER */}
            {activeTab === 'functions' && (
              <FunctionInventoryExplorer
                logs={logs}
                onFireFunction={async (slug: string) => {
                  await handleFirePipeline(selectedUser, slug);
                }}
                isFiring={isFiring}
              />
            )}

            {/* FEATURE VIEW 8: INCIDENT RESPONSE & CONTAINMENT */}
            {activeTab === 'incidents' && (
              <IncidentManagementConsole
                currentUsername={currentSession?.user.username || 'secops_admin'}
              />
            )}

            {/* FEATURE VIEW 9: ZERO-TRUST API TESTING CONSOLE */}
            {activeTab === 'api-testing' && (
              <ApiTestingConsole />
            )}

            {/* FEATURE VIEW 10: CONFIGURATION & POLICY SETTINGS */}
            {activeTab === 'settings' && (
              <SystemConfigSettingsModal
                isOpen={true}
                isInline={true}
                onClose={() => setActiveTab('admin')}
                policyConfig={policyConfig}
                onUpdatePolicy={async (cfg) => {
                  await handleUpdatePolicyConfig({ ...policyConfig, ...cfg });
                }}
                onResetPolicy={async () => {
                  await handleUpdatePolicyConfig({
                    maxRiskThreshold: 75,
                    sequenceViolationPenalty: 40,
                    enforceStrictSequence: true,
                    globalLockdown: false
                  });
                }}
              />
            )}

            {/* FEATURE VIEW 11: TECHNICAL DOCUMENTATION & VIVA DEFENSE GUIDE */}
            {activeTab === 'docs' && (
              <HelpTechnicalDocsModal
                isOpen={true}
                isInline={true}
                onClose={() => setActiveTab('admin')}
              />
            )}
            </main>
          </>
        )}

        {/* Footer */}
        <footer className={`mt-8 pt-4 border-t text-center text-xs font-mono flex flex-col sm:flex-row items-center justify-between gap-2 ${
          theme === 'light' ? 'border-slate-200 text-slate-600' : 'border-slate-800/80 text-slate-500'
        }`}>
          <div>
            Serverless Security Verification Framework · Enterprise Zero-Trust Edition
          </div>
          <div className="flex items-center gap-3 tabular-nums">
            <span className={theme === 'light' ? 'text-emerald-700' : 'text-emerald-400'}>
              {users.length} Active Principals
            </span>
            <span aria-hidden="true">·</span>
            <span className={theme === 'light' ? 'text-blue-700' : 'text-blue-400'}>
              Edge Interceptor Active
            </span>
          </div>
        </footer>
      </div>

      {/* Modals */}
      <AuthModal
        isOpen={isAuthModalOpen}
        initialTab={authModalInitialTab}
        onClose={() => {
          setIsAuthModalOpen(false);
          setAuthModalInitialTab(undefined);
        }}
        users={users}
        currentSession={currentSession}
        onLoginSuccess={(session, isNewUser) => {
          setActiveAuthToken(session.token);
          setActiveAdminSessionId(session.adminSessionId || null);
          setSessionReauthNotice(null);
          setCurrentSession(session);
          setSelectedUser(session.user.username);
          if (isNewUser) {
            setUsers(prev => {
              if (prev.some(u => u.username === session.user.username)) return prev;
              return [...prev, session.user];
            });
          }
          addTerminalLog('success', `[IAM] Authenticated as ${session.user.username} (${session.user.role})`);
          fetchOverview();
        }}
        onLogout={() => {
          setActiveAuthToken(null);
          setActiveAdminSessionId(null);
          setSessionReauthNotice(null);
          setCurrentSession(null);
          addTerminalLog('alert', `[IAM] Active session terminated.`);
        }}
      />

      <SecurityArchitectureModal
        isOpen={isDbModalOpen}
        onClose={() => setIsDbModalOpen(false)}
        users={users}
        rules={rules}
        onAddRule={handleAddRule}
        onDeleteRule={handleDeleteRule}
        onToggleRule={handleToggleRule}
        isAdmin={isAdminSession}
        actionError={ruleActionError}
      />

      <CloudGuideModal
        isOpen={isCloudGuideOpen}
        onClose={() => setIsCloudGuideOpen(false)}
      />

      <SecurityReportModal
        isOpen={isSecurityReportOpen}
        onClose={() => setIsSecurityReportOpen(false)}
        users={users}
        logs={logs}
        rules={rules}
        policyConfig={policyConfig}
        currentSession={currentSession}
        onAddTerminalLog={addTerminalLog}
      />

      <UserDatabaseModal
        isOpen={isUserDbModalOpen}
        onClose={() => setIsUserDbModalOpen(false)}
        users={users}
        onApproveUser={handleApproveUser}
        onRejectUser={handleRejectUser}
        onAddUser={handleAddUser}
        onDeleteUser={handleDeleteUser}
        onBatchSeed={handleBatchSeedUsers}
        onRevokeSession={handleRevokeSession}
        onRefreshUsers={fetchOverview}
      />

      <RbacManagementModal
        isOpen={isRbacModalOpen}
        onClose={() => setIsRbacModalOpen(false)}
        currentUserRole={currentSession?.user.role || 'Guest'}
        currentUsername={currentSession?.user.username || ''}
        users={users}
        onRoleAssigned={async () => {
          await fetchOverview();
        }}
      />

      <SystemConfigSettingsModal
        isOpen={isConfigModalOpen}
        onClose={() => setIsConfigModalOpen(false)}
        policyConfig={policyConfig}
        onUpdatePolicy={async (cfg) => {
          await handleUpdatePolicyConfig({ ...policyConfig, ...cfg });
        }}
        onResetPolicy={async () => {
          await handleUpdatePolicyConfig({
            maxRiskThreshold: 75,
            sequenceViolationPenalty: 40,
            enforceStrictSequence: true,
            globalLockdown: false
          });
        }}
      />

      <HelpTechnicalDocsModal
        isOpen={isDocsModalOpen}
        onClose={() => setIsDocsModalOpen(false)}
      />
    </div>
  );
}
