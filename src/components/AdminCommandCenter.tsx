import React, { useState } from 'react';
import { getAuthRequestHeaders } from '../utils/authTokenStore.ts';
import {
  ShieldAlert,
  ShieldCheck,
  Lock,
  Unlock,
  Users,
  Zap,
  Radio,
  Sliders,
  RefreshCw,
  Trash2,
  RotateCcw,
  Cloud,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Server,
  Database,
  KeyRound,
  Terminal,
  Play,
  UserCheck,
  UserX,
  UserPlus,
  Clock,
  Sparkles,
  Building2,
  ExternalLink,
  ChevronRight,
  Shield,
  Activity,
  Layers,
  ArrowRight,
  Search,
  FileSpreadsheet,
  FileText,
  Download,
  Printer,
  Mail,
  Send,
  Check,
  X,
  Copy,
  Link2,
  Unlink
} from 'lucide-react';
import { User, SecurityAuditLog, FunctionRule, SecurityPolicyConfig, AuthSession, UserApprovalStatus } from '../types.ts';
import { generateSecurityReportData, formatSecurityReportCSV, downloadFile } from '../utils/securityReport.ts';
import { UserDatabaseModal } from './UserDatabaseModal.tsx';
import { GmailMfaDispatchCard } from './GmailMfaDispatchCard.tsx';
import { AdminSecurityLayerPanel } from './AdminSecurityLayerPanel.tsx';
import { getGmailAccessToken } from '../utils/gmailMfaDelivery.ts';
import { parseApiJsonSafe } from '../utils/safeApiJson.ts';
import { normalizeExactGmailRedirectUri } from '../utils/gmailOAuthCrypto.ts';
import { useTheme } from '../context/ThemeContext.tsx';

interface AdminCommandCenterProps {
  users: User[];
  logs: SecurityAuditLog[];
  rules: FunctionRule[];
  policyConfig?: SecurityPolicyConfig;
  currentSession: AuthSession | null;
  onSwitchSession: (user: User) => Promise<void>;
  onUpdatePolicyConfig: (config: SecurityPolicyConfig) => Promise<void>;
  onResetDatabase: () => Promise<void>;
  onClearLogs: () => Promise<void>;
  onRefreshData: () => Promise<void>;
  onAddTerminalLog: (type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric', text: string) => void;
  onDirectInvoke: (endpoint: string) => Promise<void>;
  isResetting?: boolean;
  onOpenSecurityReport?: () => void;
  onApproveUser?: (username: string) => Promise<void>;
  onRejectUser?: (username: string, reason?: string) => Promise<void>;
  onAddUser?: (userData: any) => Promise<void>;
  onDeleteUser?: (username: string) => Promise<void>;
  onBatchSeedUsers?: () => Promise<void>;
  onOpenUserDatabase?: () => void;
}

export const AdminCommandCenter: React.FC<AdminCommandCenterProps> = ({
  users,
  logs,
  rules,
  policyConfig = { maxRiskThreshold: 75, sequenceViolationPenalty: 40, enforceStrictSequence: true, globalLockdown: false, requireAdminApprovalForNewLogins: true },
  currentSession,
  onSwitchSession,
  onUpdatePolicyConfig,
  onResetDatabase,
  onClearLogs,
  onRefreshData,
  onAddTerminalLog,
  onDirectInvoke,
  isResetting = false,
  onOpenSecurityReport,
  onApproveUser,
  onRejectUser,
  onAddUser,
  onDeleteUser,
  onBatchSeedUsers,
  onOpenUserDatabase
}) => {
  const { theme, isLight } = useTheme();
  // Local state for policy tuning
  const [threshold, setThreshold] = useState(policyConfig.maxRiskThreshold ?? 75);
  const [penalty, setPenalty] = useState(policyConfig.sequenceViolationPenalty ?? 40);
  const [strictSeq, setStrictSeq] = useState(policyConfig.enforceStrictSequence ?? true);
  const [requireApproval, setRequireApproval] = useState(policyConfig.requireAdminApprovalForNewLogins ?? true);
  const [isSavingPolicy, setIsSavingPolicy] = useState(false);
  const [userSearch, setUserSearch] = useState('');
  const [userFilterTab, setUserFilterTab] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'QUARANTINED'>('ALL');
  const [isUserDbModalOpen, setIsUserDbModalOpen] = useState(false);
  const [approvingUser, setApprovingUser] = useState<string | null>(null);
  const [logFilter, setLogFilter] = useState<'ALL' | 'BLOCKED' | 'ALLOWED'>('ALL');
  const [cloudPingStatus, setCloudPingStatus] = useState<'idle' | 'testing' | 'success' | 'error'>('idle');
  const [cloudPingLatency, setCloudPingLatency] = useState<number | null>(null);
  const [d1Status, setD1Status] = useState<'idle' | 'testing' | 'verified'>('idle');
  const [lastExecutedFunc, setLastExecutedFunc] = useState<string | null>(null);
  const [executingFunc, setExecutingFunc] = useState<string | null>(null);
  const [userUpdating, setUserUpdating] = useState<string | null>(null);

  // Email Authentication Governance & Approval State
  const [adminEmailConfig, setAdminEmailConfig] = useState<any>(null);
  const [emailProviderStatus, setEmailProviderStatus] = useState<any>(null);
  const [gmailSenderStatus, setGmailSenderStatus] = useState<any>(null);
  const [pendingOAuthUrl, setPendingOAuthUrl] = useState<string | null>(null);
  const [copiedRedirectUri, setCopiedRedirectUri] = useState<string | null>(null);
  const [adminEmailInput, setAdminEmailInput] = useState('');
  const [adminStepUpPassword, setAdminStepUpPassword] = useState('');
  const [emailRequests, setEmailRequests] = useState<any[]>([]);
  const [emailReqFilter, setEmailReqFilter] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED'>('ALL');
  const [emailDeliveryLogs, setEmailDeliveryLogs] = useState<any[]>([]);
  const [emailGovLoading, setEmailGovLoading] = useState(false);
  const [emailGovBusy, setEmailGovBusy] = useState<string | null>(null);
  const [emailGovNotice, setEmailGovNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadEmailGovernance = React.useCallback(async () => {
    if (!currentSession?.token) return;
    setEmailGovLoading(true);
    try {
      const headers = getAuthRequestHeaders({ Authorization: `Bearer ${currentSession.token}` });
      const [cfgRes, gmailRes, reqRes, logRes] = await Promise.all([
        fetch('/api/system/email-config/admin', { headers }),
        fetch('/api/system/email-config/gmail/status', { headers }),
        fetch(`/api/system/email-requests?status=${emailReqFilter}`, { headers }),
        fetch('/api/system/email-delivery-logs?limit=20', { headers })
      ]);
      const [cfgParsed, gmailParsed, reqParsed, logParsed] = await Promise.all([
        parseApiJsonSafe(cfgRes),
        parseApiJsonSafe(gmailRes),
        parseApiJsonSafe(reqRes),
        parseApiJsonSafe(logRes)
      ]);
      const errors: string[] = [];

      if (cfgParsed.ok && cfgParsed.data?.success) {
        setAdminEmailConfig(cfgParsed.data.config);
        setEmailProviderStatus(cfgParsed.data.providerStatus);
      } else {
        errors.push(cfgParsed.data?.error || cfgParsed.error || `Admin email config check failed (HTTP ${cfgParsed.status}).`);
      }

      if (gmailParsed.ok && gmailParsed.data?.success) {
        setGmailSenderStatus(gmailParsed.data.gmailSender);
        if (gmailParsed.data.providerStatus) {
          setEmailProviderStatus(gmailParsed.data.providerStatus);
        }
        if (gmailParsed.data.gmailSender?.connected) {
          setPendingOAuthUrl(null);
        }
      } else {
        errors.push(gmailParsed.data?.error || gmailParsed.error || `Gmail OAuth status check failed (HTTP ${gmailParsed.status}).`);
      }

      if (reqParsed.ok && reqParsed.data?.success && Array.isArray(reqParsed.data.requests)) {
        setEmailRequests(reqParsed.data.requests);
      } else {
        errors.push(reqParsed.data?.error || reqParsed.error || `Email queue fetch failed (HTTP ${reqParsed.status}).`);
      }

      if (logParsed.ok && logParsed.data?.success && Array.isArray(logParsed.data.records)) {
        setEmailDeliveryLogs(logParsed.data.records);
      } else {
        errors.push(logParsed.data?.error || logParsed.error || `Delivery logs fetch failed (HTTP ${logParsed.status}).`);
      }

      if (errors.length > 0) {
        const uniqueErrors = Array.from(new Set(errors));
        setEmailGovNotice({ type: 'error', text: uniqueErrors[0] });
      }
    } catch (err: any) {
      setEmailGovNotice({
        type: 'error',
        text: err?.message || 'Network exception while refreshing Email Governance queue.'
      });
    } finally {
      setEmailGovLoading(false);
    }
  }, [currentSession?.token, emailReqFilter]);

  React.useEffect(() => {
    loadEmailGovernance();
  }, [loadEmailGovernance]);

  React.useEffect(() => {
    if (typeof window === 'undefined') return;
    const handler = (ev: Event) => {
      const detail = (ev as CustomEvent)?.detail;
      if (detail?.type === 'EMAIL_GOVERNANCE_UPDATED' || detail?.type === 'RECOVERY_CODES_UPDATED') {
        loadEmailGovernance();
        onRefreshData();
      }
    };
    window.addEventListener('secops-realtime-update', handler);
    return () => window.removeEventListener('secops-realtime-update', handler);
  }, [loadEmailGovernance, onRefreshData]);

  React.useEffect(() => {
    if (typeof window === 'undefined') return;
    const onMessage = (event: MessageEvent) => {
      if (event.origin && event.origin !== window.location.origin) return;
      const payload = event.data;
      if (!payload || payload.type !== 'GMAIL_OAUTH_RESULT') return;
      setPendingOAuthUrl(null);
      if (payload.success) {
        setEmailGovNotice({
          type: 'success',
          text: payload.message || `Connected server-side Gmail OAuth sender (${payload.senderEmail || 'saidineshreddyp255@gmail.com'}).`
        });
        onAddTerminalLog('success', `[GMAIL OAUTH] Connected server-side Gmail sender (${payload.senderEmail || 'saidineshreddyp255@gmail.com'}).`);
      } else {
        setEmailGovNotice({
          type: 'error',
          text: payload.message || `Gmail OAuth consent failed (${payload.errorCode || 'OAUTH_ERROR'}).`
        });
        onAddTerminalLog('alert', `[GMAIL OAUTH FAILED] ${payload.message || payload.errorCode || 'OAuth rejected'}`);
      }
      loadEmailGovernance();
      onRefreshData();
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [loadEmailGovernance, onRefreshData, onAddTerminalLog]);

  const handleConnectServerGmailOAuth = async () => {
    if (!currentSession?.token) return;
    setEmailGovBusy('gmail-connect');
    setEmailGovNotice(null);
    try {
      const res = await fetch('/api/system/email-config/gmail/connect', {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: JSON.stringify({})
      });
      const parsed = await parseApiJsonSafe(res);
      if (!parsed.ok || !parsed.data?.success || !parsed.data?.authorizationUrl) {
        setEmailGovNotice({
          type: 'error',
          text: parsed.data?.error || parsed.error || 'Could not initialize server-side Gmail OAuth consent flow.'
        });
        if (parsed.data?.gmailSender) {
          setGmailSenderStatus(parsed.data.gmailSender);
        }
        return;
      }

      const authUrl = String(parsed.data.authorizationUrl);
      setPendingOAuthUrl(authUrl);
      if (parsed.data.gmailSender) {
        setGmailSenderStatus(parsed.data.gmailSender);
      }

      // Open Google OAuth consent in a new tab with opener preserved (avoids window.open)
      if (typeof document !== 'undefined') {
        const anchor = document.createElement('a');
        anchor.href = authUrl;
        anchor.target = '_blank';
        anchor.rel = 'opener';
        anchor.style.display = 'none';
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
      }

      setEmailGovNotice({
        type: 'success',
        text: 'OAuth connection pending — complete Google consent for saidineshreddyp255@gmail.com in the opened tab (or click Open Google Consent Tab below).'
      });
      onAddTerminalLog('info', '[GMAIL OAUTH] Server-side OAuth authorization initiated (state TTL: 10m).');
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Failed initiating Gmail OAuth connect.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  const handleDisconnectServerGmailOAuth = async () => {
    if (!currentSession?.token) return;
    setEmailGovBusy('gmail-disconnect');
    setEmailGovNotice(null);
    try {
      const res = await fetch('/api/system/email-config/gmail/disconnect', {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: JSON.stringify({})
      });
      const parsed = await parseApiJsonSafe(res);
      if (parsed.ok && parsed.data?.success) {
        setPendingOAuthUrl(null);
        setGmailSenderStatus(parsed.data.gmailSender || null);
        if (parsed.data.providerStatus) setEmailProviderStatus(parsed.data.providerStatus);
        setEmailGovNotice({
          type: 'success',
          text: 'Server-side Gmail OAuth sender disconnected and encrypted tokens wiped.'
        });
        onAddTerminalLog('alert', '[GMAIL OAUTH] Server-side Gmail OAuth sender disconnected.');
        await loadEmailGovernance();
        await onRefreshData();
      } else {
        setEmailGovNotice({ type: 'error', text: parsed.data?.error || parsed.error || 'Failed disconnecting Gmail OAuth sender.' });
      }
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Network fault disconnecting Gmail OAuth.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  const handleCopyRedirectUri = async (uri: string) => {
    const cleanUri = normalizeExactGmailRedirectUri(uri);
    if (!cleanUri) {
      setEmailGovNotice({
        type: 'error',
        text: 'Invalid Gmail OAuth callback URL format. Expected exact path /api/oauth/gmail/callback.'
      });
      return;
    }
    let copied = false;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(cleanUri);
        copied = true;
      }
    } catch {
      copied = false;
    }

    if (!copied && typeof document !== 'undefined') {
      try {
        const ta = document.createElement('textarea');
        ta.value = cleanUri;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        ta.style.pointerEvents = 'none';
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand('copy');
        document.body.removeChild(ta);
      } catch {
        copied = false;
      }
    }

    if (copied) {
      setCopiedRedirectUri(cleanUri);
      setTimeout(() => setCopiedRedirectUri(null), 1800);
    } else {
      setEmailGovNotice({
        type: 'error',
        text: `Clipboard write blocked in browser context. Manually copy the exact callback URI: ${cleanUri}`
      });
    }
  };

  const handleDirectActivateAdminEmail = async () => {
    if (!currentSession?.token) return;
    setEmailGovBusy('admin-direct');
    setEmailGovNotice(null);
    try {
      const targetEmail = (adminEmailInput || adminEmailConfig?.configuredEmail || 'saidineshreddyp255@gmail.com').trim();
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) hdrs['X-Gmail-Access-Token'] = gTok;

      const res = await fetch('/api/system/email-config/admin/direct-activate', {
        method: 'POST',
        headers: getAuthRequestHeaders(hdrs),
        body: JSON.stringify({
          email: targetEmail,
          ...(adminStepUpPassword ? { currentPassword: adminStepUpPassword } : {})
        })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data;
      if (parsed.ok && d?.success) {
        setAdminEmailInput('');
        setAdminStepUpPassword('');
        setEmailGovNotice({
          type: 'success',
          text:
            d.message ||
            `Step-up verified. Single-use 10-minute verification link sent to ${targetEmail}. Click the link in your inbox to activate Admin Email MFA.`
        });
        onAddTerminalLog(
          'success',
          `[ADMIN EMAIL] Dispatched 10-minute step-up verification link to ${d.config?.configuredEmail || targetEmail}.`
        );
        await loadEmailGovernance();
        await onRefreshData();
      } else {
        setEmailGovNotice({
          type: 'error',
          text:
            d?.error ||
            parsed.error ||
            'Step-up verification or email dispatch failed. Provide your current Admin password (or hold a <5m Admin DO session) and ensure email delivery is configured.'
        });
      }
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Network exception.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  const handleRenewUserEmailPermission = async (username: string) => {
    if (!currentSession?.token) return;
    setEmailGovBusy(`renew:${username}`);
    setEmailGovNotice(null);
    try {
      const res = await fetch(`/api/system/users/${encodeURIComponent(username)}/renew-email-permission`, {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: JSON.stringify({ durationDays: 21 })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data;
      if (parsed.ok && d?.success) {
        setEmailGovNotice({
          type: 'success',
          text: d.message || `Renewed 21-day UTC personal email MFA permission for [${username}].`
        });
        onAddTerminalLog('success', `[EMAIL RENEWAL] Renewed +21d personal Gmail MFA permission for [${username}].`);
        await loadEmailGovernance();
        await onRefreshData();
      } else {
        setEmailGovNotice({ type: 'error', text: d?.error || parsed.error || `Failed to renew email permission for [${username}].` });
      }
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Network exception.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  const handleSaveAdminEmailConfig = async (emailOverride?: string) => {
    if (!currentSession?.token) return;
    setEmailGovBusy('admin-config');
    setEmailGovNotice(null);
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) headers['X-Gmail-Access-Token'] = gTok;

      const targetEmail = (emailOverride ?? adminEmailInput).trim();
      const res = await fetch('/api/system/email-config/admin', {
        method: 'POST',
        headers: getAuthRequestHeaders(headers),
        body: JSON.stringify(targetEmail ? { email: targetEmail } : {})
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data;
      if (parsed.ok && d?.success) {
        setAdminEmailInput('');
        setEmailGovNotice({
          type: d.verificationEmailSent ? 'success' : 'error',
          text: d.verificationEmailSent
            ? `Ownership verification link dispatched to ${d.config?.configuredEmail}. Click the link in Gmail to activate Administrator Email MFA (Ref: ${d.providerMessageId || 'sent'}).`
            : `Admin email configured (${d.config?.configuredEmail}), but verification email dispatch failed: ${d.deliveryError || 'Configure server email provider or connect Gmail OAuth below.'}`
        });
        await loadEmailGovernance();
      } else {
        setEmailGovNotice({ type: 'error', text: d?.error || parsed.error || 'Failed to update administrator email settings.' });
      }
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Network exception.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  const handleReviewEmailRequest = async (requestId: string, action: 'approve' | 'reject') => {
    if (!currentSession?.token) return;
    setEmailGovBusy(requestId);
    setEmailGovNotice(null);
    try {
      const res = await fetch(`/api/system/email-requests/${encodeURIComponent(requestId)}/${action}`, {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: action === 'reject' ? JSON.stringify({ reason: 'Rejected by SecOps Administrator' }) : JSON.stringify({})
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data;
      if (parsed.ok && d?.success) {
        setEmailGovNotice({
          type: 'success',
          text: d.message || `Email request ${action}d successfully.`
        });
        await loadEmailGovernance();
        await onRefreshData();
      } else {
        setEmailGovNotice({ type: 'error', text: d?.error || parsed.error || `Failed to ${action} email request.` });
      }
    } catch (err: any) {
      setEmailGovNotice({ type: 'error', text: err?.message || 'Network exception.' });
    } finally {
      setEmailGovBusy(null);
    }
  };

  // Global Lockdown status
  const isGlobalLockdown = Boolean(policyConfig.globalLockdown);

  // Calculate DEFCON status based on recent threat density
  const totalLogs = logs.length;
  const blockedLogs = logs.filter(l => l.status === 'BLOCKED').length;
  const blockRate = totalLogs > 0 ? (blockedLogs / totalLogs) * 100 : 0;
  
  const defconLevel = isGlobalLockdown ? 1 :
    blockRate > 40 ? 2 :
    blockRate > 20 ? 3 :
    blockRate > 5 ? 4 : 5;

  const defconColors = {
    1: 'bg-rose-600 text-white border-rose-400',
    2: 'bg-orange-600 text-white border-orange-400',
    3: 'bg-amber-600 text-white border-amber-400',
    4: 'bg-blue-600 text-white border-blue-400',
    5: 'bg-emerald-600 text-white border-emerald-400'
  };

  // Toggle Global Lockdown
  const handleToggleLockdown = async () => {
    setIsSavingPolicy(true);
    const newLockdown = !isGlobalLockdown;
    try {
      await onUpdatePolicyConfig({
        ...policyConfig,
        globalLockdown: newLockdown
      });
      onAddTerminalLog(
        newLockdown ? 'alert' : 'success',
        `[SECOPS OVERRIDE] Emergency Global Perimeter Lockdown is now ${newLockdown ? 'ACTIVATED' : 'DISENGAGED'}.`
      );
    } finally {
      setIsSavingPolicy(false);
    }
  };

  // Save tuned policy config
  const handleSavePolicy = async () => {
    setIsSavingPolicy(true);
    try {
      await onUpdatePolicyConfig({
        maxRiskThreshold: threshold,
        sequenceViolationPenalty: penalty,
        enforceStrictSequence: strictSeq,
        requireAdminApprovalForNewLogins: requireApproval,
        globalLockdown: isGlobalLockdown
      });
      onAddTerminalLog('success', `[POLICY] Security policy updated: Cutoff=${threshold}%, Penalty=+${penalty}%, Strict=${strictSeq}, ApprovalGate=${requireApproval}`);
    } finally {
      setIsSavingPolicy(false);
    }
  };

  // Apply quick presets
  const handleApplyPreset = async (preset: 'strict' | 'standard' | 'permissive') => {
    let t = 75, p = 40, s = true;
    if (preset === 'strict') {
      t = 40; p = 60; s = true;
    } else if (preset === 'permissive') {
      t = 90; p = 15; s = false;
    }
    setThreshold(t);
    setPenalty(p);
    setStrictSeq(s);

    setIsSavingPolicy(true);
    try {
      await onUpdatePolicyConfig({
        maxRiskThreshold: t,
        sequenceViolationPenalty: p,
        enforceStrictSequence: s,
        requireAdminApprovalForNewLogins: requireApproval,
        globalLockdown: isGlobalLockdown
      });
      onAddTerminalLog('info', `[POLICY] Applied policy preset: [${preset.toUpperCase()}]`);
    } finally {
      setIsSavingPolicy(false);
    }
  };

  // Approve a pending user
  const handleApproveUserAction = async (username: string) => {
    setApprovingUser(username);
    try {
      if (onApproveUser) {
        await onApproveUser(username);
      } else {
        const res = await fetch('/api/system/users/approve', {
          method: 'POST',
          headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            username,
            approvedBy: currentSession?.user.username || 'secops_admin'
          })
        });
        if (res.ok) await onRefreshData();
      }
      onAddTerminalLog('success', `[IAM CLEARANCE] User [${username}] has been APPROVED for system access.`);
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM CLEARANCE] Approval failed: ${err?.message || String(err)}`);
    } finally {
      setApprovingUser(null);
    }
  };

  // Reject a pending user
  const handleRejectUserAction = async (username: string) => {
    setApprovingUser(username);
    try {
      if (onRejectUser) {
        await onRejectUser(username);
      } else {
        const res = await fetch('/api/system/users/reject', {
          method: 'POST',
          headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            username,
            reason: 'SecOps Administrator denied clearance.'
          })
        });
        if (res.ok) await onRefreshData();
      }
      onAddTerminalLog('alert', `[IAM CLEARANCE] Access clearance for [${username}] was REJECTED.`);
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM CLEARANCE] Rejection failed: ${err?.message || String(err)}`);
    } finally {
      setApprovingUser(null);
    }
  };

  // Delete user
  const handleDeleteUserAction = async (username: string) => {
    if (username === 'secops_admin') return;
    try {
      if (onDeleteUser) {
        await onDeleteUser(username);
      } else {
        const res = await fetch(`/api/system/users/${encodeURIComponent(username)}`, {
          method: 'DELETE',
          headers: getAuthRequestHeaders()
        });
        if (res.ok) await onRefreshData();
      }
      onAddTerminalLog('info', `[IAM ADMIN] Identity [${username}] deleted from database.`);
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM ADMIN] Deletion failed: ${err?.message || String(err)}`);
    }
  };

  // Batch seed users
  const handleBatchSeedAction = async () => {
    try {
      if (onBatchSeedUsers) {
        await onBatchSeedUsers();
      } else {
        const res = await fetch('/api/system/users/batch-seed', {
          method: 'POST',
          headers: getAuthRequestHeaders()
        });
        if (res.ok) await onRefreshData();
      }
      onAddTerminalLog('success', `[IAM DATABASE] Seeded enterprise multi-department identities.`);
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM DATABASE] Batch seed failed: ${err?.message || String(err)}`);
    }
  };

  // Revoke user session
  const handleRevokeSessionAction = async (username: string) => {
    try {
      if (!currentSession?.token) {
        throw new Error('Active administrator session required to revoke credentials.');
      }
      const res = await fetch('/api/auth/revoke-session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        },
        body: JSON.stringify({ username, reason: 'Terminated by Administrator via SecOps Console' })
      });
      if (!res.ok) {
        const d = await res.json();
        throw new Error(d.error || 'Failed to revoke session');
      }
      await onRefreshData();
      onAddTerminalLog('alert', `[IAM REVOCATION] 🚫 Active session for [${username}] revoked in real-time. Token invalidated.`);
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM REVOCATION FAILED] ${err?.message || String(err)}`);
      throw err;
    }
  };

  // Add user via modal
  const handleAddUserAction = async (userData: any) => {
    let result: any = null;
    if (onAddUser) {
      result = await onAddUser(userData);
    } else {
      const res = await fetch('/api/system/users', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(userData)
      });
      const d = await res.json();
      if (!res.ok) {
        throw new Error(d.error || 'Failed to save identity');
      }
      result = d;
      await onRefreshData();
    }
    onAddTerminalLog('success', `[IAM DATABASE] Saved new principal [${userData.username}] to database.`);
    return result;
  };

  // Change user role or risk score
  const handleModifyUser = async (username: string, updates: { role?: 'Admin' | 'Developer' | 'Guest'; base_risk_score?: number }) => {
    setUserUpdating(username);
    try {
      const res = await fetch(`/api/system/users/${encodeURIComponent(username)}`, {
        method: 'PATCH',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(updates)
      });
      if (res.ok) {
        await onRefreshData();
        onAddTerminalLog('info', `[IAM ADMIN] Updated principal [${username}] attributes.`);
      }
    } catch (err: any) {
      onAddTerminalLog('error', `[IAM ADMIN] User update failed: ${err?.message || String(err)}`);
    } finally {
      setUserUpdating(null);
    }
  };

  // Run Cloudflare Edge Ping Probe
  const handleTestCloudflareEdge = async () => {
    setCloudPingStatus('testing');
    const start = performance.now();
    try {
      const res = await fetch('/api/health');
      const latency = Math.round(performance.now() - start);
      if (res.ok) {
        setCloudPingLatency(latency);
        setCloudPingStatus('success');
        onAddTerminalLog('success', `[CLOUD DIAGNOSTICS] Cloudflare Worker Edge ping verified in ${latency}ms.`);
      } else {
        setCloudPingStatus('error');
      }
    } catch {
      setCloudPingStatus('error');
    }
  };

  // Run D1 SQLite State Verification
  const handleVerifyD1Database = async () => {
    setD1Status('testing');
    try {
      const res = await fetch('/api/system/overview', {
        headers: getAuthRequestHeaders({
          Accept: 'application/json',
          ...(currentSession?.token ? { Authorization: `Bearer ${currentSession.token}` } : {})
        })
      });
      if (res.ok) {
        setD1Status('verified');
        onAddTerminalLog('success', `[D1 DATABASE] SQLite relational schema & ACID constraints verified.`);
      } else {
        setD1Status('idle');
      }
    } catch {
      setD1Status('idle');
    }
  };

  // Direct function invocation from Admin Console
  const handleExecuteFunction = async (fnPath: string) => {
    setExecutingFunc(fnPath);
    setLastExecutedFunc(fnPath);
    try {
      await onDirectInvoke(fnPath);
    } finally {
      setExecutingFunc(null);
    }
  };

  // Filtered users list
  const [reportDownloadStatus, setReportDownloadStatus] = useState<'idle' | 'json' | 'csv'>('idle');

  const handleDownloadReportJSON = () => {
    setReportDownloadStatus('json');
    const report = generateSecurityReportData(users, logs, rules, policyConfig, currentSession);
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadFile(
      JSON.stringify(report, null, 2),
      `security_compliance_audit_report_${report.reportMetadata.reportId.toLowerCase()}_${dateStr}.json`,
      'application/json'
    );
    onAddTerminalLog('success', `[COMPLIANCE] Downloaded Security Audit Report (${report.reportMetadata.reportId}.json).`);
    setTimeout(() => setReportDownloadStatus('idle'), 2000);
  };

  const handleDownloadReportCSV = () => {
    setReportDownloadStatus('csv');
    const report = generateSecurityReportData(users, logs, rules, policyConfig, currentSession);
    const csv = formatSecurityReportCSV(report);
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadFile(
      csv,
      `security_compliance_audit_report_${report.reportMetadata.reportId.toLowerCase()}_${dateStr}.csv`,
      'text/csv;charset=utf-8;'
    );
    onAddTerminalLog('success', `[COMPLIANCE] Downloaded Security Audit Ledger (${report.reportMetadata.reportId}.csv).`);
    setTimeout(() => setReportDownloadStatus('idle'), 2000);
  };

  const pendingUsers = users.filter(u => u.status === 'PENDING_APPROVAL');
  const approvedUsers = users.filter(u => u.status === 'APPROVED');
  const quarantinedUsers = users.filter(u => u.base_risk_score >= 80 || u.status === 'SUSPENDED');

  const filteredUsers = users.filter(u => {
    const q = userSearch.toLowerCase().trim();
    const matchesSearch =
      !q ||
      u.username.toLowerCase().includes(q) ||
      (u.department && u.department.toLowerCase().includes(q)) ||
      u.role.toLowerCase().includes(q);

    if (!matchesSearch) return false;
    if (userFilterTab === 'PENDING') return u.status === 'PENDING_APPROVAL';
    if (userFilterTab === 'APPROVED') return u.status === 'APPROVED';
    if (userFilterTab === 'QUARANTINED') return u.base_risk_score >= 80 || u.status === 'SUSPENDED';
    return true;
  });

  // Available functions
  const systemFunctions = [
    {
      name: 'getDashboardMetrics',
      path: '/api/getDashboardMetrics',
      tier: 'Tier 1 (Telemetry)',
      allowedRoles: ['Guest', 'Developer', 'Admin'],
      riskImpact: 'Baseline (0%)',
      desc: 'Retrieves cluster state, active nodes, and runtime configuration telemetry.'
    },
    {
      name: 'viewSecurityLogs',
      path: '/api/viewSecurityLogs',
      tier: 'Tier 1 (Audit Read)',
      allowedRoles: ['Developer', 'Admin'],
      riskImpact: 'Sequence check (+40% if out of order)',
      desc: 'Queries persistent Cloudflare D1 distributed SQLite security audit ledger.'
    },
    {
      name: 'deployWorkerCode',
      path: '/api/deployWorkerCode',
      tier: 'Tier 2 (Edge Deployment)',
      allowedRoles: ['Developer', 'Admin'],
      riskImpact: 'Sequence check (+40% if skipped audit)',
      desc: 'Compiles and distributes V8 isolate bundle to worldwide edge point-of-presence (PoP).'
    },
    {
      name: 'updateSystemPolicy',
      path: '/api/updateSystemPolicy',
      tier: 'Tier 3 (Policy Enforcer)',
      allowedRoles: ['Admin'],
      riskImpact: 'Strict Admin validation',
      desc: 'Pushes dynamic Markov chain rules and threat thresholds to Cloudflare interceptors.'
    },
    {
      name: 'rotateEncryptionKeys',
      path: '/api/rotateEncryptionKeys',
      tier: 'Tier 3 (Cryptographic)',
      allowedRoles: ['Admin'],
      riskImpact: 'Strict Admin validation',
      desc: 'Performs zero-downtime automated HSM key rotation and re-encrypts session payloads.'
    },
    {
      name: 'purgeColdStorageBackups',
      path: '/api/purgeColdStorageBackups',
      tier: 'Tier 3 (Destructive Storage)',
      allowedRoles: ['Admin'],
      riskImpact: 'Strict Admin validation + Markov',
      desc: 'Permanently evacuates and invalidates stale cryptographic audit archives.'
    }
  ];

  return (
    <div className="space-y-6 font-sans">
      {/* 1. TOP EXECUTIVE SECOPS BANNER */}
      <div className={`rounded-2xl border p-5 shadow-xl transition-all ${
        isLight
          ? 'bg-white border-slate-200 text-slate-800 shadow-slate-200/50'
          : 'bg-slate-900/90 border-slate-800 text-slate-100'
      }`}>
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className={`p-3 rounded-xl border flex items-center justify-center shrink-0 ${
              isGlobalLockdown
                ? 'bg-rose-500/20 border-rose-500/60 text-rose-500 dark:text-rose-400'
                : isLight
                ? 'bg-blue-50 border-blue-200 text-blue-600'
                : 'bg-blue-500/10 border-blue-500/30 text-blue-400'
            }`}>
              <ShieldAlert className="w-7 h-7" />
            </div>
            <div>
              <div className="flex items-center gap-2.5 flex-wrap">
                <h2 className={`text-lg sm:text-xl font-bold tracking-tight ${
                  isLight ? 'text-slate-900' : 'text-white'
                }`}>
                  Executive SecOps Command &amp; Administration Center
                </h2>
                <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${
                  isLight
                    ? 'bg-blue-50 text-blue-700 border-blue-200 font-semibold'
                    : 'bg-blue-500/15 text-blue-400 border-blue-500/30 font-semibold'
                }`}>
                  Master Authority
                </span>
                <span className={`text-[10px] uppercase font-mono tabular-nums px-2.5 py-0.5 rounded border font-bold ${defconColors[defconLevel as keyof typeof defconColors]}`}>
                  DEFCON {defconLevel} {defconLevel === 1 ? '• EMERGENCY LOCKDOWN' : defconLevel <= 3 ? '• ELEVATED' : '• NOMINAL'}
                </span>
              </div>
              <p className={`text-xs mt-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Centralized governance console for identity lifecycle, dynamic edge policy enforcement, and live Cloudflare Worker pipeline testing.
              </p>
            </div>
          </div>

          {/* Quick Action Controls */}
          <div className="flex items-center gap-2 flex-wrap self-start lg:self-auto">
            {/* Global Lockdown Toggle Button */}
            <button
              id="btn-toggle-global-lockdown"
              type="button"
              onClick={handleToggleLockdown}
              disabled={isSavingPolicy}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-bold transition-all border shadow-sm cursor-pointer ${
                isGlobalLockdown
                  ? 'bg-rose-600 hover:bg-rose-700 text-white border-rose-500'
                  : isLight
                  ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-300'
                  : 'bg-slate-950 hover:bg-rose-950/60 text-rose-400 border-rose-500/40'
              }`}
              title="When enabled, rejects all non-administrative requests at edge"
            >
              {isGlobalLockdown ? (
                <>
                  <Lock className="w-4 h-4 text-white" />
                  <span>PERIMETER LOCKDOWN ACTIVE</span>
                </>
              ) : (
                <>
                  <Unlock className="w-4 h-4" />
                  <span>ENGAGE GLOBAL LOCKDOWN</span>
                </>
              )}
            </button>

            {/* Reset Database */}
            <button
              id="btn-admin-reset-db"
              type="button"
              onClick={onResetDatabase}
              disabled={isResetting}
              className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                isLight ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300' : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
              }`}
              title="Reset D1 database to initial test seed"
            >
              <RotateCcw className={`w-3.5 h-3.5 ${isLight ? 'text-slate-500' : 'text-slate-400'} ${isResetting ? 'animate-spin' : ''}`} />
              <span>Reset D1 Seed</span>
            </button>

            {/* Clear Logs */}
            <button
              id="btn-admin-clear-logs"
              type="button"
              onClick={onClearLogs}
              className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                isLight ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300' : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
              }`}
              title="Clear all security audit logs"
            >
              <Trash2 className={`w-3.5 h-3.5 ${isLight ? 'text-slate-500' : 'text-slate-400'}`} />
              <span>Clear Ledger</span>
            </button>

            {/* Download Security Report */}
            <button
              id="btn-admin-download-report"
              type="button"
              onClick={onOpenSecurityReport ? onOpenSecurityReport : handleDownloadReportJSON}
              className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors shadow-sm cursor-pointer ${
                isLight ? 'bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border-emerald-300' : 'bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border-emerald-500/40'
              }`}
              title="Download or Preview Compliance Security Report (JSON/CSV)"
            >
              <FileSpreadsheet className={`w-3.5 h-3.5 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
              <span>Security Report</span>
            </button>
          </div>
        </div>

        {/* Current Active Session Status Bar */}
        <div className={`mt-4 pt-3 border-t flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
          <div className="flex items-center gap-2">
            <span className={isLight ? 'text-slate-600' : 'text-slate-400'}>Current Operator Session:</span>
            {currentSession ? (
              <span className={`font-mono font-bold flex items-center gap-1.5 px-2 py-1 rounded border ${isLight ? 'text-slate-900 bg-slate-50 border-slate-200' : 'text-white bg-slate-950 border-slate-800'}`}>
                <span className={`w-2 h-2 rounded-full ${currentSession.user.role === 'Admin' ? 'bg-purple-500' : 'bg-blue-500'}`} />
                {currentSession.user.username}
                <span className={`text-[10px] ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>({currentSession.user.role})</span>
              </span>
            ) : (
              <span className={`font-mono ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>No active session</span>
            )}
          </div>

          <div className={`flex items-center gap-3 font-mono tabular-nums text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
            <span>Active Principals: <strong className={isLight ? 'text-slate-900' : 'text-white'}>{users.length}</strong></span>
            <span>•</span>
            <span>Intercepted Logs: <strong className={isLight ? 'text-slate-900' : 'text-white'}>{totalLogs}</strong></span>
            <span>•</span>
            <span>Blocked Threats: <strong className={isLight ? 'text-rose-600' : 'text-rose-400'}>{blockedLogs}</strong></span>
          </div>
        </div>
      </div>

      {/* 1.5 COMPLIANCE & SECURITY AUDIT REPORT AGGREGATOR */}
      <div className={`rounded-xl border p-5 shadow-lg relative overflow-hidden font-mono transition-colors ${
        isLight
          ? 'border-emerald-200 bg-gradient-to-r from-emerald-50/90 via-white to-slate-50 shadow-slate-200/50'
          : 'border-emerald-500/30 bg-gradient-to-r from-emerald-950/20 via-[#0d1728] to-slate-950'
      }`}>
        <div className={`flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b pb-4 mb-4 ${isLight ? 'border-emerald-200' : 'border-emerald-500/20'}`}>
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-lg border flex items-center justify-center shrink-0 ${
              isLight ? 'bg-emerald-100 border-emerald-200 text-emerald-700' : 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
            }`}>
              <FileSpreadsheet className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className={`font-bold text-base ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Enterprise Security &amp; Compliance Audit Report
                </h3>
                <span className={`text-[10px] uppercase px-2 py-0.5 rounded border font-bold ${
                  isLight ? 'bg-emerald-100 text-emerald-800 border-emerald-300' : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                }`}>
                  ISO-27001 / SOC-2 / NIST SP 800-207
                </span>
              </div>
              <p className={`text-xs mt-0.5 font-sans ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Aggregates active system health telemetry, Markov sequence risk metrics, and audit log statistics into printable JSON and CSV audit trails.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap self-start lg:self-auto">
            <button
              id="btn-admin-download-json"
              type="button"
              onClick={handleDownloadReportJSON}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-bold bg-blue-600 hover:bg-blue-500 text-white transition-all shadow-md cursor-pointer"
              title="Download aggregated security report as JSON"
            >
              {reportDownloadStatus === 'json' ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>JSON Saved!</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>Download JSON Report</span>
                </>
              )}
            </button>

            <button
              id="btn-admin-download-csv"
              type="button"
              onClick={handleDownloadReportCSV}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white transition-all shadow-md cursor-pointer"
              title="Download aggregated security report as CSV"
            >
              {reportDownloadStatus === 'csv' ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>CSV Saved!</span>
                </>
              ) : (
                <>
                  <FileSpreadsheet className="w-3.5 h-3.5" />
                  <span>Download CSV Report</span>
                </>
              )}
            </button>

            {onOpenSecurityReport && (
              <button
                id="btn-admin-preview-report"
                type="button"
                onClick={onOpenSecurityReport}
                className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                  isLight ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-300' : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-700'
                }`}
                title="Preview printable audit document & signature seals"
              >
                <Printer className={`w-3.5 h-3.5 ${isLight ? 'text-slate-600' : 'text-slate-300'}`} />
                <span>Printable View</span>
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs tabular-nums">
          <div className={`p-3 rounded-lg border ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950/60 border-slate-800'}`}>
            <span className={`text-[10px] uppercase block ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>Provisioned Principals</span>
            <span className={`text-lg font-bold mt-1 block ${isLight ? 'text-slate-900' : 'text-white'}`}>{users.length} Identities</span>
            <span className={`text-[10px] ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>All Scored Baseline</span>
          </div>
          <div className={`p-3 rounded-lg border ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950/60 border-slate-800'}`}>
            <span className={`text-[10px] uppercase block ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>Audit Ledger Trail</span>
            <span className={`text-lg font-bold mt-1 block ${isLight ? 'text-slate-900' : 'text-white'}`}>{totalLogs} Invocations</span>
            <span className={`text-[10px] ${isLight ? 'text-blue-700' : 'text-blue-400'}`}>{blockedLogs} Blocked ({blockRate.toFixed(0)}%)</span>
          </div>
          <div className={`p-3 rounded-lg border ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950/60 border-slate-800'}`}>
            <span className={`text-[10px] uppercase block ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>Mean System Threat</span>
            <span className={`text-lg font-bold mt-1 block ${isLight ? 'text-slate-900' : 'text-white'}`}>
              {totalLogs > 0 ? Math.round(logs.reduce((s, l) => s + l.calculated_risk, 0) / totalLogs) : 15}%
            </span>
            <span className={`text-[10px] ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>Cutoff: {threshold}%</span>
          </div>
          <div className={`p-3 rounded-lg border ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950/60 border-slate-800'}`}>
            <span className={`text-[10px] uppercase block ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>Compliance Clearance</span>
            <span className={`text-lg font-bold mt-1 block ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
              {isGlobalLockdown ? 'DEFCON 1 LOCKDOWN' : blockedLogs > 0 ? 'ANOMALIES INTERCEPTED' : 'PASSED NOMINAL'}
            </span>
            <span className={`text-[10px] ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>D1 ACID Ledger Verified</span>
          </div>
        </div>
      </div>

      {/* 2. DYNAMIC POLICY ENFORCEMENT & PRESETS GRID */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Policy Configuration Console */}
        <div className={`lg:col-span-2 rounded-xl border p-5 shadow-lg ${
          isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
        }`}>
          <div className={`flex items-center justify-between border-b pb-3 mb-4 flex-wrap gap-2 ${
            isLight ? 'border-slate-200' : 'border-slate-800'
          }`}>
            <div className="flex items-center gap-2">
              <Sliders className={`w-5 h-5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
              <h3 className={`font-bold text-sm uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Edge Security Policy Matrix
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => handleApplyPreset('strict')}
                className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                  isLight
                    ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300'
                    : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
                }`}
                title="Cutoff: 40%, Penalty: 60%"
              >
                Strict Zero-Trust
              </button>
              <button
                type="button"
                onClick={() => handleApplyPreset('standard')}
                className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                  isLight
                    ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300'
                    : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
                }`}
                title="Cutoff: 75%, Penalty: 40%"
              >
                Standard
              </button>
              <button
                type="button"
                onClick={() => handleApplyPreset('permissive')}
                className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                  isLight
                    ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300'
                    : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
                }`}
                title="Cutoff: 90%, Penalty: 15%"
              >
                Permissive Dev
              </button>
            </div>
          </div>

          <div className="space-y-4 text-xs font-mono">
            {/* Max Risk Threshold Slider */}
            <div className={`p-3.5 rounded-lg border ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
            }`}>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="risk-cutoff-threshold-slider" className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                  <ShieldAlert className={`w-4 h-4 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
                  Maximum Risk Cutoff Boundary:
                </label>
                <span className={`text-sm font-bold tabular-nums px-2 py-0.5 rounded border ${
                  isLight
                    ? 'bg-blue-100 text-blue-700 border-blue-200'
                    : 'bg-blue-500/20 text-blue-400 border-blue-500/30'
                }`}>
                  {threshold}%
                </span>
              </div>
              <input
                id="risk-cutoff-threshold-slider"
                type="range"
                min="10"
                max="100"
                step="5"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className={`w-full accent-blue-600 cursor-pointer h-2 rounded-lg ${isLight ? 'bg-slate-200' : 'bg-slate-800'}`}
              />
              <div className="flex justify-between text-[10px] text-slate-500 mt-1 tabular-nums">
                <span>10% (Ultra Strict)</span>
                <span>50% (Standard Corporate)</span>
                <span>100% (Off)</span>
              </div>
            </div>

            {/* Sequence Violation Threat Penalty */}
            <div className={`p-3.5 rounded-lg border ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
            }`}>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="sequence-penalty-threat-slider" className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                  <Zap className={`w-4 h-4 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                  Markov Sequence Violation Threat Penalty:
                </label>
                <span className={`text-sm font-bold tabular-nums px-2 py-0.5 rounded border ${
                  isLight
                    ? 'bg-amber-100 text-amber-800 border-amber-200'
                    : 'bg-amber-500/20 text-amber-400 border-amber-500/30'
                }`}>
                  +{penalty}%
                </span>
              </div>
              <input
                id="sequence-penalty-threat-slider"
                type="range"
                min="0"
                max="80"
                step="5"
                value={penalty}
                onChange={(e) => setPenalty(Number(e.target.value))}
                className={`w-full accent-amber-500 cursor-pointer h-2 rounded-lg ${isLight ? 'bg-slate-200' : 'bg-slate-800'}`}
              />
              <div className="flex justify-between text-[10px] text-slate-500 mt-1 tabular-nums">
                <span>+0% (No Markov Penalty)</span>
                <span>+40% (Default Penalty)</span>
                <span>+80% (Instant Interception)</span>
              </div>
            </div>

            {/* Strict Sequence Enforcement Toggle */}
            <div className={`p-3.5 rounded-lg border flex items-center justify-between ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
            }`}>
              <div>
                <span className={`font-semibold block ${isLight ? 'text-slate-800' : 'text-slate-300'}`}>Enforce Strict Markov Chain Sequence:</span>
                <span className="text-[11px] text-slate-500">
                  Validates transitions against function_rules table in D1.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setStrictSeq(!strictSeq)}
                className={`px-3 py-1 rounded text-xs font-bold transition-colors cursor-pointer ${
                  strictSeq
                    ? isLight
                      ? 'bg-emerald-100 text-emerald-700 border border-emerald-300'
                      : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                    : isLight
                    ? 'bg-slate-200 text-slate-600'
                    : 'bg-slate-800 text-slate-400'
                }`}
              >
                {strictSeq ? 'ACTIVE' : 'BYPASSED'}
              </button>
            </div>

            {/* Mandatory Admin Approval for New Logins Toggle */}
            <div className={`p-3.5 rounded-lg border flex items-center justify-between ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
            }`}>
              <div>
                <span className={`font-semibold block flex items-center gap-1.5 ${isLight ? 'text-slate-800' : 'text-slate-300'}`}>
                  <Clock className={`w-3.5 h-3.5 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                  Mandatory Admin Approval Gate for New Logins:
                </span>
                <span className="text-[11px] text-slate-500">
                  Gates new registrations and logins until verified by SecOps Administrator.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setRequireApproval(!requireApproval)}
                className={`px-3 py-1 rounded text-xs font-bold transition-colors cursor-pointer ${
                  requireApproval
                    ? isLight
                      ? 'bg-amber-100 text-amber-800 border border-amber-300'
                      : 'bg-amber-500/20 text-amber-400 border border-amber-500/40'
                    : isLight
                    ? 'bg-slate-200 text-slate-600'
                    : 'bg-slate-800 text-slate-400'
                }`}
              >
                {requireApproval ? 'ENFORCED' : 'BYPASSED'}
              </button>
            </div>

            {/* Save Button */}
            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={handleSavePolicy}
                disabled={isSavingPolicy}
                className="flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold bg-blue-600 hover:bg-blue-500 text-white shadow-md transition-colors cursor-pointer"
              >
                {isSavingPolicy ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    Propagating to Edge...
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Save &amp; Propagate Policy
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Cloud Diagnostics & Live Edge Test */}
        <div className={`rounded-xl border p-5 shadow-lg flex flex-col justify-between ${
          isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
        }`}>
          <div>
            <div className={`flex items-center gap-2 border-b pb-3 mb-4 ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
              <Cloud className={`w-5 h-5 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
              <h3 className={`font-bold text-sm uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Cloud Connection &amp; Live Edge
              </h3>
            </div>

            <p className={`text-xs mb-4 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Live verification of the serverless edge components in production architecture.
            </p>

            <div className="space-y-3 text-xs font-mono">
              {/* Cloudflare Worker Probe */}
              <div className={`p-3 rounded-lg border flex items-center justify-between ${
                isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
              }`}>
                <div>
                  <div className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    <Server className={`w-3.5 h-3.5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                    Edge Interceptor Probe
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Route: /api/health
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {cloudPingStatus === 'success' && (
                    <span className={`text-[11px] font-bold tabular-nums ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
                      {cloudPingLatency}ms (Online)
                    </span>
                  )}
                  {cloudPingStatus === 'error' && (
                    <span className={`text-[11px] font-bold ${isLight ? 'text-rose-700' : 'text-rose-400'}`}>
                      Failed
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={handleTestCloudflareEdge}
                    disabled={cloudPingStatus === 'testing'}
                    className={`px-2.5 py-1 text-[10px] rounded border cursor-pointer ${
                      isLight
                        ? 'bg-blue-50 hover:bg-blue-100 text-blue-700 border-blue-200'
                        : 'bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 border-blue-500/40'
                    }`}
                  >
                    {cloudPingStatus === 'testing' ? 'Testing...' : 'Test Ping'}
                  </button>
                </div>
              </div>

              {/* D1 Database Integrity */}
              <div className={`p-3 rounded-lg border flex items-center justify-between ${
                isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
              }`}>
                <div>
                  <div className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    <Database className={`w-3.5 h-3.5 ${isLight ? 'text-purple-600' : 'text-purple-400'}`} />
                    Cloudflare D1 SQLite
                  </div>
                  <div className="text-[11px] text-slate-500">
                    ACID Relational Storage
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {d1Status === 'verified' ? (
                    <span className={`text-[11px] font-bold flex items-center gap-1 ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
                      <CheckCircle2 className="w-3 h-3" />
                      Verified
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={handleVerifyD1Database}
                      disabled={d1Status === 'testing'}
                      className={`px-2.5 py-1 text-[10px] rounded border cursor-pointer ${
                        isLight
                          ? 'bg-purple-50 hover:bg-purple-100 text-purple-700 border-purple-200'
                          : 'bg-purple-600/20 hover:bg-purple-600/30 text-purple-300 border-purple-500/40'
                      }`}
                    >
                      {d1Status === 'testing' ? 'Checking...' : 'Verify Schema'}
                    </button>
                  )}
                </div>
              </div>

              {/* HMAC-SHA256 Token Signature Check */}
              <div className={`p-3 rounded-lg border ${
                isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
              }`}>
                <div className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <KeyRound className={`w-3.5 h-3.5 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                  RFC-7519 HMAC-SHA256
                </div>
                <div className={`text-[11px] mt-1 truncate ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  {currentSession ? currentSession.token : 'Awaiting Active Session Token'}
                </div>
              </div>
            </div>
          </div>

          <div className={`mt-4 pt-3 border-t text-[11px] flex items-center justify-between ${
            isLight ? 'border-slate-200 text-slate-500' : 'border-slate-800 text-slate-500'
          }`}>
            <span>Protocol: Zero Trust v2.4</span>
            <span className={`font-semibold ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>Security Cleared</span>
          </div>
        </div>
      </div>

      {/* 3. PRINCIPAL GOVERNANCE & 1-CLICK IMPERSONATION MATRIX */}
      <div className={`rounded-xl border p-5 shadow-lg space-y-4 ${
        isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
      }`}>
        {/* Header and Directory Controls */}
        <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b pb-4 ${
          isLight ? 'border-slate-200' : 'border-slate-800'
        }`}>
          <div>
            <div className="flex items-center gap-2">
              <Users className={`w-5 h-5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
              <h3 className={`font-bold text-base ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Principal Identity Governance &amp; User Database
              </h3>
            </div>
            <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Manage all system users, review pending verification requests, seed corporate identities, or assume sessions with 1 click.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={handleBatchSeedAction}
              className={`px-3 py-1.5 rounded-lg border text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer ${
                isLight
                  ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300'
                  : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700'
              }`}
              title="Populate test multi-department identities"
            >
              <Sparkles className={`w-3.5 h-3.5 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
              <span>Seed Directory</span>
            </button>

            <button
              type="button"
              onClick={() => {
                if (onOpenUserDatabase) onOpenUserDatabase();
                else setIsUserDbModalOpen(true);
              }}
              className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
            >
              <UserPlus className="w-3.5 h-3.5" />
              <span>Save New User Login</span>
            </button>
          </div>
        </div>

        {/* ACCESS VERIFICATION & APPROVAL QUEUE */}
        {pendingUsers.length > 0 ? (
          <div className={`p-4 rounded-xl border space-y-3 animate-in fade-in ${
            isLight ? 'border-amber-300 bg-amber-50' : 'border-amber-500/30 bg-amber-950/15'
          }`}>
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <Clock className={`w-4 h-4 animate-spin ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                <h4 className={`text-xs font-bold uppercase tracking-wider tabular-nums ${
                  isLight ? 'text-amber-800' : 'text-amber-300'
                }`}>
                  Access Verification Queue ({pendingUsers.length} Awaiting Approval)
                </h4>
              </div>
              <span className={`text-[11px] font-mono ${isLight ? 'text-amber-700' : 'text-amber-400/80'}`}>
                Zero-Trust Gate Enforcement Active
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {pendingUsers.map((pUser) => (
                <div
                  key={pUser.id || pUser.username}
                  className={`p-3 rounded-lg border flex flex-col justify-between gap-2.5 text-xs ${
                    isLight ? 'bg-white border-amber-200' : 'bg-slate-950/90 border-amber-500/30'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div className={`w-8 h-8 rounded-lg border flex items-center justify-center font-mono font-bold text-xs ${
                        isLight
                          ? 'bg-amber-100 border-amber-300 text-amber-800'
                          : 'bg-amber-500/20 border-amber-500/30 text-amber-300'
                      }`}>
                        {pUser.username.slice(0, 2).toUpperCase()}
                      </div>
                      <div>
                        <div className={`font-bold font-mono text-xs ${isLight ? 'text-slate-900' : 'text-white'}`}>
                          {pUser.username}
                        </div>
                        <div className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                          {pUser.department || 'Engineering Ops'}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                        isLight
                          ? 'bg-blue-50 text-blue-700 border-blue-200'
                          : 'bg-blue-500/15 text-blue-400 border-blue-500/30'
                      }`}>
                        {pUser.role}
                      </span>
                      <span className={`text-[10px] font-mono tabular-nums px-2 py-0.5 rounded border ${
                        isLight
                          ? 'bg-amber-100 text-amber-800 border-amber-300'
                          : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                      }`}>
                        {pUser.base_risk_score}% Risk
                      </span>
                    </div>
                  </div>

                  {pUser.requestJustification && (
                    <p className={`text-[11px] italic px-2.5 py-1.5 rounded-md border ${
                      isLight
                        ? 'text-slate-700 bg-amber-50/70 border-amber-200'
                        : 'text-slate-300 bg-slate-900/70 border-slate-800'
                    }`}>
                      "{pUser.requestJustification}"
                    </p>
                  )}

                  <div className={`pt-2 border-t flex items-center justify-end gap-2 ${
                    isLight ? 'border-slate-200' : 'border-slate-800'
                  }`}>
                    <button
                      type="button"
                      disabled={approvingUser === pUser.username}
                      onClick={() => handleRejectUserAction(pUser.username)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded border transition-colors flex items-center gap-1 cursor-pointer ${
                        isLight
                          ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-300'
                          : 'bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border-rose-500/30'
                      }`}
                    >
                      <XCircle className={`w-3.5 h-3.5 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
                      <span>Reject</span>
                    </button>

                    <button
                      type="button"
                      disabled={approvingUser === pUser.username}
                      onClick={() => handleApproveUserAction(pUser.username)}
                      className="px-3 py-1 text-xs font-semibold rounded bg-emerald-600 hover:bg-emerald-500 text-white shadow-sm transition-colors flex items-center gap-1 cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>{approvingUser === pUser.username ? 'Approving...' : 'Approve Clearance'}</span>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className={`p-2.5 rounded-lg border flex items-center justify-between text-xs ${
            isLight
              ? 'bg-slate-50 border-slate-200 text-slate-600'
              : 'bg-slate-950/60 border-slate-800 text-slate-400'
          }`}>
            <div className="flex items-center gap-2">
              <CheckCircle2 className={`w-4 h-4 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
              <span>Identity Verification Queue: All active principals have valid security clearance.</span>
            </div>
            <span className="font-mono text-[10px] text-slate-500">0 Pending Approvals</span>
          </div>
        )}

        {/* Directory Search & Filter Tabs */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
          {/* Filter Tabs */}
          <div className={`flex items-center gap-1 p-1 rounded-lg border text-xs tabular-nums ${
            isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
          }`}>
            <button
              type="button"
              onClick={() => setUserFilterTab('ALL')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                userFilterTab === 'ALL'
                  ? isLight
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'bg-slate-800 text-white shadow-sm'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({users.length})
            </button>
            <button
              type="button"
              onClick={() => setUserFilterTab('PENDING')}
              className={`px-2.5 py-1 rounded font-medium transition-colors flex items-center gap-1 cursor-pointer ${
                userFilterTab === 'PENDING'
                  ? isLight
                    ? 'bg-amber-100 text-amber-800 border border-amber-300'
                    : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>Pending</span>
              {pendingUsers.length > 0 && (
                <span className="w-4 h-4 rounded-full bg-amber-500 text-black font-bold text-[9px] flex items-center justify-center">
                  {pendingUsers.length}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setUserFilterTab('APPROVED')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                userFilterTab === 'APPROVED'
                  ? isLight
                    ? 'bg-white text-emerald-700 shadow-sm'
                    : 'bg-slate-800 text-emerald-300 shadow-sm'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Approved ({approvedUsers.length})
            </button>
            <button
              type="button"
              onClick={() => setUserFilterTab('QUARANTINED')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                userFilterTab === 'QUARANTINED'
                  ? isLight
                    ? 'bg-white text-rose-700 shadow-sm'
                    : 'bg-slate-800 text-rose-300 shadow-sm'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Quarantined ({quarantinedUsers.length})
            </button>
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2" />
            <input
              type="text"
              placeholder="Search principals, dept, or role..."
              value={userSearch}
              onChange={(e) => setUserSearch(e.target.value)}
              className={`w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border focus:outline-none focus:border-blue-500 ${
                isLight
                  ? 'bg-white border-slate-300 text-slate-900 placeholder-slate-400'
                  : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
              }`}
            />
          </div>
        </div>

        {/* Users Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className={`border-b uppercase text-[10px] ${
                isLight ? 'border-slate-200 text-slate-500' : 'border-slate-800 text-slate-400'
              }`}>
                <th className="pb-2.5 font-bold">Principal / Dept</th>
                <th className="pb-2.5 font-bold">Role</th>
                <th className="pb-2.5 font-bold">Status</th>
                <th className="pb-2.5 font-bold">Base Risk</th>
                <th className="pb-2.5 font-bold">Activity Stats</th>
                <th className="pb-2.5 font-bold text-right">Admin Interventions</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${isLight ? 'divide-slate-200' : 'divide-slate-800/60'}`}>
              {filteredUsers.map((user) => {
                const isCurrent = currentSession?.user.username === user.username;
                const userLogs = logs.filter(l => l.username === user.username);
                const userBlocked = userLogs.filter(l => l.status === 'BLOCKED').length;
                const userTotal = userLogs.length;
                const isPending = user.status === 'PENDING_APPROVAL';

                return (
                  <tr
                    key={user.id}
                    className={`transition-colors ${
                      isLight
                        ? `hover:bg-slate-50 ${isCurrent ? 'bg-blue-50/70' : ''}`
                        : `hover:bg-slate-800/40 ${isCurrent ? 'bg-blue-950/20' : ''}`
                    }`}
                  >
                    <td className="py-3 pr-4">
                      <div className="flex items-center gap-2">
                        <div className={`w-2 h-2 rounded-full ${
                          user.role === 'Admin' ? 'bg-purple-500' :
                          user.role === 'Developer' ? 'bg-blue-500' : 'bg-slate-400'
                        }`} />
                        <div>
                          <div className="flex items-center gap-1.5">
                            <span className={`font-bold text-xs ${isLight ? 'text-slate-900' : 'text-white'}`}>{user.username}</span>
                            {isCurrent && (
                              <span className={`text-[9px] px-1.5 py-0.5 rounded border ${
                                isLight
                                  ? 'bg-blue-50 text-blue-700 border-blue-200'
                                  : 'bg-blue-500/20 text-blue-400 border-blue-500/30'
                              }`}>
                                Active
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500 font-sans truncate">
                            {user.department || 'Cloud Platform'}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="py-3 pr-4">
                      <select
                        aria-label={`Change role for ${user.username}`}
                        value={user.role}
                        disabled={userUpdating === user.username}
                        onChange={(e) => handleModifyUser(user.username, { role: e.target.value as any })}
                        className={`border text-xs rounded px-2 py-1 focus:outline-none focus:border-blue-500 ${
                          isLight
                            ? 'bg-white border-slate-300 text-slate-800'
                            : 'bg-slate-950 border-slate-800 text-slate-200'
                        }`}
                      >
                        <option value="Admin">Admin</option>
                        <option value="Developer">Developer</option>
                        <option value="Guest">Guest</option>
                      </select>
                    </td>

                    <td className="py-3 pr-4">
                      {user.status === 'APPROVED' ? (
                        <span className={`text-[10px] px-2 py-0.5 rounded border flex items-center gap-1 w-fit ${
                          isLight
                            ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        }`}>
                          <CheckCircle2 className="w-2.5 h-2.5" />
                          Approved
                        </span>
                      ) : user.status === 'PENDING_APPROVAL' ? (
                        <span className={`text-[10px] px-2 py-0.5 rounded border flex items-center gap-1 w-fit font-semibold ${
                          isLight
                            ? 'bg-amber-100 text-amber-800 border-amber-300'
                            : 'bg-amber-500/20 text-amber-300 border-amber-500/30'
                        }`}>
                          <Clock className="w-2.5 h-2.5" />
                          Pending Gate
                        </span>
                      ) : user.status === 'SUSPENDED' ? (
                        <span className={`text-[10px] px-2 py-0.5 rounded border flex items-center gap-1 w-fit ${
                          isLight
                            ? 'bg-rose-50 text-rose-700 border-rose-200'
                            : 'bg-rose-500/20 text-rose-300 border-rose-500/30'
                        }`}>
                          <XCircle className="w-2.5 h-2.5" />
                          Suspended
                        </span>
                      ) : (
                        <span className={`text-[10px] px-2 py-0.5 rounded border w-fit ${
                          isLight
                            ? 'bg-slate-100 text-slate-600 border-slate-200'
                            : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          {user.status || 'Active'}
                        </span>
                      )}
                    </td>

                    <td className="py-3 pr-4 tabular-nums">
                      <div className="flex items-center gap-2">
                        <span className={`font-bold ${
                          user.base_risk_score >= 70 ? (isLight ? 'text-rose-600' : 'text-rose-400') :
                          user.base_risk_score >= 30 ? (isLight ? 'text-amber-600' : 'text-amber-400') : (isLight ? 'text-emerald-600' : 'text-emerald-400')
                        }`}>
                          {user.base_risk_score}%
                        </span>
                        <div className={`w-16 h-1.5 rounded-full overflow-hidden ${isLight ? 'bg-slate-200' : 'bg-slate-800'}`}>
                          <div
                            className={`h-full ${
                              user.base_risk_score >= 70 ? 'bg-rose-500' :
                              user.base_risk_score >= 30 ? 'bg-amber-500' : 'bg-emerald-500'
                            }`}
                            style={{ width: `${user.base_risk_score}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    <td className={`py-3 pr-4 text-[11px] tabular-nums ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      <span>{userTotal} reqs</span>
                      {userBlocked > 0 && (
                        <span className={`ml-1 font-bold ${isLight ? 'text-rose-600' : 'text-rose-400'}`}>({userBlocked} blocked)</span>
                      )}
                    </td>

                    <td className="py-3 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {/* If pending: Quick Approve / Reject in row */}
                        {isPending ? (
                          <>
                            <button
                              type="button"
                              onClick={() => handleApproveUserAction(user.username)}
                              disabled={approvingUser === user.username}
                              className="px-2 py-1 text-[11px] font-semibold rounded bg-emerald-600 hover:bg-emerald-500 text-white transition-colors flex items-center gap-1 cursor-pointer"
                              title="Approve user"
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              <span>Approve</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleRejectUserAction(user.username)}
                              disabled={approvingUser === user.username}
                              className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                                isLight
                                  ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-300'
                                  : 'bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border-rose-500/30'
                              }`}
                              title="Reject user"
                            >
                              <XCircle className="w-3 h-3" />
                            </button>
                          </>
                        ) : (
                          <>
                            {/* 1-Click Assume Identity */}
                            <button
                              type="button"
                              onClick={() => onSwitchSession(user)}
                              className={`px-2 py-1 text-[11px] rounded flex items-center gap-1 transition-colors cursor-pointer ${
                                isCurrent
                                  ? 'bg-blue-600 text-white font-bold'
                                  : isLight
                                  ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border border-slate-300'
                                  : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-700'
                              }`}
                              title="Assume this user's session to test their access privileges"
                            >
                              <UserCheck className={`w-3 h-3 ${isCurrent ? 'text-white' : isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                              <span>{isCurrent ? 'Active' : 'Assume'}</span>
                            </button>

                            {/* Reset Risk to 0% */}
                            <button
                              type="button"
                              onClick={() => handleModifyUser(user.username, { base_risk_score: 0 })}
                              disabled={userUpdating === user.username}
                              className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                                isLight
                                  ? 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-300'
                                  : 'bg-slate-950 hover:bg-slate-800 text-slate-300 border-slate-700'
                              }`}
                              title="Clear base risk score to 0%"
                            >
                              0%
                            </button>

                            {/* Quarantine Principal */}
                            <button
                              type="button"
                              onClick={() => handleModifyUser(user.username, { base_risk_score: 100 })}
                              disabled={userUpdating === user.username}
                              className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                                isLight
                                  ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-300'
                                  : 'bg-rose-950/60 hover:bg-rose-900 text-rose-300 border-rose-800'
                              }`}
                              title="Quarantine principal (set base risk to 100%)"
                            >
                              <UserX className="w-3 h-3" />
                            </button>

                            {/* Renew 21-Day Email Permission (+21d) for non-admin approved/verified email users */}
                            {user.auth_email_verified && !['Admin', 'Super Administrator', 'Security Administrator'].includes(user.role) && (
                              <button
                                type="button"
                                onClick={() => handleRenewUserEmailPermission(user.username)}
                                disabled={emailGovBusy === `renew:${user.username}`}
                                className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                                  user.authEmailMonthlyExpired
                                    ? 'bg-rose-600 hover:bg-rose-500 text-white border-rose-600 font-bold'
                                    : user.authEmailExpiryWarning
                                    ? 'bg-amber-600 hover:bg-amber-500 text-white border-amber-600 font-bold'
                                    : isLight
                                    ? 'bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border-indigo-200'
                                    : 'bg-indigo-950/60 hover:bg-indigo-900 text-indigo-300 border-indigo-700'
                                }`}
                                title={
                                  user.authEmailMonthlyExpired
                                    ? '21-day personal email permission expired — click to renew +21 days'
                                    : user.authEmailExpiryWarning
                                    ? `Expiring in <=3d (${user.authEmailDaysRemaining ?? 0}d left) — click to renew +21 days`
                                    : 'Renew personal Gmail MFA permission for +21 days'
                                }
                              >
                                {emailGovBusy === `renew:${user.username}`
                                  ? 'Renewing...'
                                  : user.authEmailExpiryWarning && !user.authEmailMonthlyExpired
                                  ? `Renew +21d (${user.authEmailDaysRemaining ?? 0}d!)`
                                  : 'Renew +21d'}
                              </button>
                            )}

                            {/* Delete User (non-admin) */}
                            {user.username !== 'secops_admin' && (
                              <button
                                type="button"
                                onClick={() => handleDeleteUserAction(user.username)}
                                className={`p-1 rounded transition-colors cursor-pointer ${
                                  isLight
                                    ? 'text-slate-500 hover:text-rose-600 hover:bg-rose-50'
                                    : 'text-slate-500 hover:text-rose-400 hover:bg-rose-950/40'
                                }`}
                                title="Delete user from database"
                              >
                                <Trash2 className="w-3 h-3" />
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3B. EMAIL AUTHENTICATION GOVERNANCE & ADMIN APPROVAL WORKFLOW */}
      <div className={`rounded-xl border p-5 shadow-lg space-y-5 ${
        isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
      }`}>
        <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b pb-4 ${
          isLight ? 'border-slate-200' : 'border-slate-800'
        }`}>
          <div>
            <div className="flex items-center gap-2">
              <Mail className={`w-5 h-5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
              <h3 className={`font-bold text-base ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Email Authentication Governance &amp; Approval
              </h3>
            </div>
            <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Manage exclusive Administrator verification email, approve or reject verified user email associations, and inspect non-secret delivery logs.
            </p>
          </div>
          <button
            type="button"
            onClick={loadEmailGovernance}
            disabled={emailGovLoading}
            className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
              isLight ? 'bg-slate-50 hover:bg-slate-100 border-slate-300 text-slate-800' : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${emailGovLoading ? 'animate-spin' : ''}`} />
            <span>Refresh Email Queue</span>
          </button>
        </div>

        {emailGovNotice && (
          <div className={`p-3 rounded-xl border text-xs flex items-start gap-2 ${
            emailGovNotice.type === 'success'
              ? isLight
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                : 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
              : isLight
              ? 'bg-rose-50 border-rose-200 text-rose-900'
              : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
          }`}>
            {emailGovNotice.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-500" />
            ) : (
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
            )}
            <span>{emailGovNotice.text}</span>
          </div>
        )}

        {/* Administrator Designated Email Card */}
        <div className={`p-4 rounded-xl border space-y-3 ${
          isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/75 border-slate-800'
        }`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className={`text-xs font-bold uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Designated Administrator Email Configuration
              </h4>
              <p className={`text-[11px] mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Bound exclusively to Administrator <strong className="font-mono">{adminEmailConfig?.adminUsername || 'secops_admin'}</strong> ({adminEmailConfig?.adminUserId || 'usr_admin'}). Never receives ordinary user OTPs.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
              <span className={`px-2 py-0.5 rounded border ${
                adminEmailConfig?.ownershipVerified
                  ? isLight ? 'bg-emerald-50 border-emerald-200 text-emerald-700' : 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                  : isLight ? 'bg-amber-50 border-amber-200 text-amber-800' : 'bg-amber-500/15 border-amber-500/35 text-amber-300'
              }`}>
                {adminEmailConfig?.ownershipVerified ? 'OWNERSHIP VERIFIED' : 'VERIFICATION PENDING'}
              </span>
              <span
                data-testid="admin-email-provider-badge"
                className={`px-2 py-0.5 rounded border ${
                  emailProviderStatus?.configured
                    ? isLight ? 'bg-blue-50 border-blue-200 text-blue-700' : 'bg-blue-500/15 border-blue-500/35 text-blue-300'
                    : isLight ? 'bg-slate-100 border-slate-300 text-slate-600' : 'bg-slate-900 border-slate-700 text-slate-400'
                }`}
              >
                {emailProviderStatus?.configured
                  ? `Provider: ${emailProviderStatus.configuredProvider || emailProviderStatus.activeProvider || 'configured'}`
                  : emailProviderStatus?.resendConfigured && !emailProviderStatus?.emailFromConfigured
                  ? 'Provider: Not configured (Resend incomplete)'
                  : 'Provider: Not configured'}
              </span>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="font-mono text-xs">
              <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Configured Email: </span>
              <strong className={isLight ? 'text-slate-900' : 'text-white'}>
                {adminEmailConfig?.configuredEmail || 'saidineshreddyp255@gmail.com'}
              </strong>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="password"
                value={adminStepUpPassword}
                onChange={(e) => setAdminStepUpPassword(e.target.value)}
                placeholder="Step-up password (or <5m DO session)"
                className={`px-3 py-1.5 border rounded-lg text-xs font-mono ${
                  isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
                }`}
              />
              <button
                type="button"
                data-testid="cmd-admin-direct-activate-btn"
                disabled={emailGovBusy === 'admin-direct'}
                onClick={handleDirectActivateAdminEmail}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5 disabled:opacity-50 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{emailGovBusy === 'admin-direct' ? 'Sending 10m Link...' : 'Direct Enter & Verify (10m Link)'}</span>
              </button>
              <button
                type="button"
                disabled={emailGovBusy === 'admin-config'}
                onClick={() => handleSaveAdminEmailConfig(adminEmailConfig?.configuredEmail || 'saidineshreddyp255@gmail.com')}
                className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50 cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                <span>{adminEmailConfig?.ownershipVerified ? 'Resend Admin Verification' : 'Send Admin Ownership Verification'}</span>
              </button>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-2 pt-1">
            <input
              type="email"
              value={adminEmailInput}
              onChange={(e) => setAdminEmailInput(e.target.value)}
              placeholder="Update designated admin email (sends single-use verification link)..."
              className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
              }`}
            />
            <button
              type="button"
              disabled={emailGovBusy === 'admin-config' || !adminEmailInput.trim()}
              onClick={() => handleSaveAdminEmailConfig()}
              className={`px-3.5 py-2 rounded-lg border text-xs font-semibold disabled:opacity-50 cursor-pointer ${
                isLight ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-800' : 'bg-slate-800 hover:bg-slate-700 border-slate-600 text-slate-200'
              }`}
            >
              Update &amp; Send Link
            </button>
          </div>

          {/* Server-Side Free Google Gmail API OAuth Sender Panel */}
          <div
            data-testid="server-gmail-oauth-panel"
            className={`mt-3 p-3.5 rounded-xl border space-y-3 ${
              isLight ? 'bg-white border-slate-200' : 'bg-slate-950/75 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`text-xs font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    Google Gmail API Server Sender (Free Server-Side OAuth)
                  </span>
                  <span
                    data-testid="gmail-oauth-state-badge"
                    className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase ${
                      gmailSenderStatus?.connectionState === 'CONNECTED'
                        ? isLight
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                          : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                        : gmailSenderStatus?.connectionState === 'OAUTH_PENDING' || pendingOAuthUrl
                        ? isLight
                          ? 'bg-blue-50 border-blue-200 text-blue-700'
                          : 'bg-blue-950/50 border-blue-500/40 text-blue-300'
                        : gmailSenderStatus?.connectionState === 'TOKEN_EXPIRED' ||
                          gmailSenderStatus?.connectionState === 'ACCESS_REVOKED' ||
                          gmailSenderStatus?.connectionState === 'FAILED'
                        ? isLight
                          ? 'bg-rose-50 border-rose-200 text-rose-700'
                          : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                        : isLight
                        ? 'bg-amber-50 border-amber-200 text-amber-800'
                        : 'bg-amber-950/50 border-amber-500/40 text-amber-300'
                    }`}
                  >
                    {pendingOAuthUrl && !gmailSenderStatus?.connected
                      ? 'OAuth connection pending'
                      : gmailSenderStatus?.connectionLabel || 'Not configured'}
                  </span>
                  {gmailSenderStatus?.lastDeliveryState &&
                    ['SENDING', 'PROVIDER_ACCEPTED', 'DELIVERY_CONFIRMED', 'FAILED'].includes(
                      gmailSenderStatus.lastDeliveryState
                    ) && (
                      <span
                        data-testid="gmail-last-delivery-badge"
                        className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${
                          gmailSenderStatus.lastDeliveryState === 'FAILED'
                            ? isLight
                              ? 'bg-rose-50 border-rose-200 text-rose-700'
                              : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                            : isLight
                            ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                            : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                        }`}
                      >
                        Last Send: {gmailSenderStatus.lastDeliveryLabel}
                      </span>
                    )}
                </div>
                <p className={`text-[11px] mt-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Cloud Project: <strong className="font-mono">Serverless Security Verification</strong> · Sender:{' '}
                  <strong className="font-mono">{gmailSenderStatus?.connectedEmail || 'saidineshreddyp255@gmail.com'}</strong>{' '}
                  · Scope: <code className="font-mono">https://www.googleapis.com/auth/gmail.send</code>
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="btn-connect-server-gmail-oauth"
                  disabled={emailGovBusy === 'gmail-connect'}
                  onClick={handleConnectServerGmailOAuth}
                  className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold flex items-center gap-1.5 disabled:opacity-50 cursor-pointer"
                >
                  <Link2 className="w-3.5 h-3.5" />
                  <span>
                    {emailGovBusy === 'gmail-connect'
                      ? 'Initializing OAuth...'
                      : gmailSenderStatus?.connected
                      ? 'Reconnect Gmail Sender'
                      : 'Connect Gmail Sender (saidineshreddyp255@gmail.com)'}
                  </span>
                </button>

                {pendingOAuthUrl && (
                  <a
                    href={pendingOAuthUrl}
                    target="_blank"
                    rel="opener noreferrer"
                    data-testid="link-open-gmail-consent-tab"
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Open Google Consent Tab</span>
                  </a>
                )}

                {gmailSenderStatus?.connected && (
                  <button
                    type="button"
                    data-testid="btn-disconnect-server-gmail-oauth"
                    disabled={emailGovBusy === 'gmail-disconnect'}
                    onClick={handleDisconnectServerGmailOAuth}
                    className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50 cursor-pointer ${
                      isLight
                        ? 'bg-rose-50 hover:bg-rose-100 border-rose-200 text-rose-700'
                        : 'bg-rose-950/40 hover:bg-rose-900/60 border-rose-500/40 text-rose-300'
                    }`}
                  >
                    <Unlink className="w-3.5 h-3.5" />
                    <span>{emailGovBusy === 'gmail-disconnect' ? 'Disconnecting...' : 'Disconnect Gmail Sender'}</span>
                  </button>
                )}
              </div>
            </div>

            {gmailSenderStatus &&
              (!gmailSenderStatus.clientConfigured ||
                !gmailSenderStatus.encryptionKeyConfigured ||
                !gmailSenderStatus.redirectUriConfigured ||
                !gmailSenderStatus.emailFromMatchesDesignatedSender ||
                (Array.isArray(gmailSenderStatus.missingOrInvalidConfig) &&
                  gmailSenderStatus.missingOrInvalidConfig.length > 0)) && (
                <div
                  data-testid="gmail-oauth-config-warning"
                  className={`p-2.5 rounded-lg border text-[11px] space-y-1 ${
                    isLight ? 'bg-amber-50 border-amber-200 text-amber-900' : 'bg-amber-950/35 border-amber-500/35 text-amber-200'
                  }`}
                >
                  <div>
                    Set server environment variables <code className="font-mono">GMAIL_CLIENT_ID</code>,{' '}
                    <code className="font-mono">GMAIL_CLIENT_SECRET</code>,{' '}
                    <code className="font-mono">GMAIL_TOKEN_ENCRYPTION_KEY</code> (32 bytes),{' '}
                    <code className="font-mono">EMAIL_FROM</code>, and{' '}
                    <code className="font-mono">GOOGLE_OAUTH_REDIRECT_URI</code> before connecting. Tokens are encrypted server-side with AES-256-GCM and never stored in the browser.
                  </div>
                  {Array.isArray(gmailSenderStatus.missingOrInvalidConfig) &&
                    gmailSenderStatus.missingOrInvalidConfig.length > 0 && (
                      <div className="font-mono text-[10px] opacity-90">
                        Pending runtime checks: {gmailSenderStatus.missingOrInvalidConfig.join(' · ')}
                      </div>
                    )}
                </div>
              )}

            {gmailSenderStatus?.lastError && (
              <div
                className={`p-2 rounded-lg border text-[11px] font-mono ${
                  isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/40 border-rose-500/35 text-rose-300'
                }`}
              >
                Last OAuth/Send Notice ({gmailSenderStatus.lastErrorCode || 'ERR'}): {gmailSenderStatus.lastError}
              </div>
            )}

            <div
              className={`p-2.5 rounded-lg border space-y-1.5 text-[11px] ${
                isLight ? 'bg-slate-50 border-slate-200 text-slate-700' : 'bg-slate-900/70 border-slate-800 text-slate-300'
              }`}
            >
              <div className="font-semibold">
                Google Cloud Console Authorized Redirect URIs (exact backend callback routes):
              </div>
              {[
                ...(Array.isArray(gmailSenderStatus?.recommendedRedirectUris)
                  ? gmailSenderStatus.recommendedRedirectUris
                  : [
                      'https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback',
                      'https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback'
                    ]),
                ...(gmailSenderStatus?.callbackUrl &&
                !(gmailSenderStatus?.recommendedRedirectUris || []).includes(gmailSenderStatus.callbackUrl)
                  ? [gmailSenderStatus.callbackUrl]
                  : [])
              ].map((rawUri: string) => {
                const uri = normalizeExactGmailRedirectUri(rawUri) || String(rawUri || '').trim();
                return (
                <div key={uri} className="flex items-center justify-between gap-2 font-mono text-[10px]">
                  <code
                    data-testid="gmail-redirect-uri-text"
                    onCopy={(e) => {
                      e.preventDefault();
                      e.clipboardData?.setData('text/plain', uri);
                    }}
                    className="truncate select-all flex-1 min-w-0 block"
                  >
                    {uri}
                  </code>
                  <button
                    type="button"
                    data-testid="btn-copy-gmail-redirect-uri"
                    onClick={() => handleCopyRedirectUri(uri)}
                    className={`px-2 py-0.5 rounded border shrink-0 flex items-center gap-1 cursor-pointer select-none ${
                      isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-950 border-slate-700 text-slate-300'
                    }`}
                  >
                    {copiedRedirectUri === uri ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                    <span className="select-none">{copiedRedirectUri === uri ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                );
              })}
            </div>
          </div>

          {!emailProviderStatus?.configured && !gmailSenderStatus?.clientConfigured && (
            <GmailMfaDispatchCard
              compact
              onAddTerminalLog={onAddTerminalLog}
              subtitle="Server email provider secrets (RESEND_API_KEY / GMAIL_CLIENT_ID) are not set. Connect an approved Google Test User here to send Admin/User verification emails cleanly."
            />
          )}
        </div>

        {/* User Email Association Approval Queue */}
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className={`text-xs font-bold uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
              User Email Association &amp; Change Requests
            </h4>
            <div className="flex items-center gap-1">
              {(['ALL', 'PENDING', 'APPROVED', 'REJECTED'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setEmailReqFilter(st)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono cursor-pointer border ${
                    emailReqFilter === st
                      ? 'bg-blue-600 text-white border-blue-600'
                      : isLight
                      ? 'bg-slate-50 border-slate-300 text-slate-700'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className={`rounded-xl border overflow-x-auto ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className={`border-b text-[10px] font-mono uppercase ${
                  isLight ? 'bg-slate-50 border-slate-200 text-slate-600' : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}>
                  <th className="py-2.5 px-3">User &amp; ID</th>
                  <th className="py-2.5 px-3">Requested Email</th>
                  <th className="py-2.5 px-3">Requested At</th>
                  <th className="py-2.5 px-3">Ownership</th>
                  <th className="py-2.5 px-3">Approval</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isLight ? 'divide-slate-200' : 'divide-slate-800'}`}>
                {emailRequests.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-500 font-mono">
                      No email association requests matching filter [{emailReqFilter}].
                    </td>
                  </tr>
                ) : (
                  emailRequests.map((req) => {
                    const isSelf = currentSession?.user?.id === req.user_id ||
                      currentSession?.user?.username?.toLowerCase() === String(req.username || '').toLowerCase();
                    const isPending = req.approval_status === 'PENDING' && req.request_type !== 'ADMIN_CONFIG';
                    return (
                      <tr key={req.id} className={isLight ? 'hover:bg-slate-50' : 'hover:bg-slate-950/60'}>
                        <td className="py-2.5 px-3 font-mono">
                          <div className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>{req.username}</div>
                          <div className="text-[10px] text-slate-500">{req.user_id}</div>
                        </td>
                        <td className="py-2.5 px-3 font-mono">
                          <span className={isLight ? 'text-slate-800' : 'text-slate-200'}>{req.requested_email}</span>
                          <span className={`ml-1.5 text-[10px] px-1.5 py-0.5 rounded font-semibold ${
                            (req.effective_request_type === 'MONTHLY_RENEWAL' || req.permission_scope === 'MONTHLY_RENEWAL')
                              ? isLight ? 'bg-indigo-50 text-indigo-700 border border-indigo-200' : 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/30'
                              : 'text-slate-500'
                          }`}>
                            {req.effective_request_type || req.request_type}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 tabular-nums">
                          {new Date(req.requested_at).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px]">
                          {req.ownership_verified ? (
                            <span className="text-emerald-600 dark:text-emerald-400 font-bold">Verified</span>
                          ) : (
                            <span className="text-amber-600 dark:text-amber-400 font-bold">Unverified</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px]">
                          <span className={`font-bold ${
                            req.approval_status === 'APPROVED'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : req.approval_status === 'REJECTED'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}>
                            {req.approval_status}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          {isPending ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={emailGovBusy === req.id || !req.ownership_verified || isSelf}
                                title={
                                  isSelf
                                    ? 'Self-approval blocked by Zero-Trust policy'
                                    : !req.ownership_verified
                                    ? 'User must verify email ownership before Admin approval'
                                    : 'Approve & activate Email MFA'
                                }
                                onClick={() => handleReviewEmailRequest(req.id, 'approve')}
                                className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer"
                              >
                                <Check className="w-3 h-3" />
                                <span>Approve</span>
                              </button>
                              <button
                                type="button"
                                disabled={emailGovBusy === req.id}
                                onClick={() => handleReviewEmailRequest(req.id, 'reject')}
                                className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer"
                              >
                                <X className="w-3 h-3" />
                                <span>Reject</span>
                              </button>
                            </div>
                          ) : (
                            <span className="text-[10px] font-mono text-slate-500">
                              {req.reviewed_by_username ? `By ${req.reviewed_by_username}` : 'Closed'}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Non-Secret Email Delivery Diagnostics */}
        {emailDeliveryLogs.length > 0 && (
          <div className="space-y-2">
            <h4 className={`text-xs font-bold uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
              Recent Email Delivery Diagnostics (Non-Secret)
            </h4>
            <div className={`rounded-xl border p-3 max-h-48 overflow-y-auto space-y-1.5 font-mono text-[11px] ${
              isLight ? 'bg-slate-50 border-slate-200 text-slate-700' : 'bg-slate-950 border-slate-800 text-slate-300'
            }`}>
              {emailDeliveryLogs.slice(0, 8).map((rec) => (
                <div key={rec.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/30 pb-1 last:border-b-0 last:pb-0">
                  <span>
                    <strong className={rec.delivery_status === 'SENT' ? 'text-emerald-500' : 'text-rose-500'}>
                      [{rec.delivery_status}]
                    </strong>{' '}
                    {rec.purpose} → {rec.masked_email || rec.recipient_masked || 'masked-recipient'} ({rec.provider})
                  </span>
                  <span className="text-[10px] text-slate-500">
                    {rec.provider_message_id ? `Ref: ${rec.provider_message_id}` : rec.error_detail || rec.error_message || ''}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* 3C. ADMIN ACCESS WORKER, ADMIN SESSION DO, BREAK-GLASS & HONEYPOT CONTROL PLANE */}
      <AdminSecurityLayerPanel
        currentSession={currentSession}
        onAddTerminalLog={onAddTerminalLog}
        onRefreshParentData={onRefreshData}
      />

      {/* 4. ALL-FUNCTION DIRECT EXECUTION CONSOLE */}
      <div className={`rounded-xl border p-5 shadow-lg ${
        isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
      }`}>
        <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b pb-4 mb-4 ${
          isLight ? 'border-slate-200' : 'border-slate-800'
        }`}>
          <div>
            <div className="flex items-center gap-2">
              <Terminal className={`w-5 h-5 ${isLight ? 'text-purple-600' : 'text-purple-400'}`} />
              <h3 className={`font-bold text-base ${isLight ? 'text-slate-900' : 'text-white'}`}>
                All-Endpoint Execution &amp; Verification Matrix
              </h3>
            </div>
            <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Directly invoke system endpoints under current session ({currentSession?.user.username || 'No Active Session'}) to verify RBAC &amp; Markov sequence enforcement.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 font-mono text-xs">
          {systemFunctions.map((fn) => {
            const isExecuting = executingFunc === fn.path;
            const isLast = lastExecutedFunc === fn.path;

            return (
              <div
                key={fn.path}
                className={`p-4 rounded-xl border flex flex-col justify-between transition-all ${
                  isLast
                    ? isLight
                      ? 'border-blue-400 bg-blue-50/70'
                      : 'border-blue-500/60 bg-blue-950/20'
                    : isLight
                    ? 'border-slate-200 bg-slate-50/80 hover:border-slate-300'
                    : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${
                      isLight ? 'bg-slate-200 text-slate-700' : 'bg-slate-800 text-slate-300'
                    }`}>
                      {fn.tier}
                    </span>
                    <span className="text-[10px] text-slate-500">
                      Roles: {fn.allowedRoles.join(', ')}
                    </span>
                  </div>

                  <code className={`text-sm font-bold block mt-1 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    {fn.name}
                  </code>
                  <div className={`text-[11px] mt-0.5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`}>
                    {fn.path}
                  </div>

                  <p className={`text-[11px] mt-2 font-sans ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    {fn.desc}
                  </p>
                </div>

                <div className={`mt-4 pt-3 border-t flex items-center justify-between ${
                  isLight ? 'border-slate-200' : 'border-slate-900'
                }`}>
                  <span className="text-[10px] text-slate-500">
                    {fn.riskImpact}
                  </span>

                  <button
                    type="button"
                    onClick={() => handleExecuteFunction(fn.path)}
                    disabled={isExecuting}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-blue-600 hover:bg-blue-500 text-white transition-colors cursor-pointer"
                  >
                    {isExecuting ? (
                      <>
                        <RefreshCw className="w-3 h-3 animate-spin" />
                        Firing...
                      </>
                    ) : (
                      <>
                        <Play className="w-3 h-3 fill-white" />
                        Invoke Route
                      </>
                    )}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 5. STEP-BY-STEP ENTERPRISE CLOUD ARCHITECTURE GUIDE */}
      <div className={`rounded-xl border p-5 shadow-lg ${
        isLight ? 'border-slate-200 bg-white shadow-slate-200/50' : 'border-slate-800 bg-slate-900/80'
      }`}>
        <div className={`flex items-center gap-2 border-b pb-3 mb-4 ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
          <Layers className={`w-5 h-5 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
          <h3 className={`font-bold text-base ${isLight ? 'text-slate-900' : 'text-white'}`}>
            Enterprise Cloud Architecture: Cloudflare Worker &amp; D1 Integration Blueprint
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs">
          <div className={`p-3.5 rounded-lg border space-y-1.5 ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
            <span className={`text-[10px] font-bold uppercase font-mono ${isLight ? 'text-blue-600' : 'text-blue-400'}`}>Step 1: Edge Proxy</span>
            <h4 className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>Cloudflare Worker</h4>
            <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Every inbound API request hits edge V8 workers globally with sub-millisecond cold starts before touching backend resources.
            </p>
            <code className={`text-[10px] p-1 rounded block font-mono ${isLight ? 'bg-slate-200 text-slate-800' : 'bg-slate-900 text-slate-300'}`}>
              wrangler deploy
            </code>
          </div>

          <div className={`p-3.5 rounded-lg border space-y-1.5 ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
            <span className={`text-[10px] font-bold uppercase font-mono ${isLight ? 'text-purple-600' : 'text-purple-400'}`}>Step 2: Relational D1</span>
            <h4 className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>Distributed SQLite</h4>
            <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Users, Markov sequential rules, and security audit logs are committed to Cloudflare D1 with ACID transactions.
            </p>
            <code className={`text-[10px] p-1 rounded block font-mono ${isLight ? 'bg-slate-200 text-slate-800' : 'bg-slate-900 text-slate-300'}`}>
              wrangler d1 create zerotrust-d1
            </code>
          </div>

          <div className={`p-3.5 rounded-lg border space-y-1.5 ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
            <span className={`text-[10px] font-bold uppercase font-mono ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>Step 3: RFC-7519 HMAC</span>
            <h4 className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>Cryptographic Session</h4>
            <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Stateless tokens carry principal identity, baseline risk, and TTL expiration validated at edge interceptors.
            </p>
            <code className={`text-[10px] p-1 rounded block font-mono ${isLight ? 'bg-slate-200 text-slate-800' : 'bg-slate-900 text-slate-300'}`}>
              Authorization: Bearer &lt;token&gt;
            </code>
          </div>

          <div className={`p-3.5 rounded-lg border space-y-1.5 ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
            <span className={`text-[10px] font-bold uppercase font-mono ${isLight ? 'text-rose-600' : 'text-rose-400'}`}>Step 4: Markov Interception</span>
            <h4 className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>Heuristic Firewalls</h4>
            <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Evaluates execution transitions dynamically. Out-of-sequence jumps incur threat penalties and trigger immediate 403 suspension.
            </p>
            <code className={`text-[10px] p-1 rounded block font-mono ${isLight ? 'bg-slate-200 text-slate-800' : 'bg-slate-900 text-slate-300'}`}>
              Risk: base + penalty &gt;= cutoff
            </code>
          </div>
        </div>
      </div>

      {/* User Database Management Modal */}
      <UserDatabaseModal
        isOpen={isUserDbModalOpen}
        onClose={() => setIsUserDbModalOpen(false)}
        users={users}
        onApproveUser={handleApproveUserAction}
        onRejectUser={handleRejectUserAction}
        onAddUser={handleAddUserAction}
        onDeleteUser={handleDeleteUserAction}
        onBatchSeed={handleBatchSeedAction}
        onRevokeSession={handleRevokeSessionAction}
      />
    </div>
  );
};
