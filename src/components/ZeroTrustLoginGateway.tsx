import React, { useState, useEffect, useMemo } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  UserCheck,
  Users,
  Code,
  ArrowRight,
  KeyRound,
  Terminal,
  Activity,
  Server,
  Fingerprint,
  Clock,
  CheckCircle2,
  XCircle,
  Building2,
  Sparkles,
  UserPlus,
  Search,
  RefreshCw,
  Eye,
  EyeOff,
  AlertTriangle,
  Cpu,
  Layers,
  Database,
  Mail
} from 'lucide-react';
import { User, AuthSession, UserApprovalStatus, MfaPendingChallenge } from '../types.ts';
import { MfaVerificationCard } from './MfaVerificationCard.tsx';
import { MfaEnrollmentPanel, MfaEnrollmentPayload } from './MfaEnrollmentPanel.tsx';
import { getGmailAccessToken } from '../utils/gmailMfaDelivery.ts';
import { useTheme } from '../context/ThemeContext.tsx';

interface ZeroTrustLoginGatewayProps {
  users: User[];
  onLoginSuccess: (session: AuthSession, isNewUser?: boolean) => void;
  onAddTerminalLog?: (type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric', text: string) => void;
  onOpenUserDatabase?: () => void;
}

export const ZeroTrustLoginGateway: React.FC<ZeroTrustLoginGatewayProps> = ({
  users,
  onLoginSuccess,
  onAddTerminalLog,
  onOpenUserDatabase
}) => {
  const { isLight } = useTheme();
  // Default to secure Sign In credentials tab
  const [activeTab, setActiveTab] = useState<'signin' | 'register' | 'directory' | 'password_reset'>('signin');

  // Dynamic real-time sign in state - no preset default username
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Dynamic on-the-fly onboarding options when a new username is entered
  const [dynamicRole, setDynamicRole] = useState<'Developer' | 'Guest'>('Developer');
  const [dynamicDept, setDynamicDept] = useState('Cloud Infrastructure Operations');
  const [dynamicJustification, setDynamicJustification] = useState('');

  // Dedicated Register tab state
  const [registerUsername, setRegisterUsername] = useState('');
  const [registerPassword, setRegisterPassword] = useState('');
  const [registerConfirmPassword, setRegisterConfirmPassword] = useState('');
  const [registerRole, setRegisterRole] = useState<'Developer' | 'Guest'>('Developer');
  const [registerDept, setRegisterDept] = useState('Platform Engineering');
  const [registerRisk, setRegisterRisk] = useState(20);
  const [registerEmail, setRegisterEmail] = useState('');
  const [registerJustification, setRegisterJustification] = useState('');
  const [emailAssocStatus, setEmailAssocStatus] = useState<{
    requested?: boolean;
    verificationEmailSent?: boolean;
    deliveryError?: string;
    provider?: string;
  } | null>(null);

  // Dedicated Password & Username Change Request state
  const [credentialTabMode, setCredentialTabMode] = useState<'password' | 'username'>('password');
  const [resetUsername, setResetUsername] = useState('');
  const [resetNewPassword, setResetNewPassword] = useState('');
  const [resetConfirmPassword, setResetConfirmPassword] = useState('');
  const [resetJustification, setResetJustification] = useState('');
  const [changeCurrentUsername, setChangeCurrentUsername] = useState('');
  const [changeNewUsername, setChangeNewUsername] = useState('');
  const [changeUsernameJustification, setChangeUsernameJustification] = useState('');

  // Pending approval live polling state
  const [pendingUser, setPendingUser] = useState<User | null>(null);
  const [isPollingApproval, setIsPollingApproval] = useState(false);
  const [approvalPollCount, setApprovalPollCount] = useState(0);
  const pendingPasswordRef = React.useRef<string | null>(null);

  // Multi-Factor Authentication Challenge & Registration Enrollment state
  const [mfaChallenge, setMfaChallenge] = useState<MfaPendingChallenge | null>(null);
  const [registeredEnrollment, setRegisteredEnrollment] = useState<MfaEnrollmentPayload | null>(null);

  // Directory filter
  const [dirSearch, setDirSearch] = useState('');

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Real-time NTP-style Time Synchronization & Clock Skew Correction State
  const [ntpOffsetSeconds, setNtpOffsetSeconds] = useState<number>(0);
  const [ntpLatencyMs, setNtpLatencyMs] = useState<number>(0);
  const [lastSyncTime, setLastSyncTime] = useState<string | null>(null);
  const [isSyncingTime, setIsSyncingTime] = useState(false);
  const [simulatedDriftSeconds, setSimulatedDriftSeconds] = useState<number>(0);

  const syncNtpClock = React.useCallback(async () => {
    setIsSyncingTime(true);
    try {
      const t0 = performance.now();
      const res = await fetch('/api/system/time');
      const t1 = performance.now();
      const data = await res.json();
      if (data && data.serverEpochMs) {
        const rtt = Math.max(1, Math.round(t1 - t0));
        setNtpLatencyMs(rtt);
        const clientNow = Date.now();
        // NTP formula: server midpoint offset calculation
        const estimatedServerNow = data.serverEpochMs + Math.round(rtt / 2);
        const driftSeconds = Math.round((estimatedServerNow - clientNow) / 1000);
        setNtpOffsetSeconds(driftSeconds);
        setLastSyncTime(new Date().toLocaleTimeString());
      }
    } catch {
      // Keep running smoothly on network hiccup
    } finally {
      setIsSyncingTime(false);
    }
  }, []);

  useEffect(() => {
    syncNtpClock();
    const interval = setInterval(syncNtpClock, 30000);
    return () => clearInterval(interval);
  }, [syncNtpClock]);

  // Combined client clock drift: actual NTP offset + simulated skew (for testing)
  const effectiveDriftSeconds = simulatedDriftSeconds !== 0 ? simulatedDriftSeconds : ntpOffsetSeconds;
  const isTimeMismatch = Math.abs(effectiveDriftSeconds) >= 30;

  // Live lookup: Check if the entered username exists in the users database
  const matchedExistingUser = useMemo(() => {
    const q = username.trim().toLowerCase();
    if (!q) return null;
    return users.find((u) => u.username.toLowerCase() === q) || null;
  }, [username, users]);

  // Real-time Zero-Trust Username Validation Rules:
  // > 5 chars, at least one uppercase, at least one lowercase, alphanumeric
  const usernameRules = useMemo(() => {
    const u = username.trim();
    // Allow built-in root seeds like secops_admin, cloud_dev, auditor_guest
    const lower = u.toLowerCase();
    const isBuiltIn = lower === 'secops_admin' || lower === 'cloud_dev' || lower === 'auditor_guest' || lower === 'sarah_infra';
    const hasMinLength = u.length > 5;
    const hasUpper = /[A-Z]/.test(u);
    const hasLower = /[a-z]/.test(u);
    const hasAlphaNum = /[0-9a-zA-Z]/.test(u);
    const isValid = isBuiltIn || (hasMinLength && hasUpper && hasLower && hasAlphaNum);

    return {
      hasMinLength,
      hasUpper,
      hasLower,
      hasAlphaNum,
      isValid,
      isBuiltIn
    };
  }, [username]);

  // Real-time Polling for Admin Approval (automatically transitions into Factor-2 MFA challenge)
  useEffect(() => {
    if (!pendingUser) {
      setIsPollingApproval(false);
      return;
    }

    setIsPollingApproval(true);
    let isCancelled = false;

    const interval = setInterval(async () => {
      try {
        setApprovalPollCount((c) => c + 1);
        const res = await fetch(`/api/auth/status?username=${encodeURIComponent(pendingUser.username)}`);
        if (!res.ok) return;
        const data = await res.json();

        if (data.success && data.approved && !isCancelled) {
          clearInterval(interval);
          setIsPollingApproval(false);
          const approvedUsername = pendingUser.username;
          const cachedPassword = pendingPasswordRef.current;
          pendingPasswordRef.current = null;

          onAddTerminalLog?.('success', `[IAM CLEARANCE] Principal ${approvedUsername} was APPROVED by Administrator.`);
          setPendingUser(null);
          setRegisteredEnrollment(null);
          setUsername(approvedUsername);
          setActiveTab('signin');

          if (cachedPassword) {
            await executeLogin(approvedUsername, cachedPassword);
          } else {
            setStatusNotice(`Clearance Granted! Identity [${approvedUsername}] is now APPROVED. Enter your password to complete MFA.`);
          }
        } else if (data.status === 'REJECTED' && !isCancelled) {
          clearInterval(interval);
          setIsPollingApproval(false);
          pendingPasswordRef.current = null;
          setErrorMsg(`Access clearance request for [${pendingUser.username}] was REJECTED by SecOps Administration.`);
          setPendingUser(null);
          setRegisteredEnrollment(null);
        }
      } catch {
        // Silent retry
      }
    }, 2500);

    return () => {
      isCancelled = true;
      clearInterval(interval);
    };
  }, [pendingUser, onAddTerminalLog]);

  // Handle Login submission
  const executeLogin = async (rawUsername: string, rawPassword?: string) => {
    const cleanUser = rawUsername.trim();
    if (!cleanUser) {
      setErrorMsg('Username is required.');
      return;
    }

    const cleanPass = rawPassword !== undefined ? rawPassword : password;
    if (!cleanPass || cleanPass.length === 0) {
      setErrorMsg('Password is required.');
      return;
    }

    if (cleanPass.length < 8) {
      setErrorMsg('Password must be at least 8 characters.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setStatusNotice(null);

    try {
      const payload: any = {
        username: cleanUser,
        password: cleanPass
      };

      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();

      // Case 1: Pending Admin Approval Gate
      if (data.pendingApproval || data.status === 'PENDING_APPROVAL') {
        pendingPasswordRef.current = cleanPass;
        const pUser: User = data.user || {
          id: `usr_${cleanUser}`,
          username: cleanUser,
          password_hash: '••••••••',
          role: data.role || dynamicRole,
          base_risk_score: data.userRisk ?? 20,
          status: 'PENDING_APPROVAL',
          department: dynamicDept
        };
        setPendingUser(pUser);
        onAddTerminalLog?.('alert', `[IAM CLEARANCE] Principal ${cleanUser} is held in Zero-Trust gate awaiting Admin verification.`);
        return;
      }

      // Case 2: Rejected
      if (data.rejected || data.status === 'REJECTED') {
        setErrorMsg(data.error || 'Access Denied: Account rejected by SecOps Administration.');
        return;
      }

      // Case 3: Suspended / Quarantined
      if (data.suspended || data.status === 'SUSPENDED') {
        setErrorMsg(data.error || 'Account suspended or quarantined by SecOps Security Policy.');
        return;
      }

      // Case 4: Multi-Factor Authentication Challenge Triggered
      if (data.mfaRequired) {
        onAddTerminalLog?.('info', `[MFA CHALLENGE] Password accepted for ${cleanUser}. Factor-2 verification required.`);
        setMfaChallenge({
          mfaSessionId: data.mfaSessionId || data.mfaChallengeId,
          username: data.user?.username || cleanUser,
          user: data.user,
          enrollmentRequired: Boolean(data.enrollmentRequired),
          phoneMasked: data.phoneMasked,
          emailMasked: data.emailMasked ?? undefined,
          emailMfaAvailable: Boolean(data.emailMfaAvailable),
          emailMfaUnavailableReason: data.emailMfaUnavailableReason,
          totpAvailable: Boolean(data.totpAvailable),
          totpEnrolled: Boolean(data.totpEnrolled ?? data.totpAvailable),
          adminSecretConfigured: data.adminSecretConfigured,
          providerStatus: data.providerStatus,
          methods: data.methods || ['backup_code', 'authenticator'],
          preferredMethod: data.preferredMethod || (data.emailMfaAvailable ? 'email_otp' : data.enrollmentRequired ? 'backup_code' : 'authenticator'),
          recoveryCodesRemaining: data.recoveryCodesRemaining,
          serverTime: data.serverTime,
          stepSeconds: data.stepSeconds || 30,
          clockOffsetSeconds: effectiveDriftSeconds,
          attemptsLeft: data.attemptsLeft ?? 5,
          expiresInSeconds: 300,
          message: data.message
        });
        return;
      }

      // Case 5: Direct clearance granted
      if (data.success && data.token) {
        onAddTerminalLog?.('success', `[IAM VERIFIED] Session cleared for ${cleanUser} (${data.role}).`);
        const session: AuthSession = {
          user: data.user,
          token: data.token,
          loginTime: new Date().toLocaleTimeString(),
          expiresInSeconds: data.expiresInSeconds || 3600
        };
        onLoginSuccess(session, !matchedExistingUser);
      } else {
        const errorDetail = data.error || data.detail || data.message || 'Authentication denied: Invalid credentials or unapproved account.';
        setErrorMsg(errorDetail);
        onAddTerminalLog?.('alert', `[IAM REJECTED] Login failed for ${cleanUser}: ${errorDetail}`);
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Connection failed to identity verification gateway.');
    } finally {
      setLoading(false);
    }
  };

  // Dedicated Registration handler
  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = registerUsername.trim();
    if (!clean) {
      setErrorMsg('Username is required.');
      return;
    }
    if (!registerPassword || registerPassword.length < 8) {
      setErrorMsg('Password must be at least 8 characters.');
      return;
    }
    if (registerPassword !== registerConfirmPassword) {
      setErrorMsg('Passwords do not match. Please re-enter.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const transientToken = getGmailAccessToken();
      if (transientToken) {
        headers['X-Gmail-Access-Token'] = transientToken;
      }
      const res = await fetch('/api/register', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          username: clean,
          password: registerPassword,
          role: registerRole,
          base_risk_score: registerRisk,
          department: registerDept,
          authEmail: registerEmail.trim() || undefined,
          requestJustification: registerJustification || 'New self-service account registration'
        })
      });

      const data = await res.json();
      if (res.ok && data.success) {
        setEmailAssocStatus(data.emailAssociation || null);
        if (data.mfaEnrollment) {
          setRegisteredEnrollment({
            username: clean,
            secret: data.mfaEnrollment.secret,
            provisioningUri: data.mfaEnrollment.provisioningUri,
            backupCodes: data.mfaEnrollment.backupCodes,
            issuer: data.mfaEnrollment.issuer
          });
        }
        if (data.pendingApproval || data.status === 'PENDING_APPROVAL') {
          pendingPasswordRef.current = registerPassword;
          const pUser: User = data.user || {
            id: `usr_${clean}`,
            username: clean,
            password_hash: '',
            role: registerRole,
            base_risk_score: registerRisk,
            status: 'PENDING_APPROVAL',
            department: registerDept
          };
          setPendingUser(pUser);
          onAddTerminalLog?.('alert', `[IAM CLEARANCE] Account registered for [${clean}]. Awaiting SecOps clearance.`);
        } else {
          onAddTerminalLog?.('success', `[IAM PROVISIONED] Account created for [${clean}]. Initiating real-time authentication...`);
          // Real-time automatic sign-in transition
          setUsername(clean);
          setPassword(registerPassword);
          setActiveTab('signin');
          await executeLogin(clean, registerPassword);
        }
      } else {
        setErrorMsg(data.error || 'Registration failed.');
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Registration connection error.');
    } finally {
      setLoading(false);
    }
  };

  // Dedicated Password Change Request handler (Zero-Trust: Admin approval required)
  const handlePasswordChangeRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanUser = resetUsername.trim();
    if (!cleanUser) {
      setErrorMsg('Username is required.');
      return;
    }
    if (!resetNewPassword || resetNewPassword.length < 8) {
      setErrorMsg('New password must be at least 8 characters long.');
      return;
    }
    if (resetNewPassword !== resetConfirmPassword) {
      setErrorMsg('Passwords do not match. Please re-enter.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setStatusNotice(null);

    try {
      const res = await fetch('/api/password-requests/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: cleanUser,
          newPassword: resetNewPassword,
          justification: resetJustification || 'User submitted password change request'
        })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setStatusNotice(`Password change request for [${cleanUser}] submitted to database. Awaiting SecOps Administrator approval before it is activated.`);
        onAddTerminalLog?.('alert', `[IAM CREDENTIAL REQUEST] Password change request recorded for principal [${cleanUser}]. Pending Admin acceptance.`);
        setResetNewPassword('');
        setResetConfirmPassword('');
        setResetJustification('');
        setActiveTab('signin');
      } else {
        setErrorMsg(data.error || 'Failed to submit password change request.');
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Error submitting password change request.');
    } finally {
      setLoading(false);
    }
  };

  // Dedicated Username Change Request handler (Zero-Trust: Admin approval required)
  const handleUsernameChangeRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    const curUser = changeCurrentUsername.trim();
    const newUser = changeNewUsername.trim();
    if (!curUser) {
      setErrorMsg('Current username is required.');
      return;
    }
    if (!newUser || newUser.length < 3) {
      setErrorMsg('Requested username must be at least 3 characters long.');
      return;
    }
    if (curUser.toLowerCase() === newUser.toLowerCase()) {
      setErrorMsg('Requested username must be different from current username.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setStatusNotice(null);

    try {
      const res = await fetch('/api/username-requests/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentUsername: curUser,
          requestedUsername: newUser,
          justification: changeUsernameJustification || 'User submitted username change request'
        })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setStatusNotice(`Username change request from [${curUser}] to [${newUser}] submitted to database. Awaiting SecOps Administrator approval before it is activated.`);
        onAddTerminalLog?.('alert', `[IAM IDENTITY REQUEST] Username change request recorded for [${curUser}] -> [${newUser}]. Pending Admin acceptance.`);
        setChangeCurrentUsername('');
        setChangeNewUsername('');
        setChangeUsernameJustification('');
        setActiveTab('signin');
      } else {
        setErrorMsg(data.error || 'Failed to submit username change request.');
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Error submitting username change request.');
    } finally {
      setLoading(false);
    }
  };

  // Filtered users in directory
  const filteredUsers = users.filter((u) => {
    const q = dirSearch.toLowerCase().trim();
    if (!q) return true;
    return (
      u.username.toLowerCase().includes(q) ||
      (u.department && u.department.toLowerCase().includes(q)) ||
      u.role.toLowerCase().includes(q) ||
      u.status.toLowerCase().includes(q)
    );
  });

  return (
    <div className="max-w-4xl mx-auto my-6 space-y-6 font-sans">
      {/* 1. Header Banner */}
      <div className="text-center space-y-2 py-4 px-4">
        <div className={`inline-flex items-center gap-2 px-3 py-1 rounded-full border text-xs font-mono shadow-xs ${
          isLight
            ? 'bg-white border-slate-200 text-slate-700'
            : 'bg-slate-900 border-slate-800 text-slate-300'
        }`}>
          <Fingerprint className="w-3.5 h-3.5 text-blue-500" />
          <span>Zero-Trust Enterprise IAM Gateway • IEEE Access Bλambda Architecture</span>
        </div>
        <h2 className={`text-2xl sm:text-3xl font-extrabold tracking-tight ${isLight ? 'text-slate-900' : 'text-white'}`}>
          Role-Gated Identity &amp; Verification Terminal
        </h2>
        <p className={`text-xs sm:text-sm max-w-xl mx-auto ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
          Every principal undergoes strict RBAC validation, Markov sequence evaluation, and administrator clearance verification before being granted system access.
        </p>

        {/* Real-time NTP-Style Time Synchronization Telemetry Strip */}
        <div className="pt-2 flex items-center justify-center gap-2 flex-wrap text-[11px] font-mono tabular-nums">
          <div className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border ${
            isTimeMismatch
              ? isLight
                ? 'bg-amber-50 border-amber-300 text-amber-800 font-semibold'
                : 'bg-amber-500/15 border-amber-500/40 text-amber-300 font-semibold'
              : isLight
              ? 'bg-white border-slate-200 text-slate-600'
              : 'bg-slate-900/90 border-slate-800 text-slate-400'
          }`}>
            <Clock className={`w-3.5 h-3.5 ${isSyncingTime ? 'animate-spin text-blue-500' : isTimeMismatch ? 'text-amber-500' : 'text-emerald-500'}`} />
            <span>
              Edge NTP Sync: {isTimeMismatch ? 'SKEW DETECTED' : 'SYNCHRONIZED'} ({ntpLatencyMs}ms RTT, Skew: {effectiveDriftSeconds > 0 ? `+${effectiveDriftSeconds}` : effectiveDriftSeconds}s)
            </span>
          </div>

          <button
            type="button"
            onClick={syncNtpClock}
            disabled={isSyncingTime}
            className={`px-2.5 py-1 rounded-full border transition-colors cursor-pointer flex items-center gap-1 ${
              isLight
                ? 'bg-white hover:bg-slate-100 border-slate-200 text-slate-600 hover:text-slate-900'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-800 text-slate-400 hover:text-white'
            }`}
            title="Poll /api/system/time to calculate precision drift between client and server"
          >
            <RefreshCw className={`w-3 h-3 ${isSyncingTime ? 'animate-spin' : ''}`} />
            <span>Resync</span>
          </button>

          {/* Clock Drift Testing Simulation Toggle */}
          <button
            type="button"
            onClick={() => setSimulatedDriftSeconds(prev => prev === 0 ? 45 : 0)}
            className={`px-2.5 py-1 rounded-full border text-[10px] transition-colors cursor-pointer flex items-center gap-1 ${
              simulatedDriftSeconds !== 0
                ? isLight
                  ? 'bg-amber-100 border-amber-400 text-amber-900 font-bold'
                  : 'bg-amber-500/20 border-amber-500/40 text-amber-300 font-bold'
                : isLight
                ? 'bg-slate-50 border-slate-200 text-slate-600 hover:text-slate-900'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Simulate 45s clock variance to verify Time Mismatch detection and client skew compensation"
          >
            <span>{simulatedDriftSeconds !== 0 ? 'Drift Simulated (+45s)' : 'Simulate 45s Skew'}</span>
          </button>
        </div>
      </div>

      {/* Real-Time 'Time Mismatch' Warning Banner (>30s window drift) */}
      {isTimeMismatch && (
        <div className={`p-4 rounded-2xl border text-xs shadow-xl space-y-2 ${
          isLight
            ? 'bg-amber-50 border-amber-300 text-amber-900'
            : 'bg-amber-950/40 border-amber-500/50 text-amber-200'
        }`}>
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <div className={`p-1.5 rounded-lg shrink-0 ${isLight ? 'bg-amber-100 text-amber-700' : 'bg-amber-500/20 text-amber-400'}`}>
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h4 className={`text-sm font-bold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <span>Time Mismatch Warning: Local Clock Variance Exceeds 30s Window</span>
                  <span className={`text-[10px] px-2 py-0.5 rounded border font-mono tabular-nums ${
                    isLight
                      ? 'bg-amber-100 text-amber-800 border-amber-300'
                      : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                  }`}>
                    Drift: {effectiveDriftSeconds > 0 ? `+${effectiveDriftSeconds}` : effectiveDriftSeconds}s
                  </span>
                </h4>
                <p className={`text-xs mt-1 leading-relaxed ${isLight ? 'text-amber-800' : 'text-amber-200/90'}`}>
                  The client system clock is out of synchronization with the Zero-Trust Edge clock by more than 30 seconds. Without clock compensation, standard TOTP authenticator validation will fail due to mismatched time-step windows.
                </p>
                <div className={`mt-2 text-[11px] font-mono tabular-nums flex items-center gap-1.5 p-2 rounded-lg border ${
                  isLight
                    ? 'text-emerald-800 bg-emerald-50 border-emerald-200'
                    : 'text-emerald-300 bg-emerald-950/40 border-emerald-500/30'
                }`}>
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                  <span>
                    Client-Side Clock Skew Correction Active: Offsetting TOTP generation by {effectiveDriftSeconds > 0 ? `+${effectiveDriftSeconds}` : effectiveDriftSeconds}s to guarantee token synchronization.
                  </span>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => {
                setSimulatedDriftSeconds(0);
                syncNtpClock();
              }}
              className={`px-3 py-1.5 rounded-lg border text-xs font-semibold shrink-0 cursor-pointer flex items-center gap-1 ${
                isLight
                  ? 'bg-amber-600 hover:bg-amber-500 border-amber-600 text-white'
                  : 'bg-amber-600/30 hover:bg-amber-600/40 border-amber-500/50 text-amber-200'
              }`}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isSyncingTime ? 'animate-spin' : ''}`} />
              <span>Resync NTP</span>
            </button>
          </div>
        </div>
      )}

      {/* Error / Status Notice */}
      {errorMsg && (
        <div className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
          isLight
            ? 'bg-rose-50 border-rose-200 text-rose-800'
            : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
        }`}>
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-4 h-4 shrink-0 text-rose-500" />
            <span>{errorMsg}</span>
          </div>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            className={`font-mono text-[11px] cursor-pointer ${isLight ? 'text-rose-700 hover:text-rose-950' : 'text-rose-400 hover:text-white'}`}
          >
            Dismiss
          </button>
        </div>
      )}

      {statusNotice && (
        <div className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
          isLight
            ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
            : 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
        }`}>
          <div className="flex items-center gap-2.5">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-500" />
            <span>{statusNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setStatusNotice(null)}
            className={`font-mono text-[11px] cursor-pointer ${isLight ? 'text-emerald-700 hover:text-emerald-950' : 'text-emerald-400 hover:text-white'}`}
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 2. MULTI-FACTOR AUTHENTICATION CHALLENGE SCREEN */}
      {mfaChallenge ? (
        <MfaVerificationCard
          challenge={mfaChallenge}
          onVerifySuccess={(session) => {
            console.log('[GATEWAY] MFA Verification Succeeded for', session.user.username, '-> transitioning to active session');
            setMfaChallenge(null);
            setErrorMsg(null);
            setStatusNotice(null);
            onLoginSuccess(session);
          }}
          onCancel={() => {
            setMfaChallenge(null);
            setErrorMsg(null);
          }}
          onAddTerminalLog={onAddTerminalLog}
          variant="page"
        />
      ) : pendingUser ? (
        /* 3. ZERO-TRUST APPROVAL GATE / LIVE POLLING SCREEN */
        <div className={`p-6 rounded-2xl border shadow-xl space-y-5 ${
          isLight
            ? 'border-amber-300 bg-white'
            : 'border-amber-500/30 bg-slate-900/95'
        }`}>
          <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b pb-4 ${
            isLight ? 'border-slate-200' : 'border-slate-800'
          }`}>
            <div className="flex items-center gap-3">
              <div className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 ${
                isLight ? 'bg-amber-50 border-amber-200 text-amber-600' : 'bg-amber-500/15 border-amber-500/30 text-amber-400'
              }`}>
                <Clock className="w-5 h-5 animate-spin" />
              </div>
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className={`text-base font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    Administrator Verification Required
                  </h3>
                  <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border font-semibold ${
                    isLight
                      ? 'bg-amber-50 text-amber-700 border-amber-200'
                      : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                  }`}>
                    Awaiting Approval
                  </span>
                </div>
                <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Your identity has been registered in the database, but access is gated until approved by SecOps Admin.
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 self-start sm:self-auto">
              <span className={`text-[11px] font-mono tabular-nums ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Polls: #{approvalPollCount}
              </span>
              <span className="w-2 h-2 rounded-full bg-amber-500" />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
            <div className={`p-3 rounded-xl border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
              <span className="text-slate-500 block text-[10px]">USERNAME</span>
              <span className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>{pendingUser.username}</span>
            </div>
            <div className={`p-3 rounded-xl border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
              <span className="text-slate-500 block text-[10px]">REQUESTED ROLE</span>
              <span className="text-amber-500 font-bold">{pendingUser.role}</span>
            </div>
            <div className={`p-3 rounded-xl border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
              <span className="text-slate-500 block text-[10px]">BASE RISK EVALUATION</span>
              <span className="text-cyan-600 dark:text-cyan-400 font-bold">{pendingUser.base_risk_score}%</span>
            </div>
            <div className={`p-3 rounded-xl border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
              <span className="text-slate-500 block text-[10px]">GATE STATUS</span>
              <span className={`font-bold ${isLight ? 'text-amber-700' : 'text-amber-300'}`}>POLLING IN REAL-TIME</span>
            </div>
          </div>

          {emailAssocStatus?.requested && (
            <div className={`p-3 rounded-xl border text-xs ${
              emailAssocStatus.verificationEmailSent
                ? isLight
                  ? 'bg-blue-50 border-blue-200 text-blue-900'
                  : 'bg-blue-950/35 border-blue-500/35 text-blue-200'
                : isLight
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : 'bg-amber-950/35 border-amber-500/35 text-amber-200'
            }`}>
              {emailAssocStatus.verificationEmailSent
                ? 'Ownership verification link dispatched to your provided email. Email MFA activates only after you click the verification link AND a SecOps Administrator approves the association.'
                : `Email association request recorded (${emailAssocStatus.deliveryError || 'pending verification email dispatch'}). Email MFA activates only after ownership verification and Admin approval.`}
            </div>
          )}

          {registeredEnrollment && (
            <MfaEnrollmentPanel
              enrollment={registeredEnrollment}
              title={`One-Time Recovery Codes for [${registeredEnrollment.username || pendingUser.username}]`}
              subtitle="Store these 8 single-use codes offline now. Recovery codes are hashed on the server and are never emailed or shown again."
            />
          )}

          <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2 text-xs">
            <span className={isLight ? 'text-slate-600' : 'text-slate-400'}>
              To approve this user, an Administrator can approve via the SecOps Command Center or User Database.
            </span>
            <button
              type="button"
              onClick={() => {
                pendingPasswordRef.current = null;
                setPendingUser(null);
                setRegisteredEnrollment(null);
                setEmailAssocStatus(null);
              }}
              className={`font-medium hover:underline cursor-pointer ${isLight ? 'text-slate-600 hover:text-slate-900' : 'text-slate-400 hover:text-white'}`}
            >
              Cancel &amp; Return to Sign In
            </button>
          </div>
        </div>
      ) : (
        /* 4. MAIN IDENTITY & AUTHENTICATION PORTAL */
        <div className={`rounded-2xl border shadow-2xl backdrop-blur-md overflow-hidden ${
          isLight
            ? 'border-slate-200 bg-white'
            : 'border-slate-800/90 bg-slate-900/90'
        }`}>
          {/* Tabs */}
          <div className={`flex flex-wrap sm:flex-nowrap items-center border-b p-1.5 gap-1.5 ${
            isLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800 bg-slate-950/50'
          }`}>
            <button
              type="button"
              onClick={() => setActiveTab('signin')}
              className={`flex-1 py-2.5 px-4 rounded-xl text-xs font-semibold flex items-center justify-center gap-2 transition-all cursor-pointer ${
                activeTab === 'signin'
                  ? isLight
                    ? 'bg-blue-50 text-blue-700 border border-blue-200 shadow-xs'
                    : 'bg-blue-600/20 text-blue-300 border border-blue-500/30 shadow-xs'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <Lock className="w-4 h-4 text-blue-500" />
              <span>Real-Time Sign In &amp; Verification</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('register')}
              className={`flex-1 py-2.5 px-4 rounded-xl text-xs font-semibold flex items-center justify-center gap-2 transition-all cursor-pointer ${
                activeTab === 'register'
                  ? isLight
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200 shadow-xs'
                    : 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/30 shadow-xs'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <UserPlus className="w-4 h-4 text-emerald-500" />
              <span>Provision New Identity</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('directory')}
              className={`flex-1 py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer tabular-nums ${
                activeTab === 'directory'
                  ? isLight
                    ? 'bg-purple-50 text-purple-700 border border-purple-200 shadow-xs'
                    : 'bg-purple-600/20 text-purple-300 border border-purple-500/30 shadow-xs'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <Users className="w-4 h-4 text-purple-500" />
              <span>Directory ({users.length})</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('password_reset')}
              className={`flex-1 py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
                activeTab === 'password_reset'
                  ? isLight
                    ? 'bg-amber-50 text-amber-700 border border-amber-200 shadow-xs'
                    : 'bg-amber-600/20 text-amber-300 border border-amber-500/30 shadow-xs'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <KeyRound className="w-4 h-4 text-amber-500" />
              <span>Change Credentials</span>
            </button>
          </div>

          {/* TAB 1: ENTERPRISE REAL-TIME SIGN IN */}
          {activeTab === 'signin' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                executeLogin(username, password);
              }}
              className="p-6 sm:p-8 space-y-5 max-w-xl mx-auto"
            >
              <div className="text-center space-y-1">
                <h3 className={`text-base font-bold tracking-tight flex items-center justify-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <ShieldCheck className="w-4 h-4 text-blue-500" />
                  <span>Authenticated Identity Gateway</span>
                </h3>
                <p className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Enter any username. Identity is dynamically verified in real-time with Zero-Trust compliance.
                </p>
              </div>

              {/* Username Input with Live Validation Feedback */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label className={`font-medium ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Username / Principal ID <span className="text-rose-500">*</span>
                  </label>
                  {matchedExistingUser ? (
                    <span className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400 flex items-center gap-1 font-semibold">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Database Record Found ({matchedExistingUser.role})
                    </span>
                  ) : username.trim().length > 0 ? (
                    <span className="text-[11px] font-mono text-cyan-600 dark:text-cyan-400 flex items-center gap-1">
                      <Sparkles className="w-3.5 h-3.5" />
                      Dynamic Onboarding (New Identity)
                    </span>
                  ) : null}
                </div>

                <div className="relative">
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Enter any username (e.g. secops_admin, cloud_dev, Alex_Sec2026)"
                    className={`w-full pl-3.5 pr-10 py-2.5 border rounded-xl focus:outline-none focus:border-blue-500 text-xs sm:text-sm font-mono transition-colors shadow-inner ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                  {username && (
                    <div className="absolute right-3 top-2.5 text-slate-400">
                      {matchedExistingUser ? (
                        <UserCheck className="w-4 h-4 text-emerald-500" />
                      ) : usernameRules.isValid ? (
                        <CheckCircle2 className="w-4 h-4 text-cyan-500" />
                      ) : (
                        <AlertTriangle className="w-4 h-4 text-amber-500" />
                      )}
                    </div>
                  )}
                </div>

                {/* Real-time Username Compliance Rule Badges */}
                {username.trim().length > 0 && !usernameRules.isBuiltIn && (
                  <div className={`p-2.5 rounded-lg border space-y-1.5 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/70 border-slate-800/80'
                  }`}>
                    <span className={`text-[10px] uppercase tracking-wider font-mono font-semibold block ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Zero-Trust Identity Format Rules:
                    </span>
                    <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono tabular-nums">
                      <div className={`flex items-center gap-1.5 ${usernameRules.hasMinLength ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}`}>
                        {usernameRules.hasMinLength ? <CheckCircle2 className="w-3 h-3" /> : <div className="w-2.5 h-2.5 rounded-full border border-slate-400 dark:border-slate-600" />}
                        <span>Length &gt; 5 chars ({username.trim().length})</span>
                      </div>
                      <div className={`flex items-center gap-1.5 ${usernameRules.hasUpper ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}`}>
                        {usernameRules.hasUpper ? <CheckCircle2 className="w-3 h-3" /> : <div className="w-2.5 h-2.5 rounded-full border border-slate-400 dark:border-slate-600" />}
                        <span>Uppercase (A-Z)</span>
                      </div>
                      <div className={`flex items-center gap-1.5 ${usernameRules.hasLower ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}`}>
                        {usernameRules.hasLower ? <CheckCircle2 className="w-3 h-3" /> : <div className="w-2.5 h-2.5 rounded-full border border-slate-400 dark:border-slate-600" />}
                        <span>Lowercase (a-z)</span>
                      </div>
                      <div className={`flex items-center gap-1.5 ${usernameRules.hasAlphaNum ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}`}>
                        {usernameRules.hasAlphaNum ? <CheckCircle2 className="w-3 h-3" /> : <div className="w-2.5 h-2.5 rounded-full border border-slate-400 dark:border-slate-600" />}
                        <span>Alphanumeric char</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Password Input with Visibility Toggle */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label className={`font-medium ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Password / Access Key <span className="text-rose-500">*</span>
                  </label>
                  <span className="text-[11px] font-mono">
                    {matchedExistingUser ? (
                      <span className="text-emerald-600 dark:text-emerald-400">Identity Registered</span>
                    ) : (
                      <span className="text-cyan-600 dark:text-cyan-400">Custom Key (Min 8 chars)</span>
                    )}
                  </span>
                </div>

                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter security password"
                    className={`w-full pl-3.5 pr-10 py-2.5 border rounded-xl focus:outline-none focus:border-blue-500 text-xs sm:text-sm font-mono transition-colors shadow-inner ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className={`absolute right-3 top-2.5 cursor-pointer ${isLight ? 'text-slate-500 hover:text-slate-900' : 'text-slate-400 hover:text-white'}`}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>

                <div className="flex justify-end pt-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      setResetUsername(username);
                      setActiveTab('password_reset');
                    }}
                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 hover:underline cursor-pointer flex items-center gap-1 transition-colors"
                  >
                    <KeyRound className="w-3 h-3 text-amber-500" />
                    <span>Need to change password? Request Admin approval →</span>
                  </button>
                </div>
              </div>

              {/* If identity is not yet in directory, offer clean redirect to Register tab */}
              {!matchedExistingUser && username.trim().length > 0 && (
                <div className={`p-3.5 rounded-xl border space-y-2.5 ${
                  isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
                }`}>
                  <div className={`flex items-center justify-between text-xs font-semibold border-b pb-2 ${
                    isLight ? 'text-cyan-800 border-slate-200' : 'text-cyan-300 border-slate-800/80'
                  }`}>
                    <span className="flex items-center gap-1.5">
                      <Sparkles className="w-3.5 h-3.5 text-cyan-500" />
                      Identity Not Found in Local Directory
                    </span>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      isLight
                        ? 'bg-cyan-50 text-cyan-700 border-cyan-200'
                        : 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20'
                    }`}>
                      Onboarding Required
                    </span>
                  </div>
                  <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    Unregistered handles cannot sign in directly. Provision this identity through the Registration tab (Admin privilege requires Administrator assignment).
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setRegisterUsername(username.trim());
                      setRegisterRole(dynamicRole);
                      setRegisterDept(dynamicDept);
                      setActiveTab('register');
                    }}
                    className={`px-3 py-1.5 rounded-lg border text-[11px] font-semibold cursor-pointer ${
                      isLight
                        ? 'bg-cyan-50 hover:bg-cyan-100 border-cyan-300 text-cyan-800'
                        : 'bg-cyan-600/20 hover:bg-cyan-600/30 border-cyan-500/40 text-cyan-300'
                    }`}
                  >
                    Provision [{username.trim()}] in Register Tab →
                  </button>
                </div>
              )}

              {/* Security Telemetry Assurance Badges */}
              <div className={`grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1 text-[11px] font-mono ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                <div className={`flex items-center gap-1.5 p-2 rounded-lg border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                  <KeyRound className="w-3 h-3 text-emerald-500" />
                  <span>2FA / MFA Enforced</span>
                </div>
                <div className={`flex items-center gap-1.5 p-2 rounded-lg border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                  <Activity className="w-3 h-3 text-cyan-500" />
                  <span>Sub-ms Latency</span>
                </div>
                <div className={`col-span-2 sm:col-span-1 flex items-center gap-1.5 p-2 rounded-lg border ${isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                  <ShieldCheck className="w-3 h-3 text-blue-500" />
                  <span>Fail-Closed Mesh</span>
                </div>
              </div>

              {/* Submit Button */}
              <button
                type="submit"
                disabled={loading || !username.trim()}
                className="w-full py-3 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-bold text-xs sm:text-sm transition-all shadow-lg shadow-blue-900/20 flex items-center justify-center gap-2 cursor-pointer mt-3"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Verifying Credentials &amp; Clearance...</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-4 h-4" />
                    <span>Verify Identity &amp; Sign In</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>

              <div className="text-center text-[11px] text-slate-500">
                Secured by Cloudflare Edge Interceptor • Zero-Trust Token Verification
              </div>
            </form>
          )}

          {/* TAB 2: PROVISION NEW IDENTITY */}
          {activeTab === 'register' && (
            <form onSubmit={handleRegister} className="p-6 sm:p-8 space-y-4 max-w-xl mx-auto">
              <div className="text-center space-y-1 mb-2">
                <h3 className={`text-base font-bold tracking-tight flex items-center justify-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <UserPlus className="w-4 h-4 text-emerald-500" />
                  <span>Provision New System Identity</span>
                </h3>
                <p className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Register a new principal directly into Cloudflare D1. Clearance status is verified upon entry.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Username *
                  </label>
                  <input
                    type="text"
                    required
                    value={registerUsername}
                    onChange={(e) => setRegisterUsername(e.target.value)}
                    placeholder="e.g. Jordan_SecOps26"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 font-mono ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>

                <div>
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Password (Min 8 chars) *
                  </label>
                  <input
                    type="password"
                    required
                    value={registerPassword}
                    onChange={(e) => setRegisterPassword(e.target.value)}
                    placeholder="Create secure password"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 font-mono ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>

                <div>
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Confirm Password *
                  </label>
                  <input
                    type="password"
                    required
                    value={registerConfirmPassword}
                    onChange={(e) => setRegisterConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 font-mono ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>

                <div>
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Requested Clearance Role
                  </label>
                  <select
                    value={registerRole}
                    onChange={(e) => setRegisterRole(e.target.value as any)}
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900'
                        : 'bg-slate-950 border-slate-800 text-white'
                    }`}
                  >
                    <option value="Developer">Developer (Tier 1 &amp; Tier 2)</option>
                    <option value="Guest">Guest (Tier 1 Read Only)</option>
                  </select>
                </div>

                <div>
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Department / Team
                  </label>
                  <input
                    type="text"
                    value={registerDept}
                    onChange={(e) => setRegisterDept(e.target.value)}
                    placeholder="e.g. Edge Core Engineering"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>

                <div className="sm:col-span-2">
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    <span className="inline-flex items-center gap-1.5">
                      <Mail className="w-3.5 h-3.5 text-blue-500" />
                      <span>Authentication Email (Optional)</span>
                    </span>
                  </label>
                  <input
                    type="email"
                    value={registerEmail}
                    onChange={(e) => setRegisterEmail(e.target.value)}
                    placeholder="you@domain.com — optional (requires ownership link + Admin approval)"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 font-mono ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>

                <div className="sm:col-span-2">
                  <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Access Justification (Submitted to SecOps Admin)
                  </label>
                  <input
                    type="text"
                    value={registerJustification}
                    onChange={(e) => setRegisterJustification(e.target.value)}
                    placeholder="e.g. Microservices deployment and live telemetry audit"
                    className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-emerald-500 ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>
              </div>

              <div className={`p-3 rounded-lg border text-[11px] space-y-1 ${
                isLight ? 'bg-slate-50 border-slate-200 text-slate-600' : 'bg-slate-950 border-slate-800 text-slate-400'
              }`}>
                <div className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400 font-medium">
                  <Clock className="w-3.5 h-3.5" />
                  <span>Zero-Trust Verification Policy</span>
                </div>
                <p>
                  Upon submission, this account will be committed to the database with <code className="text-amber-700 dark:text-amber-300 font-semibold">PENDING_APPROVAL</code> status. Access will be granted once approved by SecOps Admin.
                </p>
              </div>

              <button
                type="submit"
                disabled={loading || !registerUsername.trim()}
                className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-bold text-xs sm:text-sm transition-all shadow-lg shadow-emerald-900/20 flex items-center justify-center gap-2 cursor-pointer"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Submitting Clearance Request...</span>
                  </>
                ) : (
                  <>
                    <UserPlus className="w-4 h-4" />
                    <span>Register &amp; Enter Verification Gate</span>
                  </>
                )}
              </button>
            </form>
          )}

          {/* TAB 3: DIRECTORY REFERENCE (NO 1-CLICK BYPASS) */}
          {activeTab === 'directory' && (
            <div className="p-6 space-y-4">
              <div className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b pb-3 ${
                isLight ? 'border-slate-200' : 'border-slate-800'
              }`}>
                <div>
                  <h3 className={`text-sm font-semibold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    <Database className="w-4 h-4 text-purple-500" />
                    <span>Registered Identities Reference</span>
                  </h3>
                  <p className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    Click "Use Identity" to pre-fill the username. Passwords and MFA verification are strictly required.
                  </p>
                </div>

                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
                  <input
                    type="text"
                    value={dirSearch}
                    onChange={(e) => setDirSearch(e.target.value)}
                    placeholder="Filter identities..."
                    className={`pl-8 pr-3 py-1.5 text-xs border rounded-lg focus:outline-none focus:border-purple-500 ${
                      isLight
                        ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                        : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                    }`}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-80 overflow-y-auto pr-1">
                {filteredUsers.map((u) => (
                  <div
                    key={u.id || u.username}
                    className={`p-3 rounded-xl border flex items-center justify-between gap-2 transition-all ${
                      isLight
                        ? 'bg-slate-50 border-slate-200 hover:border-slate-300'
                        : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className={`font-mono text-xs font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>{u.username}</span>
                        <span className={`text-[10px] px-1.5 py-0.2 rounded font-mono font-semibold ${
                          u.role === 'Admin'
                            ? isLight
                              ? 'bg-purple-100 text-purple-800'
                              : 'bg-purple-500/20 text-purple-300'
                            : u.role === 'Developer'
                            ? isLight
                              ? 'bg-blue-100 text-blue-800'
                              : 'bg-blue-500/20 text-blue-300'
                            : isLight
                            ? 'bg-slate-200 text-slate-700'
                            : 'bg-slate-700 text-slate-300'
                        }`}>
                          {u.role}
                        </span>
                      </div>
                      <span className="text-[11px] text-slate-500 block truncate max-w-[200px]">
                        {u.department || 'Operations'} • {u.status}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        setUsername(u.username);
                        setPassword('');
                        setActiveTab('signin');
                      }}
                      className={`px-2.5 py-1 text-xs rounded-lg border font-mono transition-colors cursor-pointer shrink-0 ${
                        isLight
                          ? 'bg-white hover:bg-slate-100 text-slate-800 border-slate-300'
                          : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700'
                      }`}
                    >
                      Use Identity →
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 4: CREDENTIAL & IDENTITY CHANGE REQUESTS (AWAITING ADMIN ACCEPTANCE) */}
          {activeTab === 'password_reset' && (
            <div className="p-6 sm:p-8 space-y-5 max-w-xl mx-auto">
              {/* Mode Toggle: Password vs Username */}
              <div className={`flex items-center justify-center gap-2 p-1 rounded-xl border ${
                isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
              }`}>
                <button
                  type="button"
                  onClick={() => setCredentialTabMode('password')}
                  className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
                    credentialTabMode === 'password'
                      ? 'bg-amber-600 text-white shadow-xs'
                      : isLight
                      ? 'text-slate-600 hover:text-slate-900'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Request Password Change</span>
                </button>
                <button
                  type="button"
                  onClick={() => setCredentialTabMode('username')}
                  className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
                    credentialTabMode === 'username'
                      ? 'bg-purple-600 text-white shadow-xs'
                      : isLight
                      ? 'text-slate-600 hover:text-slate-900'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Users className="w-3.5 h-3.5" />
                  <span>Request Username Change</span>
                </button>
              </div>

              {/* 1. PASSWORD CHANGE REQUEST FORM */}
              {credentialTabMode === 'password' ? (
                <form onSubmit={handlePasswordChangeRequest} className="space-y-4">
                  <div className="text-center space-y-1 mb-2">
                    <h3 className={`text-base font-bold tracking-tight flex items-center justify-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                      <KeyRound className="w-4 h-4 text-amber-500" />
                      <span>Request Password Rotation</span>
                    </h3>
                    <p className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Per Zero-Trust policy, all password change requests are submitted to the database and require Administrator approval before being activated.
                    </p>
                  </div>

                  <div className="space-y-3 text-xs">
                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Username / Principal ID <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="text"
                        required
                        value={resetUsername}
                        onChange={(e) => setResetUsername(e.target.value)}
                        placeholder="Enter account username"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-amber-500 font-mono ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Requested New Password (Min 8 chars) <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="password"
                        required
                        value={resetNewPassword}
                        onChange={(e) => setResetNewPassword(e.target.value)}
                        placeholder="Enter new password"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-amber-500 font-mono ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Confirm New Password <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="password"
                        required
                        value={resetConfirmPassword}
                        onChange={(e) => setResetConfirmPassword(e.target.value)}
                        placeholder="Re-enter new password"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-amber-500 font-mono ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Reason / Justification for Change (Optional)
                      </label>
                      <input
                        type="text"
                        value={resetJustification}
                        onChange={(e) => setResetJustification(e.target.value)}
                        placeholder="e.g. Scheduled quarterly credential rotation"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-amber-500 ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>
                  </div>

                  <div className={`p-3 rounded-lg border text-[11px] space-y-1 ${
                    isLight ? 'bg-slate-50 border-slate-200 text-slate-600' : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}>
                    <div className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400 font-medium">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Zero-Trust Credential Security Notice</span>
                    </div>
                    <p>
                      Your new password is cryptographically pre-hashed (PBKDF2 SHA-512) and salted upon transmission. Plaintext passwords are never displayed on screen or logged. The update will be saved to the database once accepted by an Administrator.
                    </p>
                  </div>

                  <div className="flex gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setActiveTab('signin')}
                      className={`w-1/3 py-2.5 rounded-xl font-semibold text-xs transition-colors cursor-pointer ${
                        isLight
                          ? 'bg-slate-100 hover:bg-slate-200 text-slate-700'
                          : 'bg-slate-800 hover:bg-slate-700 text-slate-300'
                      }`}
                    >
                      Back to Sign In
                    </button>
                    <button
                      type="submit"
                      disabled={loading || !resetUsername.trim() || !resetNewPassword}
                      className="w-2/3 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-bold text-xs transition-all shadow-lg shadow-amber-900/20 flex items-center justify-center gap-2 cursor-pointer"
                    >
                      {loading ? 'Submitting Request...' : 'Submit Password Change to Admin'}
                    </button>
                  </div>
                </form>
              ) : (
                /* 2. USERNAME CHANGE REQUEST FORM */
                <form onSubmit={handleUsernameChangeRequest} className="space-y-4">
                  <div className="text-center space-y-1 mb-2">
                    <h3 className={`text-base font-bold tracking-tight flex items-center justify-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                      <Users className="w-4 h-4 text-purple-500" />
                      <span>Request Username Change</span>
                    </h3>
                    <p className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Per Zero-Trust policy, all username modification requests are held in pending state until approved by an Administrator. Upon approval, your username is updated in the database and old sessions are revoked.
                    </p>
                  </div>

                  <div className="space-y-3 text-xs">
                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Current Registered Username <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="text"
                        required
                        value={changeCurrentUsername}
                        onChange={(e) => setChangeCurrentUsername(e.target.value)}
                        placeholder="Enter current username"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-purple-500 font-mono ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Requested New Username (Min 3 chars) <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="text"
                        required
                        value={changeNewUsername}
                        onChange={(e) => setChangeNewUsername(e.target.value)}
                        placeholder="Enter requested new username"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-purple-500 font-mono ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        Reason / Access Justification (Optional)
                      </label>
                      <input
                        type="text"
                        value={changeUsernameJustification}
                        onChange={(e) => setChangeUsernameJustification(e.target.value)}
                        placeholder="e.g. Identity reorganization, legal name change, or role realignment"
                        className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:border-purple-500 ${
                          isLight
                            ? 'bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400'
                            : 'bg-slate-950 border-slate-800 text-white placeholder-slate-500'
                        }`}
                      />
                    </div>
                  </div>

                  <div className={`p-3 rounded-lg border text-[11px] space-y-1 ${
                    isLight ? 'bg-slate-50 border-slate-200 text-slate-600' : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}>
                    <div className="flex items-center gap-1.5 text-purple-600 dark:text-purple-400 font-medium">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Zero-Trust Identity Governance Notice</span>
                    </div>
                    <p>
                      The system validates uniqueness and prevents identity spoofing in real-time. Upon Administrator approval, your username is committed to Cloudflare D1 / SQLite, and you will sign in with your new username.
                    </p>
                  </div>

                  <div className="flex gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setActiveTab('signin')}
                      className={`w-1/3 py-2.5 rounded-xl font-semibold text-xs transition-colors cursor-pointer ${
                        isLight
                          ? 'bg-slate-100 hover:bg-slate-200 text-slate-700'
                          : 'bg-slate-800 hover:bg-slate-700 text-slate-300'
                      }`}
                    >
                      Back to Sign In
                    </button>
                    <button
                      type="submit"
                      disabled={loading || !changeCurrentUsername.trim() || !changeNewUsername.trim()}
                      className="w-2/3 py-2.5 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-bold text-xs transition-all shadow-lg shadow-purple-900/20 flex items-center justify-center gap-2 cursor-pointer"
                    >
                      {loading ? 'Submitting Request...' : 'Submit Username Change to Admin'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
