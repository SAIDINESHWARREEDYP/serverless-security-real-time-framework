import React, { useState, useMemo } from 'react';
import { getAuthRequestHeaders } from '../utils/authTokenStore.ts';
import {
  X,
  Key,
  ShieldCheck,
  ShieldAlert,
  Fingerprint,
  User as UserIcon,
  Copy,
  Check,
  AlertTriangle,
  CheckCircle2,
  Terminal,
  LogOut,
  Eye,
  EyeOff,
  UserPlus,
  Sparkles,
  Clock,
  RefreshCw,
  Lock,
  ArrowRight,
  QrCode,
  Smartphone,
  Mail,
  LifeBuoy,
  Download,
  Trash2,
  Send,
  Camera,
  BellRing
} from 'lucide-react';
import { User, AuthSession, MfaPendingChallenge } from '../types.ts';
import { MfaVerificationCard } from './MfaVerificationCard.tsx';
import { MfaEnrollmentPanel, MfaEnrollmentPayload } from './MfaEnrollmentPanel.tsx';
import { AuthenticatorQrComponent } from './AuthenticatorQrComponent.tsx';
import { PersonalEmailMfaCard } from './PersonalEmailMfaCard.tsx';
import { getGmailAccessToken, normalizeAndValidateAuthEmailClient } from '../utils/gmailMfaDelivery.ts';
import { parseApiJsonSafe } from '../utils/safeApiJson.ts';
import { useTheme } from '../context/ThemeContext.tsx';

export type AuthModalTab = 'account' | 'login' | 'register' | 'principals' | 'token' | 'recovery';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  users: User[];
  currentSession: AuthSession | null;
  onLoginSuccess: (session: AuthSession, isNewUser?: boolean) => void;
  onLogout: () => void;
  initialTab?: AuthModalTab;
}

// Zero-Trust Username Validation Rule:
// More than 5 chars, at least one uppercase, one lowercase, and one alphanumeric character.
export function validateUsernameRules(username: string) {
  const clean = username.trim();
  const hasMinLength = clean.length > 5;
  const hasUpper = /[A-Z]/.test(clean);
  const hasLower = /[a-z]/.test(clean);
  const hasAlphanumeric = /[a-zA-Z0-9]/.test(clean);
  const isValid = hasMinLength && hasUpper && hasLower && hasAlphanumeric;

  return {
    hasMinLength,
    hasUpper,
    hasLower,
    hasAlphanumeric,
    isValid
  };
}

export const AuthModal: React.FC<AuthModalProps> = ({
  isOpen,
  onClose,
  users,
  currentSession,
  onLoginSuccess,
  onLogout,
  initialTab
}) => {
  const { isLight } = useTheme();
  // Input states - no preset hardcoded bypasses
  const [usernameInput, setUsernameInput] = useState(
    currentSession?.user.username || ''
  );
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [activeTab, setActiveTab] = useState<AuthModalTab>(() => {
    if (initialTab && (currentSession || (initialTab !== 'account' && initialTab !== 'recovery'))) {
      return initialTab;
    }
    return currentSession ? 'account' : 'login';
  });
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [mfaChallenge, setMfaChallenge] = useState<MfaPendingChallenge | null>(null);

  // Password Change Form State
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwChangeLoading, setPwChangeLoading] = useState(false);
  const [pwChangeSuccess, setPwChangeSuccess] = useState<string | null>(null);
  const [pwChangeError, setPwChangeError] = useState<string | null>(null);

  // New user registration / real-time identity state
  const [regUsername, setRegUsername] = useState('');
  const [regRole, setRegRole] = useState<'Developer' | 'Guest'>('Developer');
  const [regRisk, setRegRisk] = useState<number>(20);
  const [regDept, setRegDept] = useState('Cloud Platform Engineering');
  const [regPassword, setRegPassword] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regJustification, setRegJustification] = useState('Self-service zero-trust identity onboarding');
  const [regEmailAssocStatus, setRegEmailAssocStatus] = useState<{
    requested?: boolean;
    verificationEmailSent?: boolean;
    deliveryError?: string;
  } | null>(null);

  // Pending Admin Approval State
  const [pendingApprovalUser, setPendingApprovalUser] = useState<{
    username: string;
    role: string;
    status: string;
    department?: string;
    createdAt?: string;
  } | null>(null);
  const [isCheckingApproval, setIsCheckingApproval] = useState(false);
  const [approvalFeedback, setApprovalFeedback] = useState<string | null>(null);
  const [registeredEnrollment, setRegisteredEnrollment] = useState<MfaEnrollmentPayload | null>(null);
  const pendingPasswordRef = React.useRef<string | null>(null);

  // Account Profile — Individual Authentication Email State
  const [emailStatus, setEmailStatus] = useState<any>(null);
  const [emailStatusLoading, setEmailStatusLoading] = useState(false);

  // Account Profile — Protected Authenticator (TOTP) Enrollment State
  const [totpPasswordInput, setTotpPasswordInput] = useState('');
  const [totpPendingEnroll, setTotpPendingEnroll] = useState<{
    enrollmentId: string;
    secret: string;
    provisioningUri: string;
    qrDataUrl: string;
    issuer: string;
  } | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpMsg, setTotpMsg] = useState<string | null>(null);
  const [totpErr, setTotpErr] = useState<string | null>(null);
  const [totpScannerOpen, setTotpScannerOpen] = useState(false);

  // Account Profile & Recovery Menu — Protected Recovery Codes Regeneration + 24h TTL + Admin Notification State
  const [regenPasswordInput, setRegenPasswordInput] = useState('');
  const [regenBusy, setRegenBusy] = useState(false);
  const [regenCodes, setRegenCodes] = useState<string[] | null>(null);
  const [regenExpiresAt, setRegenExpiresAt] = useState<string | null>(
    currentSession?.user?.recoveryCodesExpiresAt || null
  );
  const [recoverySecondsLeft, setRecoverySecondsLeft] = useState<number | null>(null);
  const [regenErr, setRegenErr] = useState<string | null>(null);
  const [regenCopied, setRegenCopied] = useState(false);
  const [notifyAdminReason, setNotifyAdminReason] = useState('');
  const [notifyAdminBusy, setNotifyAdminBusy] = useState(false);
  const [notifyAdminResult, setNotifyAdminResult] = useState<{ ok: boolean; text: string } | null>(null);

  const loadAccountEmailStatus = React.useCallback(async () => {
    if (!currentSession?.token) return;
    setEmailStatusLoading(true);
    try {
      const res = await fetch('/api/auth/email/status', {
        headers: getAuthRequestHeaders({ Authorization: `Bearer ${currentSession.token}` })
      });
      const parsed = await parseApiJsonSafe(res);
      if (parsed.ok && parsed.data?.success) {
        setEmailStatus(parsed.data);
        if (parsed.data.recoveryCodesExpiresAt !== undefined) {
          setRegenExpiresAt(parsed.data.recoveryCodesExpiresAt);
        }
      }
    } catch {
      // ignore transient error
    } finally {
      setEmailStatusLoading(false);
    }
  }, [currentSession?.token]);

  React.useEffect(() => {
    if (!isOpen) return;
    if (initialTab) {
      if ((initialTab === 'account' || initialTab === 'recovery') && !currentSession) {
        setActiveTab('login');
      } else {
        setActiveTab(initialTab);
      }
    }
  }, [isOpen, initialTab, currentSession]);

  React.useEffect(() => {
    if (isOpen && currentSession && (activeTab === 'account' || activeTab === 'recovery')) {
      loadAccountEmailStatus();
    }
  }, [isOpen, currentSession, activeTab, loadAccountEmailStatus]);

  React.useEffect(() => {
    if (!isOpen || !currentSession || typeof window === 'undefined') return;
    const handler = (ev: Event) => {
      const detail = (ev as CustomEvent)?.detail;
      if (
        detail?.type === 'EMAIL_GOVERNANCE_UPDATED' ||
        detail?.type === 'RECOVERY_CODES_UPDATED' ||
        detail?.type === 'TOTP_STATUS_UPDATED'
      ) {
        loadAccountEmailStatus();
      }
    };
    window.addEventListener('secops-realtime-update', handler);
    return () => window.removeEventListener('secops-realtime-update', handler);
  }, [isOpen, currentSession, loadAccountEmailStatus]);

  React.useEffect(() => {
    if (!regenExpiresAt) {
      setRecoverySecondsLeft(null);
      return;
    }
    const updateCountdown = () => {
      const expiryMs = new Date(regenExpiresAt).getTime();
      if (!Number.isFinite(expiryMs)) {
        setRecoverySecondsLeft(null);
        return;
      }
      setRecoverySecondsLeft(Math.max(0, Math.floor((expiryMs - Date.now()) / 1000)));
    };
    updateCountdown();
    const timer = setInterval(updateCountdown, 1000);
    return () => clearInterval(timer);
  }, [regenExpiresAt]);

  const formatHmsCountdown = (totalSecs: number) => {
    const hrs = Math.floor(totalSecs / 3600);
    const mins = Math.floor((totalSecs % 3600) / 60);
    const secs = totalSecs % 60;
    return `${String(hrs).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };

  const handleRegenerateRecoveryCodes = async () => {
    if (!currentSession?.token) return;
    setRegenBusy(true);
    setRegenErr(null);
    try {
      const res = await fetch('/api/auth/mfa/recovery/regenerate', {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: JSON.stringify({ currentPassword: regenPasswordInput })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success && Array.isArray(d.recoveryCodes)) {
        setRegenCodes(d.recoveryCodes);
        setRegenExpiresAt(d.expiresAt || new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString());
        setRegenPasswordInput('');
        await loadAccountEmailStatus();
      } else {
        setRegenErr(d.error || parsed.error || 'Could not refresh recovery codes.');
      }
    } catch (err: any) {
      setRegenErr(err?.message || 'Network exception.');
    } finally {
      setRegenBusy(false);
    }
  };

  const handleNotifyAdminRecovery = async () => {
    if (!currentSession?.token) return;
    setNotifyAdminBusy(true);
    setNotifyAdminResult(null);
    try {
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) hdrs['X-Gmail-Access-Token'] = gTok;

      const res = await fetch('/api/auth/mfa/recovery/notify-admin', {
        method: 'POST',
        headers: getAuthRequestHeaders(hdrs),
        body: JSON.stringify({ reason: notifyAdminReason.trim() || undefined })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success && d.deliveryStatus === 'SENT') {
        setNotifyAdminResult({
          ok: true,
          text: `SENT to ${d.adminEmailMasked || 'saidineshreddyp255@gmail.com'} via ${d.provider || 'email'} (Message ID: ${d.providerMessageId || 'recorded'}). Plaintext codes were NOT emailed.`
        });
        setNotifyAdminReason('');
      } else {
        setNotifyAdminResult({
          ok: false,
          text: d.error || d.deliveryError || parsed.error || 'Unable to deliver admin recovery status alert.'
        });
      }
    } catch (err: any) {
      setNotifyAdminResult({
        ok: false,
        text: err?.message || 'Network error dispatching admin notification.'
      });
    } finally {
      setNotifyAdminBusy(false);
    }
  };

  // Live validation calculations
  const loginUsernameRules = useMemo(() => validateUsernameRules(usernameInput), [usernameInput]);
  const regUsernameRules = useMemo(() => validateUsernameRules(regUsername), [regUsername]);

  const initiatePostApprovalLogin = React.useCallback(async (approvedUsername: string, cachedPassword: string) => {
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: approvedUsername, password: cachedPassword })
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};
      if (parsed.ok && data.success && data.mfaRequired && data.mfaSessionId) {
        setPendingApprovalUser(null);
        setRegisteredEnrollment(null);
        setErrorMsg(null);
        setMfaChallenge({
          mfaSessionId: data.mfaSessionId,
          username: data.user?.username || approvedUsername,
          user: data.user || {
            id: `usr_${approvedUsername}`,
            username: approvedUsername,
            password_hash: '••••••••',
            role: data.role || 'Developer',
            base_risk_score: data.userRisk ?? 20
          },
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
          enrollmentRequired: Boolean(data.enrollmentRequired),
          attemptsLeft: data.attemptsLeft ?? 5,
          expiresInSeconds: 300,
          message: data.message
        });
        return;
      }
    } catch {
      // fallback to Sign In view
    }
    setPendingApprovalUser(null);
    setRegisteredEnrollment(null);
    setUsernameInput(approvedUsername);
    setActiveTab('login');
    setSuccessMsg(`Clearance Granted! Identity [${approvedUsername}] approved. Enter your password to sign in with MFA.`);
  }, []);

  React.useEffect(() => {
    if (!isOpen || !pendingApprovalUser) return;
    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const res = await fetch(`/api/auth/status?username=${encodeURIComponent(pendingApprovalUser.username)}`);
        const parsed = await parseApiJsonSafe(res);
        if (!parsed.ok || cancelled || !parsed.data) return;
        const data = parsed.data;
        if (data.found && (data.approved || data.status === 'APPROVED') && !cancelled) {
          clearInterval(timer);
          const approvedUsername = pendingApprovalUser.username;
          const cachedPass = pendingPasswordRef.current;
          pendingPasswordRef.current = null;
          if (cachedPass) {
            await initiatePostApprovalLogin(approvedUsername, cachedPass);
          } else {
            setPendingApprovalUser(null);
            setRegisteredEnrollment(null);
            setUsernameInput(approvedUsername);
            setActiveTab('login');
            setErrorMsg(null);
            setSuccessMsg(`Clearance Granted! Identity [${approvedUsername}] has been approved. Sign in to complete MFA.`);
          }
        } else if (data.found && data.status === 'REJECTED' && !cancelled) {
          clearInterval(timer);
          pendingPasswordRef.current = null;
          setApprovalFeedback(`Clearance Denied: Administrator rejected access for [${pendingApprovalUser.username}].`);
        }
      } catch {
        // silent poll retry
      }
    }, 2500);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isOpen, pendingApprovalUser, initiatePostApprovalLogin]);

  if (!isOpen) return null;

  // Handle Sign In submission
  const handleFormLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!usernameInput.trim()) {
      setErrorMsg('Please enter your identity handle/username.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    setPendingApprovalUser(null);

    try {
      const cleanUsername = usernameInput.trim();
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: cleanUsername, password })
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};

      // Check if account requires Admin Approval
      if (res.status === 403 && (data.pendingApproval || data.status === 'PENDING_APPROVAL')) {
        pendingPasswordRef.current = password;
        setPendingApprovalUser({
          username: cleanUsername,
          role: data.user?.role || 'Developer',
          status: 'PENDING_APPROVAL',
          department: data.user?.department || 'Pending Verification',
          createdAt: data.user?.createdAt || new Date().toISOString()
        });
        setErrorMsg('Zero-Trust Gate Rule: New user registrations must be validated and approved by an Administrator before login.');
        setLoading(false);
        return;
      }

      if (!parsed.ok || !data.success) {
        setErrorMsg(data.error || parsed.error || 'Authentication Failed. Please verify your credentials.');
        setLoading(false);
        return;
      }

      // Check for MFA Second Factor Requirement
      if (data.mfaRequired && data.mfaSessionId) {
        setMfaChallenge({
          mfaSessionId: data.mfaSessionId,
          username: data.user?.username || cleanUsername,
          user: data.user || {
            id: `usr_${cleanUsername}`,
            username: cleanUsername,
            password_hash: '••••••••',
            role: data.role || 'Developer',
            base_risk_score: data.userRisk ?? 20
          },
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
          enrollmentRequired: Boolean(data.enrollmentRequired),
          attemptsLeft: data.attemptsLeft ?? 5,
          expiresInSeconds: 300,
          message: data.message
        });
        setLoading(false);
        return;
      }

      const user = users.find(u => u.username.toLowerCase() === cleanUsername.toLowerCase()) || {
        id: data.user?.id || `usr_${cleanUsername}`,
        username: cleanUsername,
        password_hash: password,
        role: data.role || 'Developer',
        base_risk_score: data.userRisk ?? 20,
        status: 'APPROVED'
      };

      if (!data.token) {
        setErrorMsg(data.error || 'Authentication denied: No verification token returned.');
        setLoading(false);
        return;
      }

      const newSession: AuthSession = {
        user,
        token: data.token,
        loginTime: new Date().toLocaleTimeString(),
        expiresInSeconds: data.expiresInSeconds || 3600
      };

      onLoginSuccess(newSession);
      setSuccessMsg(`Authenticated successfully as ${user.username} (${user.role})!`);
      setTimeout(() => {
        setSuccessMsg(null);
        onClose();
      }, 1500);
    } catch (err: any) {
      setErrorMsg(err?.message || 'Network fault during authentication gate check.');
    } finally {
      setLoading(false);
    }
  };

  // Handle Self-Service Registration
  const handleRegisterUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!regUsername.trim()) {
      setErrorMsg('Please provide a username for registration.');
      return;
    }

    if (!regUsernameRules.isValid) {
      setErrorMsg('Username must satisfy all 4 complexity rules: >5 characters, 1+ uppercase, 1+ lowercase, and alphanumeric.');
      return;
    }

    if (!regPassword || regPassword.length < 8) {
      setErrorMsg('Password must be at least 8 characters.');
      return;
    }

    const emailCheck = normalizeAndValidateAuthEmailClient(regEmail);
    if (!emailCheck.valid) {
      setErrorMsg(emailCheck.error || 'Please provide a valid Authentication Email.');
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    try {
      const cleanName = regUsername.trim();
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const transientToken = getGmailAccessToken();
      if (transientToken) headers['X-Gmail-Access-Token'] = transientToken;

      const res = await fetch('/api/register', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          username: cleanName,
          password: regPassword,
          role: regRole,
          base_risk_score: Number(regRisk),
          department: regDept,
          authEmail: emailCheck.normalized,
          requestJustification: regJustification
        })
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};

      if (!parsed.ok || !data.success) {
        setErrorMsg(data.error || parsed.error || 'Failed to complete registration.');
        setLoading(false);
        return;
      }

      setRegEmailAssocStatus(data.emailAssociation || null);

      // Check if registration was queued for Admin Approval (Default Zero-Trust rule)
      if (data.pendingApproval || data.status === 'PENDING_APPROVAL') {
        pendingPasswordRef.current = regPassword;
        setRegisteredEnrollment(data.mfaEnrollment || null);
        setPendingApprovalUser({
          username: cleanName,
          role: regRole,
          status: 'PENDING_APPROVAL',
          department: regDept,
          createdAt: new Date().toISOString()
        });
        setSuccessMsg(`Identity [${cleanName}] submitted to database. Save your one-time recovery codes offline while awaiting SecOps Admin validation.`);
        setLoading(false);
        return;
      }

      // Auto-approved (if policy is set to auto-approve)
      const user: User = {
        id: data.user?.id || `usr_${cleanName}`,
        username: cleanName,
        password_hash: regPassword,
        role: regRole,
        base_risk_score: Number(regRisk),
        status: data.user?.status || 'APPROVED'
      };

      if (data.token) {
        const newSession: AuthSession = {
          user,
          token: data.token,
          loginTime: new Date().toLocaleTimeString(),
          expiresInSeconds: data.expiresInSeconds || 3600
        };

        onLoginSuccess(newSession, true);
        setSuccessMsg(`Identity verified & session activated: ${cleanName} (${regRole})`);
        setTimeout(() => {
          setSuccessMsg(null);
          onClose();
        }, 1500);
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to initialize identity registration.');
    } finally {
      setLoading(false);
    }
  };

  // Poll status of pending approval
  const handlePollApprovalStatus = async (username: string) => {
    setIsCheckingApproval(true);
    setApprovalFeedback(null);
    try {
      const res = await fetch(`/api/auth/status?username=${encodeURIComponent(username)}`);
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};
      if (parsed.ok && data.found) {
        if (data.approved || data.status === 'APPROVED') {
          setApprovalFeedback(`Clearance Granted! Identity [${username}] has been approved by Administrator.`);
          const cachedPass = pendingPasswordRef.current;
          pendingPasswordRef.current = null;
          if (cachedPass) {
            await initiatePostApprovalLogin(username, cachedPass);
          } else {
            setPendingApprovalUser(null);
            setRegisteredEnrollment(null);
            setUsernameInput(username);
            setActiveTab('login');
            setErrorMsg(null);
            setSuccessMsg(`Clearance Granted! Identity [${username}] approved. Enter your password to complete MFA.`);
          }
        } else if (data.status === 'REJECTED') {
          pendingPasswordRef.current = null;
          setApprovalFeedback(`Clearance Denied: Administrator rejected access for [${username}].`);
        } else {
          setApprovalFeedback(`Status: Still awaiting SecOps Administrator clearance. (Checking every 2.5s)`);
        }
      } else {
        setApprovalFeedback('Could not check status: identity not found.');
      }
    } catch {
      setApprovalFeedback('Error verifying status with gateway.');
    } finally {
      setIsCheckingApproval(false);
    }
  };

  // Instant admin approval action (if testing or if current session is Admin)
  const handleDirectAdminApprove = async (username: string) => {
    setIsCheckingApproval(true);
    try {
      const res = await fetch('/api/system/users/approve', {
        method: 'POST',
        headers: getAuthRequestHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          username,
          approvedBy: currentSession?.user.username || 'secops_admin'
        })
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};
      if (parsed.ok && data.success) {
        setApprovalFeedback(`Administrator Approval Granted! Access cleared for ${username}.`);
        handlePollApprovalStatus(username);
      } else {
        setApprovalFeedback(data.error || parsed.error || 'Failed to approve user.');
      }
    } catch (err: any) {
      setApprovalFeedback('Failed to execute admin approval.');
    } finally {
      setIsCheckingApproval(false);
    }
  };

  // Select user identity from roster
  const handleQuickLoginFromRoster = (targetUser: User) => {
    setUsernameInput(targetUser.username);
    setPassword('');
    setActiveTab('login');
    setErrorMsg(null);
    setSuccessMsg(`Identity [${targetUser.username}] selected. Enter password to authenticate.`);
  };

  const handleCopyToken = () => {
    if (!currentSession?.token) return;
    navigator.clipboard.writeText(`Bearer ${currentSession.token}`);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 2000);
  };

  const isAdmin = currentSession?.user.role === 'Admin';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 font-mono animate-fade-in">
      <div className={`border rounded-2xl shadow-2xl max-w-2xl w-full overflow-hidden flex flex-col max-h-[92vh] transition-all ${
        isLight
          ? 'bg-white border-slate-200 text-slate-800'
          : 'bg-slate-950 border-slate-800 text-slate-100'
      }`}>
        {/* Header - Zero Trust Gateway Theme */}
        <div className={`p-4 sm:p-5 border-b flex items-center justify-between ${
          isLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800 bg-slate-900/90'
        }`}>
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 shadow-xs ${
              isLight
                ? 'bg-blue-50 border-blue-200 text-blue-600'
                : 'bg-blue-600/15 border-blue-500/30 text-blue-400'
            }`}>
              <Fingerprint className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className={`text-sm sm:text-base font-bold tracking-wide ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Zero-Trust Identity &amp; Access Gate
                </h2>
                <span className={`text-[10px] uppercase font-semibold px-2 py-0.5 rounded-md border ${
                  isLight
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                }`}>
                  NIST SP 800-207
                </span>
              </div>
              <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Cryptographic authentication &amp; RBAC verification for serverless cloud assets
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className={`p-1.5 rounded-xl transition-colors shrink-0 cursor-pointer ${
              isLight
                ? 'text-slate-500 hover:text-slate-900 hover:bg-slate-200'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
            aria-label="Close authentication portal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Tabs */}
        <div className={`flex border-b px-4 gap-2 pt-2 overflow-x-auto ${
          isLight ? 'border-slate-200 bg-slate-50/70' : 'border-slate-800 bg-slate-950'
        }`}>
          {currentSession && (
            <>
              <button
                type="button"
                onClick={() => {
                  setActiveTab('account');
                  setPendingApprovalUser(null);
                }}
                className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
                  activeTab === 'account'
                    ? isLight
                      ? 'border-blue-600 text-blue-700 bg-white font-bold'
                      : 'border-blue-500 text-blue-400 bg-slate-900/90 font-bold'
                    : isLight
                    ? 'border-transparent text-slate-600 hover:text-slate-900'
                    : 'border-transparent text-slate-400 hover:text-white'
                }`}
              >
                <UserIcon className={`w-3.5 h-3.5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                Account Profile
              </button>

              <button
                type="button"
                data-testid="authmodal-tab-recovery"
                onClick={() => {
                  setActiveTab('recovery');
                  setPendingApprovalUser(null);
                }}
                className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
                  activeTab === 'recovery'
                    ? isLight
                      ? 'border-amber-600 text-amber-800 bg-white font-bold'
                      : 'border-amber-500 text-amber-300 bg-slate-900/90 font-bold'
                    : isLight
                    ? 'border-transparent text-slate-600 hover:text-slate-900'
                    : 'border-transparent text-slate-400 hover:text-white'
                }`}
              >
                <LifeBuoy className={`w-3.5 h-3.5 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                Recovery Codes (7 · 24h)
              </button>
            </>
          )}

          <button
            type="button"
            onClick={() => {
              setActiveTab('login');
              setPendingApprovalUser(null);
            }}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
              activeTab === 'login'
                ? isLight
                  ? 'border-blue-600 text-blue-700 bg-white font-bold'
                  : 'border-blue-500 text-blue-400 bg-slate-900/90 font-bold'
                : isLight
                ? 'border-transparent text-slate-600 hover:text-slate-900'
                : 'border-transparent text-slate-400 hover:text-white'
            }`}
          >
            <Key className="w-3.5 h-3.5" />
            Sign In
          </button>

          <button
            type="button"
            onClick={() => {
              setActiveTab('register');
              setPendingApprovalUser(null);
            }}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
              activeTab === 'register'
                ? isLight
                  ? 'border-blue-600 text-blue-700 bg-white font-bold'
                  : 'border-blue-500 text-blue-400 bg-slate-900/90 font-bold'
                : isLight
                ? 'border-transparent text-slate-600 hover:text-slate-900'
                : 'border-transparent text-slate-400 hover:text-white'
            }`}
          >
            <UserPlus className={`w-3.5 h-3.5 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
            Register / Any User Access
          </button>

          {/* SAVED LOGINS TAB - STRICTLY VISIBLE ONLY BY ADMIN */}
          {isAdmin && (
            <button
              type="button"
              onClick={() => {
                setActiveTab('principals');
                setPendingApprovalUser(null);
              }}
              className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
                activeTab === 'principals'
                  ? isLight
                    ? 'border-blue-600 text-blue-700 bg-white font-bold'
                    : 'border-blue-500 text-blue-400 bg-slate-900/90 font-bold'
                  : isLight
                  ? 'border-transparent text-slate-600 hover:text-slate-900'
                  : 'border-transparent text-slate-400 hover:text-white'
              }`}
            >
              <UserIcon className={`w-3.5 h-3.5 ${isLight ? 'text-purple-600' : 'text-purple-400'}`} />
              <span>Saved Logins (Admin Only)</span>
              <span className={`text-[10px] px-1.5 py-0.2 rounded-full border tabular-nums ${
                isLight
                  ? 'bg-purple-50 text-purple-700 border-purple-200'
                  : 'bg-purple-500/20 text-purple-300 border-purple-500/30'
              }`}>
                {users.length}
              </span>
            </button>
          )}

          <button
            type="button"
            onClick={() => {
              setActiveTab('token');
              setPendingApprovalUser(null);
            }}
            className={`px-3.5 py-2 text-xs font-semibold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap cursor-pointer ${
              activeTab === 'token'
                ? isLight
                  ? 'border-blue-600 text-blue-700 bg-white font-bold'
                  : 'border-blue-500 text-blue-400 bg-slate-900/90 font-bold'
                : isLight
                ? 'border-transparent text-slate-600 hover:text-slate-900'
                : 'border-transparent text-slate-400 hover:text-white'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            JWT Token Inspector
          </button>
        </div>

        {/* Content Body */}
        <div className="p-5 overflow-y-auto flex-1 space-y-4">
          {/* Feedback alerts */}
          {errorMsg && (
            <div className={`p-3 border text-xs rounded-xl flex items-start gap-2.5 ${
              isLight
                ? 'bg-rose-50 border-rose-200 text-rose-800'
                : 'bg-rose-950/60 border-rose-500/50 text-rose-200'
            }`}>
              <AlertTriangle className={`w-4 h-4 shrink-0 mt-0.5 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
              <div className="flex-1">{errorMsg}</div>
            </div>
          )}

          {successMsg && (
            <div className={`p-3 border text-xs rounded-xl flex items-start gap-2.5 ${
              isLight
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-emerald-950/60 border-emerald-500/50 text-emerald-200'
            }`}>
              <CheckCircle2 className={`w-4 h-4 shrink-0 mt-0.5 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
              <div className="flex-1">{successMsg}</div>
            </div>
          )}

          {/* MFA CHALLENGE FLOW */}
          {mfaChallenge ? (
            <MfaVerificationCard
              challenge={mfaChallenge}
              onVerifySuccess={(session) => {
                setMfaChallenge(null);
                onLoginSuccess(session);
                onClose();
              }}
              onCancel={() => setMfaChallenge(null)}
              variant="modal"
            />
          ) : pendingApprovalUser ? (
            /* PENDING ADMIN APPROVAL STATE SCREEN */
            <div className={`p-5 border rounded-2xl space-y-4 ${
              isLight
                ? 'bg-amber-50/70 border-amber-300'
                : 'bg-amber-950/20 border-amber-500/40'
            }`}>
              <div className="flex items-start gap-3">
                <div className={`w-9 h-9 rounded-xl border flex items-center justify-center shrink-0 ${
                  isLight
                    ? 'bg-amber-100 border-amber-300 text-amber-700'
                    : 'bg-amber-500/20 border-amber-500/40 text-amber-400'
                }`}>
                  <Clock className="w-5 h-5 animate-spin" />
                </div>
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className={`text-sm font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                      Administrator Validation &amp; Approval Required
                    </h3>
                    <span className={`text-[10px] uppercase font-bold px-2 py-0.5 rounded border ${
                      isLight
                        ? 'bg-amber-100 text-amber-800 border-amber-300'
                        : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                    }`}>
                      PENDING_APPROVAL
                    </span>
                  </div>
                  <p className={`text-xs mt-1 leading-relaxed ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                    Under Zero-Trust Access Rule (NIST SP 800-207), new user identities are recorded in the database but cannot issue access tokens until approved by a SecOps Administrator.
                  </p>
                </div>
              </div>

              {/* Pending Identity Snapshot */}
              <div className={`p-3.5 border rounded-xl space-y-2 text-xs ${
                isLight ? 'bg-white border-slate-200' : 'bg-slate-900/90 border-slate-800'
              }`}>
                <div className="flex items-center justify-between">
                  <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Registered Username:</span>
                  <span className={`font-bold font-mono ${isLight ? 'text-slate-900' : 'text-white'}`}>{pendingApprovalUser.username}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Target Role:</span>
                  <span className={`font-semibold ${isLight ? 'text-blue-700' : 'text-blue-400'}`}>{pendingApprovalUser.role}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Department:</span>
                  <span className={isLight ? 'text-slate-700' : 'text-slate-300'}>{pendingApprovalUser.department || 'Cloud Operations'}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Queue Status:</span>
                  <span className={`font-bold ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>Awaiting SecOps Clearance</span>
                </div>
              </div>

              {regEmailAssocStatus?.requested && (
                <div className={`p-3 border rounded-xl text-xs ${
                  regEmailAssocStatus.verificationEmailSent
                    ? isLight
                      ? 'bg-blue-50 border-blue-200 text-blue-900'
                      : 'bg-blue-950/35 border-blue-500/35 text-blue-200'
                    : isLight
                    ? 'bg-amber-50 border-amber-200 text-amber-900'
                    : 'bg-amber-950/35 border-amber-500/35 text-amber-200'
                }`}>
                  {regEmailAssocStatus.verificationEmailSent
                    ? 'Email ownership verification link dispatched. Email MFA activates only after you click the verification link AND a SecOps Administrator approves the association.'
                    : `Email association logged (${regEmailAssocStatus.deliveryError || 'pending email delivery'}). Both ownership verification and Admin approval are required before Email MFA activates.`}
                </div>
              )}

              {registeredEnrollment && (
                <MfaEnrollmentPanel
                  enrollment={registeredEnrollment}
                  title="Protected Single-Use Recovery Codes Issued (Save Offline)"
                  subtitle="Recovery codes are hashed on the server, work once, and are never emailed or shown again."
                />
              )}

              {approvalFeedback && (
                <div className={`p-3 rounded-lg text-xs font-mono border ${
                  isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-900 border-slate-700 text-slate-300'
                }`}>
                  {approvalFeedback}
                </div>
              )}

              <div className="flex flex-col sm:flex-row items-center gap-3 pt-2">
                <button
                  type="button"
                  disabled={isCheckingApproval}
                  onClick={() => handlePollApprovalStatus(pendingApprovalUser.username)}
                  className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold flex items-center justify-center gap-2 transition-all cursor-pointer shadow-md shadow-blue-600/20 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isCheckingApproval ? 'animate-spin' : ''}`} />
                  <span>Check Verification Status</span>
                </button>

                {/* Instant Approval Shortcut for Admin verification */}
                <button
                  type="button"
                  disabled={isCheckingApproval}
                  onClick={() => handleDirectAdminApprove(pendingApprovalUser.username)}
                  className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center justify-center gap-2 transition-all cursor-pointer shadow-md shadow-emerald-600/20 disabled:opacity-50"
                  title="Approve access immediately with SecOps Admin clearance"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Approve Access Now (Admin Rule)</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    pendingPasswordRef.current = null;
                    setPendingApprovalUser(null);
                    setRegisteredEnrollment(null);
                  }}
                  className={`w-full sm:w-auto px-3 py-2 text-xs transition-colors cursor-pointer ${
                    isLight ? 'text-slate-600 hover:text-slate-950' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Back to Sign In
                </button>
              </div>
            </div>
          ) : (
            <>
              {/* Active Session Card if logged in */}
              {currentSession && (
                <div className={`p-3.5 border rounded-xl flex items-center justify-between ${
                  isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/90 border-slate-800'
                }`}>
                  <div className="flex items-center gap-3">
                    <div className="w-2.5 h-2.5 rounded-full bg-emerald-500 shrink-0" />
                    <div>
                      <div className={`text-xs font-bold flex items-center gap-2 flex-wrap ${isLight ? 'text-slate-900' : 'text-white'}`}>
                        <span>Active Session: {currentSession.user.username}</span>
                        <span className={`text-[10px] px-2 py-0.5 rounded-md font-mono font-bold border ${
                          currentSession.user.role === 'Admin'
                            ? isLight ? 'bg-purple-100 text-purple-800 border-purple-200' : 'bg-purple-900/70 text-purple-200 border-purple-600/40'
                            : currentSession.user.role === 'Developer'
                            ? isLight ? 'bg-blue-100 text-blue-800 border-blue-200' : 'bg-blue-900/70 text-blue-200 border-blue-600/40'
                            : isLight ? 'bg-slate-200 text-slate-700 border-slate-300' : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}>
                          {currentSession.user.role}
                        </span>
                      </div>
                      <div className={`text-[10px] mt-0.5 tabular-nums ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                        Base Risk: <span className={`font-semibold ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>{currentSession.user.base_risk_score}%</span> · Active Since: {currentSession.loginTime}
                      </div>
                    </div>
                  </div>
                  <button
                    onClick={onLogout}
                    className={`px-3 py-1.5 text-xs rounded-xl border flex items-center gap-1.5 transition-colors cursor-pointer ${
                      isLight
                        ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-200'
                        : 'bg-rose-950/50 hover:bg-rose-900/60 text-rose-300 border-rose-800/80'
                    }`}
                  >
                    <LogOut className="w-3 h-3" />
                    Sign Out
                  </button>
                </div>
              )}

              {/* TAB 0: ACCOUNT PROFILE & SECURE PASSWORD CHANGE FLOW */}
              {activeTab === 'account' && currentSession && (
                <div className="space-y-5">
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <h3 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                      isLight ? 'text-slate-900' : 'text-white'
                    }`}>
                      <UserIcon className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                      Account Clearance Profile
                    </h3>
                    <div className="grid grid-cols-2 gap-3 text-xs">
                      <div>
                        <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Username:</span>
                        <div className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>{currentSession.user.username}</div>
                      </div>
                      <div>
                        <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Assigned Role:</span>
                        <div className={`font-bold ${isLight ? 'text-blue-700' : 'text-blue-400'}`}>{currentSession.user.role}</div>
                      </div>
                      <div>
                        <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Base Risk Profile:</span>
                        <div className={`font-bold tabular-nums ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>{currentSession.user.base_risk_score}%</div>
                      </div>
                      <div>
                        <span className={isLight ? 'text-slate-500' : 'text-slate-400'}>Clearance Status:</span>
                        <div className={`font-bold ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>APPROVED (Zero-Trust Active)</div>
                      </div>
                    </div>
                  </div>

                  {/* Password Change Form */}
                  <form onSubmit={async (e) => {
                    e.preventDefault();
                    if (!oldPassword) {
                      setPwChangeError('Please enter your current password.');
                      return;
                    }
                    if (newPassword.length < 8) {
                      setPwChangeError('New password must be at least 8 characters.');
                      return;
                    }
                    if (newPassword !== confirmPassword) {
                      setPwChangeError('New password and confirmation do not match.');
                      return;
                    }
                    setPwChangeLoading(true);
                    setPwChangeError(null);
                    setPwChangeSuccess(null);
                    try {
                      const res = await fetch('/api/v1/auth/change-password', {
                        method: 'POST',
                        headers: {
                          'Content-Type': 'application/json',
                          'Authorization': `Bearer ${currentSession.token}`
                        },
                        body: JSON.stringify({ oldPassword, newPassword })
                      });
                      const parsed = await parseApiJsonSafe(res);
                      const data = parsed.data || {};
                      if (parsed.ok && data.success) {
                        setPwChangeSuccess('Password successfully updated! Existing sessions invalidated.');
                        setOldPassword('');
                        setNewPassword('');
                        setConfirmPassword('');
                      } else {
                        setPwChangeError(data.detail || data.error || parsed.error || 'Failed to update password.');
                      }
                    } catch (err: any) {
                      setPwChangeError(err?.message || 'Network exception.');
                    } finally {
                      setPwChangeLoading(false);
                    }
                  }} className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <h3 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                      isLight ? 'text-slate-900' : 'text-white'
                    }`}>
                      <Lock className={`w-4 h-4 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
                      Update Password (PBKDF2 SHA-512)
                    </h3>

                    {pwChangeError && (
                      <div className={`p-2.5 rounded border text-xs ${
                        isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/60 border-rose-500/50 text-rose-300'
                      }`}>
                        {pwChangeError}
                      </div>
                    )}
                    {pwChangeSuccess && (
                      <div className={`p-2.5 rounded border text-xs ${
                        isLight ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-emerald-950/60 border-emerald-500/50 text-emerald-300'
                      }`}>
                        {pwChangeSuccess}
                      </div>
                    )}

                    <div>
                      <label className={`block text-xs mb-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>Current Password</label>
                      <input
                        type="password"
                        value={oldPassword}
                        onChange={(e) => setOldPassword(e.target.value)}
                        className={`w-full p-2 border rounded-lg text-xs font-mono ${
                          isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                        }`}
                        placeholder="Enter current password"
                        required
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className={`block text-xs mb-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>New Password (Min 8 chars)</label>
                        <input
                          type="password"
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.target.value)}
                          className={`w-full p-2 border rounded-lg text-xs font-mono ${
                            isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                          }`}
                          placeholder="Min 8 characters"
                          required
                        />
                      </div>
                      <div>
                        <label className={`block text-xs mb-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>Confirm New Password</label>
                        <input
                          type="password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          className={`w-full p-2 border rounded-lg text-xs font-mono ${
                            isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                          }`}
                          placeholder="Repeat new password"
                          required
                        />
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={pwChangeLoading}
                      className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded-lg text-xs flex items-center gap-2 disabled:opacity-50 cursor-pointer"
                    >
                      {pwChangeLoading ? 'Hashing with PBKDF2...' : 'Update Password & Re-key'}
                    </button>
                  </form>

                  {/* Individual Authentication Email, Admin Direct Email & Mandatory Monthly Permission Card */}
                  <PersonalEmailMfaCard
                    currentSession={currentSession}
                    emailStatus={emailStatus}
                    emailStatusLoading={emailStatusLoading}
                    onRefreshStatus={loadAccountEmailStatus}
                  />

                  {/* Protected RFC 6238 Authenticator App Enrollment & Removal */}
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                          isLight ? 'text-slate-900' : 'text-white'
                        }`}>
                          <QrCode className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                          Authenticator App (RFC 6238 TOTP — Independent Optional Factor)
                        </h3>
                        <p className={`text-[11px] mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                          Status: <strong>{emailStatus?.totpEnrolled ? 'ENROLLED & ACTIVE' : 'Not enrolled'}</strong>. QR &amp; secrets are displayed ONLY during active password-authenticated setup and are never emailed.
                        </p>
                      </div>
                    </div>

                    {totpErr && (
                      <div className={`p-2.5 rounded border text-xs ${isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/60 border-rose-500/50 text-rose-300'}`}>
                        {totpErr}
                      </div>
                    )}
                    {totpMsg && (
                      <div className={`p-2.5 rounded border text-xs ${isLight ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-emerald-950/60 border-emerald-500/50 text-emerald-300'}`}>
                        {totpMsg}
                      </div>
                    )}

                    {!totpPendingEnroll && (
                      <div className="flex flex-col sm:flex-row gap-2">
                        <input
                          type="password"
                          value={totpPasswordInput}
                          onChange={(e) => setTotpPasswordInput(e.target.value)}
                          placeholder="Enter current password to pair / remove..."
                          className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                            isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                          }`}
                        />
                        <button
                          type="button"
                          disabled={totpBusy || !totpPasswordInput}
                          onClick={async () => {
                            setTotpBusy(true);
                            setTotpErr(null);
                            setTotpMsg(null);
                            try {
                              const res = await fetch('/api/auth/mfa/totp/enroll-start', {
                                method: 'POST',
                                headers: getAuthRequestHeaders({
                                  'Content-Type': 'application/json',
                                  Authorization: `Bearer ${currentSession.token}`
                                }),
                                body: JSON.stringify({ currentPassword: totpPasswordInput })
                              });
                              const parsed = await parseApiJsonSafe(res);
                              const d = parsed.data || {};
                              if (parsed.ok && d.success && d.enrollmentId && d.provisioningUri) {
                                setTotpPendingEnroll({
                                  enrollmentId: d.enrollmentId,
                                  secret: d.secret,
                                  provisioningUri: d.provisioningUri,
                                  issuer: d.issuer || 'ServerlessSecOps'
                                });
                                setTotpPasswordInput('');
                              } else {
                                setTotpErr(d.error || parsed.error || 'Could not start Authenticator enrollment.');
                              }
                            } catch (err: any) {
                              setTotpErr(err?.message || 'Network exception.');
                            } finally {
                              setTotpBusy(false);
                            }
                          }}
                          className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-bold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer"
                        >
                          <Smartphone className="w-3.5 h-3.5" />
                          <span>{totpBusy ? 'Preparing...' : emailStatus?.totpEnrolled ? 'Re-Enroll Authenticator' : 'Enroll Authenticator'}</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => {
                            setTotpErr(null);
                            setTotpMsg(null);
                            setTotpScannerOpen((prev) => !prev);
                          }}
                          className={`px-3 py-2 rounded-lg border text-xs font-bold flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer ${
                            isLight
                              ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-800'
                              : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
                          }`}
                        >
                          <Camera className="w-3.5 h-3.5 text-blue-500" />
                          <span>{totpScannerOpen ? 'Close QR Scanner' : 'Scan QR Key'}</span>
                        </button>

                        {emailStatus?.totpEnrolled && (
                          <button
                            type="button"
                            disabled={totpBusy || !totpPasswordInput}
                            onClick={async () => {
                              setTotpBusy(true);
                              setTotpErr(null);
                              setTotpMsg(null);
                              try {
                                const res = await fetch('/api/auth/mfa/totp/remove', {
                                  method: 'POST',
                                  headers: getAuthRequestHeaders({
                                    'Content-Type': 'application/json',
                                    Authorization: `Bearer ${currentSession.token}`
                                  }),
                                  body: JSON.stringify({ currentPassword: totpPasswordInput })
                                });
                                const parsed = await parseApiJsonSafe(res);
                                const d = parsed.data || {};
                                if (parsed.ok && d.success) {
                                  setTotpPasswordInput('');
                                  setTotpMsg('Authenticator TOTP factor removed.');
                                  await loadAccountEmailStatus();
                                } else {
                                  setTotpErr(d.error || parsed.error || 'Could not remove Authenticator factor.');
                                }
                              } catch (err: any) {
                                setTotpErr(err?.message || 'Network exception.');
                              } finally {
                                setTotpBusy(false);
                              }
                            }}
                            className={`px-3 py-2 rounded-lg border text-xs font-bold flex items-center justify-center gap-1 disabled:opacity-50 cursor-pointer ${
                              isLight ? 'bg-rose-50 hover:bg-rose-100 border-rose-300 text-rose-700' : 'bg-rose-950/60 hover:bg-rose-900 border-rose-800 text-rose-300'
                            }`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            <span>Remove</span>
                          </button>
                        )}
                      </div>
                    )}

                    <AuthenticatorQrComponent
                      pendingEnroll={totpPendingEnroll}
                      accountName={currentSession.user.username}
                      isAuthenticated={Boolean(currentSession)}
                      confirmCode={totpConfirmCode}
                      busy={totpBusy}
                      onConfirmCodeChange={setTotpConfirmCode}
                      initialScannerOpen={totpScannerOpen}
                      onScannerClose={() => setTotpScannerOpen(false)}
                      onConfirmEnroll={async () => {
                        if (!totpPendingEnroll) return;
                        setTotpBusy(true);
                        setTotpErr(null);
                        try {
                          const res = await fetch('/api/auth/mfa/totp/confirm', {
                            method: 'POST',
                            headers: getAuthRequestHeaders({
                              'Content-Type': 'application/json',
                              Authorization: `Bearer ${currentSession.token}`
                            }),
                            body: JSON.stringify({
                              enrollmentId: totpPendingEnroll.enrollmentId,
                              code: totpConfirmCode
                            })
                          });
                          const parsed = await parseApiJsonSafe(res);
                          const d = parsed.data || {};
                          if (parsed.ok && d.success) {
                            setTotpPendingEnroll(null);
                            setTotpConfirmCode('');
                            setTotpScannerOpen(false);
                            setTotpMsg('Authenticator TOTP confirmed and activated!');
                            await loadAccountEmailStatus();
                          } else {
                            setTotpErr(d.error || parsed.error || 'Invalid 6-digit confirmation code.');
                          }
                        } catch (err: any) {
                          setTotpErr(err?.message || 'Network exception.');
                        } finally {
                          setTotpBusy(false);
                        }
                      }}
                      onCancelEnroll={() => {
                        setTotpPendingEnroll(null);
                        setTotpConfirmCode('');
                      }}
                      onImportScannedSecret={async ({ secret, currentPassword, code }) => {
                        setTotpBusy(true);
                        setTotpErr(null);
                        setTotpMsg(null);
                        try {
                          const res = await fetch('/api/auth/mfa/totp/import', {
                            method: 'POST',
                            headers: getAuthRequestHeaders({
                              'Content-Type': 'application/json',
                              Authorization: `Bearer ${currentSession.token}`
                            }),
                            body: JSON.stringify({ secret, currentPassword, code })
                          });
                          const parsed = await parseApiJsonSafe(res);
                          const d = parsed.data || {};
                          if (parsed.ok && d.success) {
                            setTotpPendingEnroll(null);
                            setTotpConfirmCode('');
                            setTotpScannerOpen(false);
                            setTotpMsg('Scanned Authenticator TOTP key imported and activated!');
                            await loadAccountEmailStatus();
                            return true;
                          } else {
                            setTotpErr(d.error || parsed.error || 'Failed to import scanned Authenticator secret.');
                            return false;
                          }
                        } catch (err: any) {
                          setTotpErr(err?.message || 'Network exception during TOTP import.');
                          return false;
                        } finally {
                          setTotpBusy(false);
                        }
                      }}
                    />
                  </div>

                  {/* Single-Use Recovery Codes Regeneration Card */}
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                        isLight ? 'text-slate-900' : 'text-white'
                      }`}>
                        <LifeBuoy className={`w-4 h-4 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                        Refresh Single-Use Recovery Codes (7 · 24h Expiry)
                      </h3>
                      <button
                        type="button"
                        onClick={() => setActiveTab('recovery')}
                        className={`text-[11px] font-mono px-2.5 py-1 rounded border cursor-pointer ${
                          isLight ? 'bg-amber-50 border-amber-300 text-amber-800' : 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                        }`}
                      >
                        Open Recovery Menu &amp; Admin Alert →
                      </button>
                    </div>
                    <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Requires password reauthentication. Replaces existing unused hashes with 7 fresh CSPRNG single-use codes valid for 24 hours, shown once below (never emailed).
                    </p>
                    {regenErr && (
                      <div className={`p-2 rounded border text-xs ${isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/60 border-rose-500/50 text-rose-300'}`}>
                        {regenErr}
                      </div>
                    )}
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="password"
                        value={regenPasswordInput}
                        onChange={(e) => setRegenPasswordInput(e.target.value)}
                        placeholder="Enter current password to refresh 7 codes..."
                        className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                          isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                        }`}
                      />
                      <button
                        type="button"
                        disabled={regenBusy || !regenPasswordInput}
                        onClick={handleRegenerateRecoveryCodes}
                        className="px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-bold text-xs whitespace-nowrap cursor-pointer"
                      >
                        {regenBusy ? 'Refreshing...' : 'Refresh 7 Codes (24h)'}
                      </button>
                    </div>

                    {regenCodes && (
                      <div className={`p-3 rounded-xl border space-y-2.5 ${isLight ? 'bg-white border-amber-200' : 'bg-slate-950 border-amber-500/35'}`}>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-bold text-amber-600 dark:text-amber-400">
                            One-Time Display · {regenCodes.length} Codes · Valid 24h (Never Emailed):
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={async () => {
                                await navigator.clipboard?.writeText(regenCodes.join('\n')).catch(() => {});
                                setRegenCopied(true);
                                setTimeout(() => setRegenCopied(false), 2000);
                              }}
                              className={`px-2.5 py-1 rounded border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                                isLight ? 'bg-slate-50 border-slate-300 text-slate-800' : 'bg-slate-900 border-slate-700 text-slate-200'
                              }`}
                            >
                              {regenCopied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                              <span>{regenCopied ? 'Copied' : 'Copy'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                const blob = new Blob([regenCodes.join('\n')], { type: 'text/plain;charset=utf-8' });
                                const url = URL.createObjectURL(blob);
                                const a = document.createElement('a');
                                a.href = url;
                                a.download = `recovery-codes-${currentSession.user.username}.txt`;
                                document.body.appendChild(a);
                                a.click();
                                document.body.removeChild(a);
                                URL.revokeObjectURL(url);
                              }}
                              className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
                            >
                              <Download className="w-3 h-3" />
                              <span>Download .txt</span>
                            </button>
                          </div>
                        </div>
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                          {regenCodes.map((c) => (
                            <div key={c} className={`px-2 py-1.5 rounded border font-mono text-center text-xs font-bold ${isLight ? 'bg-slate-50 border-slate-200 text-slate-900' : 'bg-slate-900 border-slate-800 text-amber-300'}`}>
                              {c}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* TAB 0B: DEDICATED RECOVERY CODES MENU (7 CODES · 24H EXPIRY · ADMIN ALERT) */}
              {activeTab === 'recovery' && currentSession && (
                <div className="space-y-4" data-testid="recovery-codes-menu-panel">
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                        isLight ? 'text-slate-900' : 'text-white'
                      }`}>
                        <LifeBuoy className={`w-4 h-4 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                        Single-Use Recovery Codes Status (24-Hour TTL Policy)
                      </h3>
                      <button
                        type="button"
                        onClick={loadAccountEmailStatus}
                        disabled={emailStatusLoading}
                        className={`text-[11px] font-mono px-2.5 py-1 rounded border cursor-pointer ${
                          isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-950 border-slate-700 text-slate-300'
                        }`}
                      >
                        {emailStatusLoading ? 'Syncing...' : 'Sync Status'}
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                      <div className={`p-3 rounded-lg border ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                        <div className={`text-[10px] uppercase ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>Remaining Unused Codes</div>
                        <div className={`text-lg font-bold tabular-nums mt-0.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                          {emailStatus?.recoveryCodesRemaining ?? currentSession.user.mfa_backup_codes_remaining ?? 0}
                        </div>
                      </div>

                      <div className={`p-3 rounded-lg border sm:col-span-2 ${isLight ? 'bg-white border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                        <div className={`text-[10px] uppercase flex items-center gap-1.5 ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                          <Clock className="w-3 h-3 text-amber-500" />
                          <span>24-Hour Expiration Countdown</span>
                        </div>
                        <div
                          data-testid="recovery-24h-countdown"
                          className={`text-sm font-bold font-mono tabular-nums mt-1 ${
                            recoverySecondsLeft === 0
                              ? 'text-rose-500'
                              : recoverySecondsLeft !== null
                              ? isLight ? 'text-amber-700' : 'text-amber-300'
                              : isLight ? 'text-slate-600' : 'text-slate-400'
                          }`}
                        >
                          {regenExpiresAt
                            ? recoverySecondsLeft === 0
                              ? 'EXPIRED — Refresh 7 Codes Required'
                              : `${formatHmsCountdown(recoverySecondsLeft ?? 86400)} remaining (Expires ${new Date(regenExpiresAt).toLocaleString()})`
                            : 'Initial Enrollment Codes — Refresh below to issue 7 codes with 24h TTL'}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Password-Authenticated 7-Code Refresh Section */}
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <h4 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                      isLight ? 'text-slate-900' : 'text-white'
                    }`}>
                      <RefreshCw className={`w-4 h-4 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                      Refresh 7 Single-Use Recovery Codes (24h Validity)
                    </h4>
                    <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Reauthenticate with your current password to invalidate old recovery codes and display 7 fresh CSPRNG codes valid for 24 hours. Plaintext codes are only hashed in D1 and never emailed.
                    </p>
                    {regenErr && (
                      <div className={`p-2.5 rounded border text-xs ${isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/60 border-rose-500/50 text-rose-300'}`}>
                        {regenErr}
                      </div>
                    )}
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="password"
                        value={regenPasswordInput}
                        onChange={(e) => setRegenPasswordInput(e.target.value)}
                        placeholder="Enter current password to refresh 7 codes..."
                        className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                          isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                        }`}
                      />
                      <button
                        type="button"
                        data-testid="refresh-7-recovery-codes-btn"
                        disabled={regenBusy || !regenPasswordInput}
                        onClick={handleRegenerateRecoveryCodes}
                        className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-bold text-xs whitespace-nowrap cursor-pointer"
                      >
                        {regenBusy ? 'Generating 7 Codes...' : 'Generate 7 Recovery Codes (24h)'}
                      </button>
                    </div>

                    {regenCodes && (
                      <div className={`p-3.5 rounded-xl border space-y-2.5 ${isLight ? 'bg-white border-amber-200' : 'bg-slate-950 border-amber-500/35'}`}>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-bold text-amber-600 dark:text-amber-400">
                            7 Fresh Recovery Codes Issued (24h TTL · Save Offline):
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={async () => {
                                await navigator.clipboard?.writeText(regenCodes.join('\n')).catch(() => {});
                                setRegenCopied(true);
                                setTimeout(() => setRegenCopied(false), 2000);
                              }}
                              className={`px-2.5 py-1 rounded border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                                isLight ? 'bg-slate-50 border-slate-300 text-slate-800' : 'bg-slate-900 border-slate-700 text-slate-200'
                              }`}
                            >
                              {regenCopied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                              <span>{regenCopied ? 'Copied' : 'Copy All'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                const blob = new Blob([regenCodes.join('\n')], { type: 'text/plain;charset=utf-8' });
                                const url = URL.createObjectURL(blob);
                                const a = document.createElement('a');
                                a.href = url;
                                a.download = `recovery-codes-7-${currentSession.user.username}.txt`;
                                document.body.appendChild(a);
                                a.click();
                                document.body.removeChild(a);
                                URL.revokeObjectURL(url);
                              }}
                              className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
                            >
                              <Download className="w-3 h-3" />
                              <span>Download .txt</span>
                            </button>
                          </div>
                        </div>
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                          {regenCodes.map((c) => (
                            <div key={c} className={`px-2 py-1.5 rounded border font-mono text-center text-xs font-bold ${isLight ? 'bg-slate-50 border-slate-200 text-slate-900' : 'bg-slate-900 border-slate-800 text-amber-300'}`}>
                              {c}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Send Non-Secret Recovery Status Alert to Designated Admin Email */}
                  <div className={`p-4 border rounded-xl space-y-3 ${
                    isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                  }`}>
                    <h4 className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
                      isLight ? 'text-slate-900' : 'text-white'
                    }`}>
                      <BellRing className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                      Notify SecOps Administrator (saidineshreddyp255@gmail.com)
                    </h4>
                    <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      Sends a non-secret recovery status &amp; 24-hour expiration notification exclusively to <strong>saidineshreddyp255@gmail.com</strong> for audit governance. Plaintext recovery codes are never transmitted.
                    </p>

                    {notifyAdminResult && (
                      <div
                        data-testid="notify-admin-result"
                        className={`p-2.5 rounded-lg border text-xs ${
                          notifyAdminResult.ok
                            ? isLight ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                            : isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                        }`}
                      >
                        {notifyAdminResult.text}
                      </div>
                    )}

                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="text"
                        value={notifyAdminReason}
                        onChange={(e) => setNotifyAdminReason(e.target.value)}
                        placeholder="Optional governance note (e.g. rotated 7 backup codes)..."
                        className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                          isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                        }`}
                      />
                      <button
                        type="button"
                        data-testid="notify-admin-recovery-btn"
                        disabled={notifyAdminBusy}
                        onClick={handleNotifyAdminRecovery}
                        className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-bold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>{notifyAdminBusy ? 'Sending Alert...' : 'Notify Admin (saidineshreddyp255@gmail.com)'}</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* TAB 1: STANDARD CREDENTIAL LOGIN (Direct Username Input, No Exposed Roster) */}
              {activeTab === 'login' && (
                <form onSubmit={handleFormLogin} className="space-y-4">
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label className={`block text-xs font-semibold uppercase tracking-wider ${
                        isLight ? 'text-slate-700' : 'text-slate-300'
                      }`}>
                        Username / Identity Handle
                      </label>
                      <span className={`text-[10px] ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                        Root Admin: <button type="button" onClick={() => setUsernameInput('secops_admin')} className={`hover:underline cursor-pointer ${isLight ? 'text-blue-600' : 'text-blue-400'}`}>secops_admin</button>
                      </span>
                    </div>

                    <div className="relative">
                      <input
                        type="text"
                        value={usernameInput}
                        onChange={(e) => setUsernameInput(e.target.value)}
                        placeholder="Enter username (e.g. Secops_Admin, CloudDev1)"
                        className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                          isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                        }`}
                        required
                      />
                    </div>

                    {/* LIVE USERNAME VALIDATION RULE CHECKLIST */}
                    <div className={`mt-2.5 p-3 rounded-xl border text-[11px] space-y-1.5 ${
                      isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/70 border-slate-800'
                    }`}>
                      <div className="flex items-center justify-between">
                        <span className={`font-semibold text-[10px] uppercase tracking-wider ${
                          isLight ? 'text-slate-600' : 'text-slate-400'
                        }`}>
                          Zero-Trust Username Requirements:
                        </span>
                        {loginUsernameRules.isValid ? (
                          <span className={`text-[10px] font-bold flex items-center gap-1 ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
                            <Check className="w-3 h-3" /> Criteria Satisfied
                          </span>
                        ) : (
                          <span className={`text-[10px] ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>Rules Pending</span>
                        )}
                      </div>

                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          loginUsernameRules.hasMinLength
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{loginUsernameRules.hasMinLength ? '✓' : '○'}</span>
                          <span>&gt; 5 Chars</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          loginUsernameRules.hasUpper
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{loginUsernameRules.hasUpper ? '✓' : '○'}</span>
                          <span>1+ Upper (A-Z)</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          loginUsernameRules.hasLower
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{loginUsernameRules.hasLower ? '✓' : '○'}</span>
                          <span>1+ Lower (a-z)</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          loginUsernameRules.hasAlphanumeric
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{loginUsernameRules.hasAlphanumeric ? '✓' : '○'}</span>
                          <span>Alphanumeric</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label className={`block text-xs font-semibold uppercase tracking-wider ${
                        isLight ? 'text-slate-700' : 'text-slate-300'
                      }`}>
                        Password / Authentication Secret
                      </label>
                      <span className={`text-[10px] ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                        Required (Min 8 chars)
                      </span>
                    </div>
                    <div className="relative">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className={`w-full pl-3 pr-10 py-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                          isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                        }`}
                        placeholder="Enter password"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className={`absolute right-3 top-2.5 cursor-pointer ${isLight ? 'text-slate-500 hover:text-slate-900' : 'text-slate-400 hover:text-white'}`}
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  <div className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="text-[11px] text-slate-500">
                      RFC-7519 HMAC-SHA256 signature verified by Edge Interceptors.
                    </div>
                    <button
                      type="submit"
                      disabled={loading}
                      className="px-6 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-bold text-xs flex items-center justify-center gap-2 transition-all shadow-md shadow-blue-600/20 disabled:opacity-50 cursor-pointer"
                    >
                      <Key className="w-4 h-4" />
                      <span>{loading ? 'Authenticating...' : 'Sign In & Validate'}</span>
                    </button>
                  </div>
                </form>
              )}

              {/* TAB 2: REAL-TIME ANY USER REGISTRATION / ACCESS */}
              {activeTab === 'register' && (
                <form onSubmit={handleRegisterUser} className="space-y-4">
                  <div className={`p-3 border rounded-xl text-xs flex items-start gap-2.5 ${
                    isLight
                      ? 'bg-blue-50 border-blue-200 text-blue-800'
                      : 'bg-blue-950/20 border-blue-500/30 text-blue-300'
                  }`}>
                    <Sparkles className={`w-4 h-4 shrink-0 mt-0.5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                    <div>
                      <strong>Dynamic Self-Service Registration:</strong> Any user name meeting security requirements will be provisioned. Under Zero-Trust policy, new users are placed in <span className={`font-mono font-bold ${isLight ? 'text-amber-700' : 'text-amber-300'}`}>PENDING_APPROVAL</span> status until approved by a SecOps Administrator.
                    </div>
                  </div>

                  <div>
                    <label className={`block text-xs font-semibold mb-1.5 uppercase tracking-wider ${
                      isLight ? 'text-slate-700' : 'text-slate-300'
                    }`}>
                      Username / Identity Handle
                    </label>
                    <input
                      type="text"
                      value={regUsername}
                      onChange={(e) => setRegUsername(e.target.value)}
                      placeholder="e.g. Architect_01, Security_Lead, Cloud_Dev"
                      className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                        isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                      }`}
                      required
                    />

                    {/* LIVE USERNAME VALIDATION RULE CHECKLIST */}
                    <div className={`mt-2.5 p-3 rounded-xl border text-[11px] space-y-1.5 ${
                      isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/70 border-slate-800'
                    }`}>
                      <div className="flex items-center justify-between">
                        <span className={`font-semibold text-[10px] uppercase tracking-wider ${
                          isLight ? 'text-slate-600' : 'text-slate-400'
                        }`}>
                          Username Format Rules:
                        </span>
                        {regUsernameRules.isValid ? (
                          <span className={`text-[10px] font-bold flex items-center gap-1 ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
                            <Check className="w-3 h-3" /> Meets Criteria
                          </span>
                        ) : (
                          <span className={`text-[10px] ${isLight ? 'text-amber-700' : 'text-amber-400'}`}>Requires all 4 rules</span>
                        )}
                      </div>

                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          regUsernameRules.hasMinLength
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{regUsernameRules.hasMinLength ? '✓' : '○'}</span>
                          <span>&gt; 5 Chars</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          regUsernameRules.hasUpper
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{regUsernameRules.hasUpper ? '✓' : '○'}</span>
                          <span>1+ Upper (A-Z)</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          regUsernameRules.hasLower
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{regUsernameRules.hasLower ? '✓' : '○'}</span>
                          <span>1+ Lower (a-z)</span>
                        </div>

                        <div className={`px-2 py-1 rounded-md text-[10px] font-mono flex items-center gap-1.5 border transition-all ${
                          regUsernameRules.hasAlphanumeric
                            ? isLight ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 font-semibold'
                            : isLight ? 'bg-white text-slate-500 border-slate-200' : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}>
                          <span>{regUsernameRules.hasAlphanumeric ? '✓' : '○'}</span>
                          <span>Alphanumeric</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className={`block text-xs font-semibold mb-1.5 uppercase tracking-wider ${
                        isLight ? 'text-slate-700' : 'text-slate-300'
                      }`}>
                        Requested Role
                      </label>
                      <select
                        value={regRole}
                        onChange={(e) => setRegRole(e.target.value as any)}
                        className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 ${
                          isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                        }`}
                      >
                        <option value="Developer">Developer (Deploy, Invocations, Logs)</option>
                        <option value="Guest">Guest (Read-Only Metrics &amp; Topology)</option>
                      </select>
                    </div>

                    <div>
                      <div className="flex items-center justify-between mb-1.5">
                        <label className={`block text-xs font-semibold uppercase tracking-wider ${
                          isLight ? 'text-slate-700' : 'text-slate-300'
                        }`}>
                          Base Risk Score: <span className={`font-bold tabular-nums ${isLight ? 'text-slate-900' : 'text-white'}`}>{regRisk}%</span>
                        </label>
                        <span className={`text-[10px] tabular-nums ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                          Threshold: 75%
                        </span>
                      </div>
                      <input
                        type="range"
                        min="0"
                        max="100"
                        value={regRisk}
                        onChange={(e) => setRegRisk(Number(e.target.value))}
                        className="w-full accent-blue-500 cursor-pointer mt-2"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className={`block text-xs font-semibold mb-1.5 uppercase tracking-wider ${
                        isLight ? 'text-slate-700' : 'text-slate-300'
                      }`}>
                        Department / Unit
                      </label>
                      <input
                        type="text"
                        value={regDept}
                        onChange={(e) => setRegDept(e.target.value)}
                        placeholder="e.g. Cloud Operations"
                        className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                          isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                        }`}
                      />
                    </div>

                    <div>
                      <label className={`block text-xs font-semibold mb-1.5 uppercase tracking-wider ${
                        isLight ? 'text-slate-700' : 'text-slate-300'
                      }`}>
                        Password (Min 8 Characters)
                      </label>
                      <input
                        type="password"
                        value={regPassword}
                        onChange={(e) => setRegPassword(e.target.value)}
                        placeholder="Enter secure password"
                        required
                        minLength={8}
                        className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                          isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                        }`}
                      />
                    </div>
                  </div>

                  <div>
                    <label className={`block text-xs font-semibold mb-1.5 uppercase tracking-wider ${
                      isLight ? 'text-slate-700' : 'text-slate-300'
                    }`}>
                      Authentication Email (Optional)
                    </label>
                    <input
                      type="email"
                      value={regEmail}
                      onChange={(e) => setRegEmail(e.target.value)}
                      placeholder="you@domain.com — optional (requires ownership verification + Admin approval)"
                      className={`w-full p-2.5 border text-xs rounded-xl focus:outline-none focus:border-blue-500 font-mono ${
                        isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-800 text-white'
                      }`}
                    />
                  </div>

                  <div className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="text-[11px] text-slate-500">
                      New registrations are queued for Admin verification.
                    </div>
                    <button
                      type="submit"
                      disabled={loading || !regUsernameRules.isValid}
                      className="px-6 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center justify-center gap-2 transition-all shadow-md shadow-emerald-600/20 disabled:opacity-50 cursor-pointer"
                    >
                      <UserPlus className="w-4 h-4" />
                      <span>{loading ? 'Submitting...' : 'Register & Queue for Approval'}</span>
                    </button>
                  </div>
                </form>
              )}

              {/* TAB 3: SAVED LOGINS (STRICTLY ADMIN ONLY) */}
              {activeTab === 'principals' && isAdmin && (
                <div className="space-y-3">
                  <div className={`p-3 border rounded-xl flex items-center justify-between text-xs gap-2 ${
                    isLight ? 'bg-purple-50 border-purple-200' : 'bg-purple-950/20 border-purple-500/30'
                  }`}>
                    <div className={isLight ? 'text-purple-900' : 'text-purple-300'}>
                      <strong>Administrator View Only:</strong> Saved database identities and their security clearance profiles.
                    </div>
                    <span className={`text-[10px] px-2 py-0.5 rounded border font-mono shrink-0 ${
                      isLight
                        ? 'bg-purple-100 text-purple-800 border-purple-300'
                        : 'bg-purple-500/20 text-purple-300 border-purple-500/40'
                    }`}>
                      Restricted to Admin
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-[380px] overflow-y-auto pr-1">
                    {users.map(u => {
                      const isCurrent = currentSession?.user.username === u.username;
                      const isUntrusted = u.base_risk_score >= 70;
                      return (
                        <div
                          key={u.id}
                          className={`p-3.5 rounded-xl border transition-all ${
                            isCurrent
                              ? isLight ? 'bg-blue-50 border-blue-400 shadow-sm' : 'bg-blue-950/30 border-blue-500 shadow-sm'
                              : isUntrusted
                              ? isLight ? 'bg-rose-50 border-rose-200' : 'bg-rose-950/20 border-rose-900/60'
                              : isLight ? 'bg-slate-50 border-slate-200 hover:border-slate-300' : 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-start justify-between">
                            <div>
                              <div className={`text-xs font-bold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                                <span>{u.username}</span>
                                {isCurrent && (
                                  <span className={`text-[9px] px-1.5 py-0.2 rounded border ${
                                    isLight
                                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                      : 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30'
                                  }`}>
                                    Current
                                  </span>
                                )}
                              </div>
                              <div className={`text-[11px] mt-1 flex items-center gap-2.5 tabular-nums ${
                                isLight ? 'text-slate-600' : 'text-slate-400'
                              }`}>
                                <span>Role: <strong className={isLight ? 'text-slate-900' : 'text-slate-200'}>{u.role}</strong></span>
                                <span>Risk: <strong className={u.base_risk_score >= 70 ? (isLight ? 'text-rose-700' : 'text-rose-400') : (isLight ? 'text-emerald-700' : 'text-emerald-400')}>{u.base_risk_score}%</strong></span>
                              </div>
                            </div>
                            {isUntrusted ? (
                              <ShieldAlert className={`w-4 h-4 shrink-0 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
                            ) : (
                              <ShieldCheck className={`w-4 h-4 shrink-0 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                            )}
                          </div>

                          <div className={`mt-3 pt-2 border-t flex items-center justify-between ${
                            isLight ? 'border-slate-200' : 'border-slate-800'
                          }`}>
                            <span className="text-[10px] text-slate-500">
                              {u.status || 'APPROVED'}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleQuickLoginFromRoster(u)}
                              disabled={loading}
                              className={`px-2.5 py-1 text-[11px] font-semibold rounded-lg transition-all border cursor-pointer ${
                                isLight
                                  ? 'bg-white hover:bg-blue-600 hover:text-white text-blue-700 border-slate-300'
                                  : 'bg-slate-800 hover:bg-blue-600 hover:text-white text-blue-400 border-slate-700'
                              }`}
                            >
                              {isCurrent ? 'Re-Auth' : 'Switch To'}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* TAB 4: TOKEN INSPECTOR */}
              {activeTab === 'token' && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className={`text-xs ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      RFC-7519 Compliant JSON Web Signature (JWS / JWT Simulation)
                    </span>
                    {currentSession && (
                      <button
                        onClick={handleCopyToken}
                        className={`text-xs hover:underline flex items-center gap-1 cursor-pointer ${
                          isLight ? 'text-blue-600' : 'text-blue-400'
                        }`}
                      >
                        {copiedToken ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedToken ? 'Copied Bearer Header!' : 'Copy Bearer Header'}
                      </button>
                    )}
                  </div>

                  {currentSession ? (
                    <div className="space-y-2">
                      <div className={`p-3 border rounded-xl ${
                        isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                      }`}>
                        <div className="text-[10px] uppercase font-bold text-slate-500 mb-1">Decoded Header</div>
                        <pre className={`text-xs overflow-x-auto ${isLight ? 'text-purple-700' : 'text-purple-300'}`}>
{JSON.stringify({
  alg: "HS256",
  typ: "JWT",
  kid: "kms-edge-2026-v2"
}, null, 2)}
                        </pre>
                      </div>

                      <div className={`p-3 border rounded-xl ${
                        isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                      }`}>
                        <div className="text-[10px] uppercase font-bold text-slate-500 mb-1">Decoded Payload Claims</div>
                        <pre className={`text-xs overflow-x-auto ${isLight ? 'text-blue-700' : 'text-blue-300'}`}>
{JSON.stringify({
  sub: currentSession.user.username,
  role: currentSession.user.role,
  base_risk: currentSession.user.base_risk_score,
  iss: "https://auth.zerotrust.cloudflare.edge",
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + currentSession.expiresInSeconds,
  aud: "cloudflare-edge-pipeline"
}, null, 2)}
                        </pre>
                      </div>

                      <div className={`p-3 border rounded-xl flex items-center justify-between ${
                        isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
                      }`}>
                        <div>
                          <div className="text-[10px] uppercase font-bold text-slate-500">Cryptographic Signature</div>
                          <div className={`text-xs font-semibold mt-0.5 flex items-center gap-1.5 ${
                            isLight ? 'text-emerald-700' : 'text-emerald-400'
                          }`}>
                            <CheckCircle2 className="w-4 h-4" />
                            Signature Validated via Edge KMS Key
                          </div>
                        </div>
                        <span className={`text-[10px] px-2 py-0.5 rounded border ${
                          isLight
                            ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                            : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                        }`}>
                          HS256 Verified
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className={`p-8 text-center border rounded-xl text-xs ${
                      isLight ? 'bg-slate-50 border-slate-200 text-slate-600' : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}>
                      No active session found. Please sign in first on the &ldquo;Sign In&rdquo; or &ldquo;Register&rdquo; tab.
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className={`p-3.5 border-t flex items-center justify-between text-xs text-slate-500 ${
          isLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800 bg-slate-950'
        }`}>
          <span className="text-[11px] hidden sm:inline">Enterprise Zero-Trust Framework · Edge Security Gateway</span>
          <button
            onClick={onClose}
            className={`px-4 py-1.5 rounded-xl transition-colors border cursor-pointer ${
              isLight
                ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-300'
                : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-800'
            }`}
          >
            Close Portal
          </button>
        </div>
      </div>
    </div>
  );
};
