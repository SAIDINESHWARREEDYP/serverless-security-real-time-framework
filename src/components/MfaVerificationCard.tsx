import React, { useState, useEffect, useRef } from 'react';
import {
  Mail,
  Smartphone,
  KeyRound,
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  Clock,
  RefreshCw,
  ArrowLeft,
  Lock,
  LifeBuoy,
  Eye,
  EyeOff
} from 'lucide-react';
import { MfaPendingChallenge, AuthSession } from '../types.ts';
import { QRCodeSVG } from 'qrcode.react';
import { getTotpRemainingSeconds } from '../utils/mfa.ts';
import { EmailMfaVerification } from './EmailMfaVerification.tsx';
import { useTheme } from '../context/ThemeContext.tsx';

interface MfaVerificationCardProps {
  challenge: MfaPendingChallenge;
  onVerifySuccess: (session: AuthSession) => void;
  onCancel: () => void;
  onAddTerminalLog?: (type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric', text: string) => void;
  variant?: 'page' | 'modal';
}

type MfaMethodTab = 'email_otp' | 'authenticator' | 'backup_code' | 'admin_secret';

export const MfaVerificationCard: React.FC<MfaVerificationCardProps> = ({
  challenge,
  onVerifySuccess,
  onCancel,
  onAddTerminalLog,
  variant = 'page'
}) => {
  const { isLight } = useTheme();

  const emailMfaAvailable = Boolean(challenge.emailMfaAvailable && challenge.emailMasked);
  const totpEnrolled = Boolean(challenge.totpEnrolled ?? challenge.totpAvailable);
  const adminSecretEligible = Boolean(
    Array.isArray(challenge.methods) &&
      challenge.methods.includes('admin_secret') &&
      challenge.username.toLowerCase() === 'secops_admin'
  );

  const [method, setMethod] = useState<MfaMethodTab>(() => {
    if (challenge.preferredMethod === 'email_otp' && emailMfaAvailable) return 'email_otp';
    if (challenge.preferredMethod === 'authenticator' && totpEnrolled) return 'authenticator';
    if (challenge.preferredMethod === 'admin_secret' && adminSecretEligible) return 'admin_secret';
    if (emailMfaAvailable) return 'email_otp';
    if (totpEnrolled) return 'authenticator';
    return 'backup_code';
  });

  // 6-digit input state shared across email_otp and authenticator
  const [digits, setDigits] = useState<string[]>(['', '', '', '', '', '']);
  const [recoveryCodeInput, setRecoveryCodeInput] = useState<string>('');
  const [adminSecretInput, setAdminSecretInput] = useState<string>('');
  const [showAdminSecret, setShowAdminSecret] = useState<boolean>(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [attemptsLeft, setAttemptsLeft] = useState<number>(challenge.attemptsLeft ?? 5);
  const [challengeSecondsLeft, setChallengeSecondsLeft] = useState<number>(challenge.expiresInSeconds || 300);

  const inputRefs = useRef<(HTMLInputElement | null)[]>([]);
  const recoveryInputRef = useRef<HTMLInputElement | null>(null);
  const adminSecretInputRef = useRef<HTMLInputElement | null>(null);

  // Reset verification state when a new MFA challenge starts
  useEffect(() => {
    setRecoveryCodeInput('');
    setAdminSecretInput('');
    setShowAdminSecret(false);
    setDigits(['', '', '', '', '', '']);
    setErrorMsg(null);
    setChallengeSecondsLeft(challenge.expiresInSeconds || 300);
  }, [challenge.mfaSessionId, challenge.expiresInSeconds]);

  // Live 5-minute MFA challenge TTL countdown
  useEffect(() => {
    const timer = setInterval(() => {
      setChallengeSecondsLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [challenge.mfaSessionId]);

  useEffect(() => {
    if (challenge.attemptsLeft !== undefined) {
      setAttemptsLeft(challenge.attemptsLeft);
    }
  }, [challenge.attemptsLeft]);

  const [totpSecondsLeft, setTotpSecondsLeft] = useState<number>(() => {
    const { secondsRemaining } = getTotpRemainingSeconds(challenge.clockOffsetSeconds || 0);
    return secondsRemaining;
  });

  useEffect(() => {
    const updateTotp = () => {
      const { secondsRemaining } = getTotpRemainingSeconds(challenge.clockOffsetSeconds || 0);
      setTotpSecondsLeft(secondsRemaining);
    };
    updateTotp();
    const timer = setInterval(updateTotp, 1000);
    return () => clearInterval(timer);
  }, [challenge.clockOffsetSeconds]);

  useEffect(() => {
    if (method === 'backup_code') {
      recoveryInputRef.current?.focus();
    } else if (method === 'admin_secret') {
      adminSecretInputRef.current?.focus();
    } else if (method === 'authenticator') {
      inputRefs.current[0]?.focus();
    }
  }, [method]);

  const handleDigitChange = (index: number, val: string) => {
    const clean = val.replace(/\D/g, '');
    if (!clean && val !== '') return;

    const newDigits = [...digits];
    if (clean.length > 1) {
      const chars = clean.slice(0, 6).split('');
      chars.forEach((c, i) => {
        if (index + i < 6) newDigits[index + i] = c;
      });
      setDigits(newDigits);
      const nextIdx = Math.min(5, index + chars.length);
      inputRefs.current[nextIdx]?.focus();
      return;
    }

    newDigits[index] = clean;
    setDigits(newDigits);

    if (clean && index < 5) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace' && !digits[index] && index > 0) {
      inputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowLeft' && index > 0) {
      inputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowRight' && index < 5) {
      inputRefs.current[index + 1]?.focus();
    } else if (e.key === 'Enter') {
      const fullCode = digits.join('');
      if (fullCode.length === 6) {
        submitVerification(fullCode);
      }
    }
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    const pasted = e.clipboardData.getData('text').trim();

    if (pasted.includes('-') || pasted.length >= 8) {
      setMethod('backup_code');
      setRecoveryCodeInput(pasted.toUpperCase());
      return;
    }

    const numericOnly = pasted.replace(/\D/g, '').slice(0, 6);
    if (!numericOnly) return;
    const newDigits = [...digits];
    for (let i = 0; i < 6; i++) {
      newDigits[i] = numericOnly[i] || '';
    }
    setDigits(newDigits);
    const targetIdx = Math.min(5, numericOnly.length);
    inputRefs.current[targetIdx]?.focus();

    if (numericOnly.length === 6) {
      submitVerification(numericOnly);
    }
  };

  const submitVerification = async (codeToVerify?: string) => {
    let cleanCode = '';

    if (method === 'backup_code') {
      cleanCode = (codeToVerify || recoveryCodeInput).trim().toUpperCase();
      if (cleanCode.replace(/[\s\-]/g, '').length < 8) {
        setErrorMsg('Please enter your 8-character single-use recovery code (format: XXXX-XXXX).');
        return;
      }
    } else if (method === 'admin_secret') {
      cleanCode = (codeToVerify ?? adminSecretInput).trim();
      if (cleanCode.length < 12) {
        setErrorMsg('Enter the server-configured Admin Secret Code (minimum 12 characters).');
        return;
      }
    } else if (method === 'email_otp') {
      const raw = (codeToVerify || digits.join('')).trim();
      cleanCode = raw.replace(/[\s\-]/g, '');
      if (cleanCode.length !== 6 || !/^\d{6}$/.test(cleanCode)) {
        setErrorMsg('Please enter the complete 6-digit verification code sent to your approved email.');
        return;
      }
    } else {
      const raw = (codeToVerify || digits.join('')).trim();
      cleanCode = raw.replace(/[\s\-]/g, '');
      if (cleanCode.length !== 6 || !/^\d{6}$/.test(cleanCode)) {
        setErrorMsg('Please enter the complete 6-digit code from your Authenticator app.');
        return;
      }
    }

    setLoading(true);
    setErrorMsg(null);

    try {
      const methodLabel =
        method === 'email_otp'
          ? 'EMAIL OTP'
          : method === 'backup_code'
          ? 'RECOVERY CODE'
          : method === 'admin_secret'
          ? 'ADMIN SECRET CODE'
          : 'AUTHENTICATOR TOTP';

      onAddTerminalLog?.('post', `[MFA] Verifying 2nd factor (${methodLabel}) for ${challenge.username}...`);

      const res = await fetch('/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mfaSessionId: challenge.mfaSessionId,
          mfaChallengeId: challenge.mfaSessionId,
          username: challenge.username,
          code: cleanCode,
          method
        })
      });

      const data = await res.json();

      if (!res.ok || !data.success) {
        const remaining = data.attemptsLeft !== undefined ? data.attemptsLeft : Math.max(0, attemptsLeft - 1);
        setAttemptsLeft(remaining);
        setErrorMsg(data.error || data.detail || `Invalid verification code. ${remaining} attempts remaining.`);
        if (data.locked || remaining <= 0) {
          onAddTerminalLog?.('error', `[MFA LOCKED] Challenge invalidated due to repeated failed entries.`);
        } else {
          onAddTerminalLog?.('alert', `[MFA MISMATCH] Verification failed for ${challenge.username}. ${remaining} attempts left.`);
        }
        setDigits(['', '', '', '', '', '']);
        if (method === 'admin_secret') {
          setAdminSecretInput('');
          adminSecretInputRef.current?.focus();
        } else if (method !== 'backup_code') {
          inputRefs.current[0]?.focus();
        }
        setLoading(false);
        return;
      }

      setErrorMsg(null);
      setAdminSecretInput('');
      onAddTerminalLog?.(
        'success',
        `[MFA VERIFIED] Factor 2 verified via ${methodLabel}. High-assurance JWT session issued.`
      );

      const session: AuthSession = {
        user: data.user,
        token: data.token,
        loginTime: new Date().toLocaleTimeString(),
        expiresInSeconds: data.expiresInSeconds || 3600,
        mfaMethod: data.mfaMethod || method
      };

      onVerifySuccess(session);
    } catch (err: any) {
      setErrorMsg(err?.message || 'Network exception during MFA verification.');
    } finally {
      setLoading(false);
    }
  };

  const isComplete =
    method === 'backup_code'
      ? recoveryCodeInput.trim().replace(/[\s\-]/g, '').length >= 8
      : method === 'admin_secret'
      ? adminSecretInput.trim().length >= 12
      : digits.every((d) => d !== '');

  const remainingCodesCount = challenge.recoveryCodesRemaining;

  return (
    <div className={`w-full ${variant === 'page' ? 'max-w-xl mx-auto my-6' : 'w-full'} font-sans`}>
      <div
        className={`rounded-2xl p-6 sm:p-7 shadow-2xl border space-y-5 animate-in fade-in zoom-in-95 ${
          isLight
            ? 'bg-white border-blue-300/80 shadow-slate-900/10'
            : 'glossy-panel border-blue-500/30'
        }`}
      >
        {/* Top Header */}
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={onCancel}
              className={`inline-flex items-center gap-1.5 text-xs transition-colors cursor-pointer ${
                isLight ? 'text-slate-600 hover:text-slate-950' : 'text-slate-400 hover:text-white'
              }`}
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Identity Selection</span>
            </button>

            <div
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-mono font-medium ${
                isLight
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Factor 1 (Password) Verified</span>
            </div>
          </div>

          <div className="text-center space-y-1.5 pt-1">
            <div
              className={`w-12 h-12 rounded-2xl border mx-auto flex items-center justify-center shadow-inner ${
                isLight
                  ? 'bg-blue-50 border-blue-200 text-blue-600'
                  : 'bg-blue-500/15 border-blue-500/30 text-blue-400'
              }`}
            >
              <ShieldCheck className="w-6 h-6" />
            </div>
            <h3 className={`text-xl font-bold tracking-tight ${isLight ? 'text-slate-900' : 'text-white'}`}>
              Multi-Factor Authentication
            </h3>
            <p className={`text-xs max-w-md mx-auto ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Select an enrolled Factor-2 verification method for{' '}
              <span className={`font-semibold ${isLight ? 'text-blue-700' : 'text-blue-400'}`}>{challenge.username}</span>{' '}
              before session clearance is issued.
            </p>
          </div>
        </div>

        {/* Identity Strip */}
        <div
          className={`p-3 rounded-xl border flex items-center justify-between text-xs ${
            isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/70 border-slate-800/80'
          }`}
        >
          <div className="flex items-center gap-2.5">
            <div
              className={`w-8 h-8 rounded-lg border flex items-center justify-center font-bold uppercase text-xs ${
                isLight
                  ? 'bg-blue-50 border-blue-200 text-blue-700'
                  : 'bg-blue-600/20 border-blue-500/30 text-blue-400'
              }`}
            >
              {challenge.username.slice(0, 2)}
            </div>
            <div>
              <div className={`font-semibold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                <span>{challenge.username}</span>
                <span
                  className={`text-[10px] px-1.5 py-0.2 rounded font-mono ${
                    isLight ? 'bg-blue-100 text-blue-700' : 'bg-blue-500/20 text-blue-300'
                  }`}
                >
                  {challenge.user.role}
                </span>
              </div>
              <div className={`text-[11px] font-mono ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                {emailMfaAvailable
                  ? `Approved Email: ${challenge.emailMasked}`
                  : 'Email MFA: Not configured / awaiting approval'}
              </div>
            </div>
          </div>

          <div className="text-right">
            <div className="text-[10px] text-slate-500 uppercase font-mono">Base Risk</div>
            <div
              className={`font-mono font-bold tabular-nums ${
                challenge.user.base_risk_score >= 50
                  ? isLight
                    ? 'text-rose-700'
                    : 'text-rose-400'
                  : challenge.user.base_risk_score >= 20
                  ? isLight
                    ? 'text-amber-700'
                    : 'text-amber-400'
                  : isLight
                  ? 'text-emerald-700'
                  : 'text-emerald-400'
              }`}
            >
              {challenge.user.base_risk_score}%
            </div>
          </div>
        </div>

        {/* Method Selector Tabs */}
        <div
          className={`grid grid-cols-1 ${
            adminSecretEligible ? 'sm:grid-cols-4' : 'sm:grid-cols-3'
          } gap-1.5 p-1 rounded-xl border ${
            isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950/80 border-slate-800'
          }`}
        >
          <button
            type="button"
            onClick={() => {
              setMethod('email_otp');
              setErrorMsg(null);
            }}
            className={`flex items-center justify-center gap-1.5 py-2.5 px-3 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              method === 'email_otp'
                ? 'bg-blue-600 text-white shadow-md'
                : isLight
                ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
            }`}
          >
            <Mail className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">Email Verification</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setMethod('authenticator');
              setErrorMsg(null);
            }}
            className={`flex items-center justify-center gap-1.5 py-2.5 px-3 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              method === 'authenticator'
                ? 'bg-blue-600 text-white shadow-md'
                : isLight
                ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">Authenticator App</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setMethod('backup_code');
              setErrorMsg(null);
            }}
            className={`flex items-center justify-center gap-1.5 py-2.5 px-3 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              method === 'backup_code'
                ? 'bg-blue-600 text-white shadow-md'
                : isLight
                ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
            }`}
          >
            <LifeBuoy className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">Recovery Code</span>
            {typeof remainingCodesCount === 'number' && (
              <span
                className={`text-[10px] font-mono tabular-nums px-1.5 py-0.2 rounded ${
                  method === 'backup_code'
                    ? 'bg-blue-800/70 text-blue-100'
                    : isLight
                    ? 'bg-slate-200 text-slate-700'
                    : 'bg-slate-800 text-slate-300'
                }`}
              >
                {remainingCodesCount}
              </span>
            )}
          </button>

          {adminSecretEligible && (
            <button
              type="button"
              data-testid="mfa-tab-admin-secret"
              onClick={() => {
                setMethod('admin_secret');
                setErrorMsg(null);
              }}
              className={`flex items-center justify-center gap-1.5 py-2.5 px-3 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                method === 'admin_secret'
                  ? 'bg-purple-600 text-white shadow-md'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900 hover:bg-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
              }`}
            >
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Admin Secret Code</span>
            </button>
          )}
        </div>

        {/* TAB 1: DEDICATED EMAIL MFA VERIFICATION COMPONENT */}
        {method === 'email_otp' && (
          <EmailMfaVerification
            challenge={challenge}
            digits={digits}
            loading={loading}
            challengeSecondsLeft={challengeSecondsLeft}
            onDigitsChange={(next) => {
              setDigits(next);
              setErrorMsg(null);
            }}
            onSubmitCode={(override) => submitVerification(override)}
            onSwitchToBackupCode={(pastedCode) => {
              setMethod('backup_code');
              if (pastedCode) setRecoveryCodeInput(pastedCode);
            }}
            onAddTerminalLog={onAddTerminalLog}
            inputRefs={inputRefs}
          />
        )}

        {/* TAB 2: INDEPENDENT RFC 6238 AUTHENTICATOR APP */}
        {method === 'authenticator' && (
          <div
            className={`p-4 rounded-xl border space-y-3.5 ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/60 border-slate-800/90'
            }`}
          >
            <div className="flex items-center justify-between text-xs">
              <span className={`flex items-center gap-1.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                <Clock className={`w-3.5 h-3.5 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                RFC 6238 TOTP (30s Window)
              </span>
              <span
                className={`text-[11px] font-mono font-semibold tabular-nums ${
                  isLight ? 'text-blue-700' : 'text-blue-400'
                }`}
              >
                {totpSecondsLeft}s remaining · Refreshes in {totpSecondsLeft}s
              </span>
            </div>

            <div className={`w-full h-1.5 rounded-full overflow-hidden ${isLight ? 'bg-slate-200' : 'bg-slate-800'}`}>
              <div
                className="bg-blue-500 h-full transition-all duration-1000 ease-linear rounded-full"
                style={{ width: `${(totpSecondsLeft / 30) * 100}%` }}
              />
            </div>

            <div
              className={`p-3 rounded-lg border flex items-center justify-between gap-3 ${
                isLight ? 'bg-blue-50/70 border-blue-200' : 'bg-blue-950/30 border-blue-500/30'
              }`}
            >
              <div className="flex items-start gap-3 min-w-0">
                <div
                  className={`p-1.5 rounded shrink-0 mt-0.5 ${
                    isLight ? 'bg-blue-100 text-blue-600' : 'bg-blue-500/20 text-blue-400'
                  }`}
                >
                  <KeyRound className="w-4 h-4" />
                </div>
                <div className={`text-xs leading-relaxed space-y-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                  <div>
                    <span className={`font-semibold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                      Paired Authenticator Application:
                    </span>{' '}
                    {totpEnrolled
                      ? 'Enter the live 6-digit code shown in your paired Google Authenticator / Authy / 1Password app.'
                      : 'Authenticator TOTP is not yet confirmed for this account. Use Email Verification or a Recovery Code to log in, then pair your Authenticator app inside Account Profile.'}
                  </div>
                  <div className={`text-[10px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    Note: TOTP secrets and codes are never sent over Gmail. Enrollment QR &amp; camera Scan Import are available inside Account Profile after login.
                  </div>
                </div>
              </div>
              <div
                data-testid="authenticator-verify-qr-badge"
                title="Challenge Verification Reference QR (non-secret)"
                className="p-1.5 rounded-lg bg-white border border-slate-200 shrink-0 shadow-xs"
              >
                <QRCodeSVG
                  value={`https://secops.edge.verify/mfa/authenticator?challenge=${encodeURIComponent(challenge.mfaSessionId)}`}
                  size={48}
                  level="L"
                />
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: SINGLE-USE RECOVERY CODE */}
        {method === 'backup_code' && (
          <div
            className={`p-4 rounded-xl border space-y-4 ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/60 border-slate-800/90'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className={`flex items-center gap-2 text-xs ${isLight ? 'text-slate-800' : 'text-slate-200'}`}>
                <LifeBuoy className={`w-4 h-4 shrink-0 ${isLight ? 'text-amber-600' : 'text-amber-400'}`} />
                <span className={`font-semibold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Single-Use Recovery Code Verification
                </span>
              </div>
              <span
                className={`text-[10px] font-mono px-2 py-0.5 rounded border shrink-0 ${
                  isLight
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                }`}
              >
                SHA-256 SINGLE-USE
              </span>
            </div>

            <p className={`text-[11px] leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Enter one of the offline single-use recovery codes issued during onboarding or Account Profile regeneration (format:{' '}
              <code className={`font-semibold ${isLight ? 'text-amber-700' : 'text-amber-300'}`}>XXXX-XXXX</code>). Recovery codes are never sent via Gmail.
            </p>

            <div className="space-y-1.5">
              <label
                className={`block text-[11px] font-mono uppercase font-medium ${
                  isLight ? 'text-slate-600' : 'text-slate-400'
                }`}
              >
                Enter Single-Use Recovery Code
              </label>
              <input
                ref={recoveryInputRef}
                type="text"
                value={recoveryCodeInput}
                onChange={(e) => setRecoveryCodeInput(e.target.value.toUpperCase())}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && isComplete && !loading) {
                    submitVerification();
                  }
                }}
                placeholder="XXXX-XXXX"
                maxLength={14}
                disabled={loading}
                className={`w-full px-3.5 py-2.5 border rounded-xl font-mono text-center text-sm font-bold tracking-widest focus:outline-none focus:border-blue-500 uppercase ${
                  isLight
                    ? 'bg-white border-slate-300 text-slate-900 placeholder-slate-400'
                    : 'bg-slate-950 border-slate-700 text-white'
                }`}
              />
            </div>
          </div>
        )}

        {/* TAB 4: ADMIN-ONLY ENVIRONMENT SECRET CODE */}
        {method === 'admin_secret' && adminSecretEligible && (
          <div
            data-testid="admin-secret-mfa-panel"
            className={`p-4 rounded-xl border space-y-4 ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/60 border-slate-800/90'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className={`flex items-center gap-2 text-xs ${isLight ? 'text-slate-800' : 'text-slate-200'}`}>
                <Lock className={`w-4 h-4 shrink-0 ${isLight ? 'text-purple-600' : 'text-purple-400'}`} />
                <span className={`font-semibold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Administrator Secret Code Verification
                </span>
              </div>
              <span
                className={`text-[10px] font-mono px-2 py-0.5 rounded border shrink-0 ${
                  isLight
                    ? 'bg-purple-50 text-purple-700 border-purple-200'
                    : 'bg-purple-500/15 text-purple-300 border-purple-500/30'
                }`}
              >
                SERVER ENV SECRET
              </span>
            </div>

            {challenge.adminSecretConfigured === false && (
              <div
                className={`p-3 rounded-lg border text-[11px] flex items-start gap-2 ${
                  isLight
                    ? 'bg-amber-50 border-amber-200 text-amber-900'
                    : 'bg-amber-950/40 border-amber-500/40 text-amber-200'
                }`}
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-500" />
                <span>
                  <code>ADMIN_LOGIN_SECRET</code> is not configured (or is under 12 characters) on the server. Submissions will fail closed until set in server environment secrets.
                </span>
              </div>
            )}

            <p className={`text-[11px] leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Exclusive to <span className="font-mono font-semibold">{challenge.username}</span>. Verified constant-time on the server against the <code>ADMIN_LOGIN_SECRET</code> secret without database or browser storage persistence.
            </p>

            <div className="space-y-1.5">
              <label
                className={`block text-[11px] font-mono uppercase font-medium ${
                  isLight ? 'text-slate-600' : 'text-slate-400'
                }`}
              >
                Enter Server-Configured Admin Secret
              </label>
              <div className="relative">
                <input
                  ref={adminSecretInputRef}
                  type={showAdminSecret ? 'text' : 'password'}
                  value={adminSecretInput}
                  onChange={(e) => setAdminSecretInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && isComplete && !loading) {
                      submitVerification();
                    }
                  }}
                  placeholder="Minimum 12 characters..."
                  autoComplete="off"
                  disabled={loading}
                  className={`w-full pl-3.5 pr-10 py-2.5 border rounded-xl font-mono text-sm focus:outline-none focus:border-purple-500 ${
                    isLight
                      ? 'bg-white border-slate-300 text-slate-900 placeholder-slate-400'
                      : 'bg-slate-950 border-slate-700 text-white placeholder-slate-500'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowAdminSecret((s) => !s)}
                  aria-label={showAdminSecret ? 'Hide admin secret' : 'Show admin secret'}
                  className={`absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded cursor-pointer ${
                    isLight ? 'text-slate-500 hover:text-slate-800' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {showAdminSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Error Notice */}
        {errorMsg && (
          <div
            className={`p-3 rounded-xl border text-xs flex items-center justify-between gap-3 ${
              isLight
                ? 'bg-rose-50 border-rose-200 text-rose-800'
                : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
            }`}
          >
            <div className="flex items-center gap-2">
              <ShieldAlert className={`w-4 h-4 shrink-0 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
              <span>{errorMsg}</span>
            </div>
            {attemptsLeft < 5 && (
              <span
                className={`text-[10px] font-mono tabular-nums px-2 py-0.5 rounded border ${
                  isLight
                    ? 'bg-rose-100 text-rose-800 border-rose-300'
                    : 'bg-rose-900/50 text-rose-200 border-rose-500/30'
                }`}
              >
                {attemptsLeft} tries left
              </span>
            )}
          </div>
        )}

        {/* 6-DIGIT AUTHENTICATOR CODE INPUT (When Authenticator tab active; Email OTP renders its own 6-digit input inside EmailMfaVerification) */}
        {method === 'authenticator' && (
          <div className="space-y-2">
            <label
              className={`block text-center text-xs font-mono uppercase font-medium ${
                isLight ? 'text-slate-600' : 'text-slate-400'
              }`}
            >
              Enter 6-Digit Authenticator Code
            </label>

            <div className="flex items-center justify-center gap-2 sm:gap-3">
              {digits.map((digit, idx) => (
                <input
                  key={idx}
                  ref={(el) => {
                    inputRefs.current[idx] = el;
                  }}
                  type="text"
                  inputMode="numeric"
                  maxLength={1}
                  value={digit}
                  onChange={(e) => handleDigitChange(idx, e.target.value)}
                  onKeyDown={(e) => handleKeyDown(idx, e)}
                  onPaste={handlePaste}
                  disabled={loading}
                  aria-label={`Authenticator digit ${idx + 1}`}
                  className={`w-11 h-13 sm:w-12 sm:h-14 text-center text-xl font-mono font-bold tabular-nums rounded-xl border focus:border-blue-500 focus:ring-2 focus:ring-blue-500/30 outline-none transition-all shadow-inner ${
                    isLight
                      ? 'bg-slate-50 border-slate-300 text-slate-900'
                      : 'bg-slate-950 border-slate-700 text-white'
                  }`}
                />
              ))}
            </div>
          </div>
        )}

        {/* Action Buttons */}
        <div className="space-y-2.5 pt-2">
          <button
            type="button"
            disabled={!isComplete || loading}
            onClick={() => submitVerification()}
            className="w-full glossy-btn py-3 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold text-sm shadow-lg shadow-blue-600/30 disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2 transition-all cursor-pointer"
          >
            {loading ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Verifying Factor 2 with Zero-Trust Edge...</span>
              </>
            ) : (
              <>
                <ShieldCheck className="w-4 h-4" />
                <span>Verify &amp; Authorize Zero-Trust Session</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onCancel}
            disabled={loading}
            className={`w-full py-2.5 rounded-xl border text-xs font-medium transition-colors cursor-pointer ${
              isLight
                ? 'border-slate-300 text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                : 'border-slate-800 text-slate-400 hover:text-white hover:bg-slate-900/50'
            }`}
          >
            Cancel Login
          </button>
        </div>

        {/* Security Compliance Footer */}
        <div
          className={`pt-2 border-t flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono tabular-nums ${
            isLight ? 'border-slate-200 text-slate-500' : 'border-slate-800/80 text-slate-500'
          }`}
        >
          <span className="flex items-center gap-1">
            <Lock className={`w-3 h-3 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
            NIST SP 800-207 Zero-Trust MFA
          </span>
          <span
            className={
              challengeSecondsLeft <= 30
                ? isLight
                  ? 'text-rose-600 font-semibold'
                  : 'text-rose-400 font-semibold'
                : isLight
                ? 'text-slate-600'
                : 'text-slate-400'
            }
          >
            {challengeSecondsLeft > 0
              ? `Challenge valid ${Math.floor(challengeSecondsLeft / 60)}:${String(challengeSecondsLeft % 60).padStart(2, '0')}`
              : 'Challenge expired — please cancel and sign in again'}
          </span>
          <span className={isLight ? 'text-emerald-700' : 'text-emerald-500'}>Email OTP · TOTP · Recovery</span>
        </div>
      </div>
    </div>
  );
};
