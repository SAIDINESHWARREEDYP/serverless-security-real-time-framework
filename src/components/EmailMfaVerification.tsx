import React, { useState, useEffect, useRef } from 'react';
import {
  Mail,
  ShieldAlert,
  CheckCircle2,
  Clock,
  RefreshCw,
  Send,
  ShieldCheck
} from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { MfaPendingChallenge, AuthSession } from '../types.ts';
import { getGmailAccessToken } from '../utils/gmailMfaDelivery.ts';
import { parseApiJsonSafe } from '../utils/safeApiJson.ts';
import { GmailMfaDispatchCard } from './GmailMfaDispatchCard.tsx';
import { useTheme } from '../context/ThemeContext.tsx';

export interface EmailSendDetailState {
  provider?: string;
  providerMessageId?: string;
  maskedEmail?: string;
  expiresInSeconds?: number;
  error?: string;
  providerErrorCode?: string;
  showOAuthBridge?: boolean;
}

interface EmailMfaVerificationProps {
  challenge: MfaPendingChallenge;
  digits: string[];
  loading: boolean;
  challengeSecondsLeft: number;
  onDigitsChange: (nextDigits: string[]) => void;
  onSubmitCode: (codeOverride?: string) => void;
  onSwitchToBackupCode?: (pastedCode?: string) => void;
  onVerifySuccess?: (session: AuthSession) => void;
  onCancel?: () => void;
  onAddTerminalLog?: (
    type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric',
    text: string
  ) => void;
  inputRefs?: React.MutableRefObject<(HTMLInputElement | null)[]>;
  standalone?: boolean;
}

export const EmailMfaVerification: React.FC<EmailMfaVerificationProps> = ({
  challenge,
  digits,
  loading,
  challengeSecondsLeft,
  onDigitsChange,
  onSubmitCode,
  onSwitchToBackupCode,
  onAddTerminalLog,
  inputRefs: externalInputRefs,
  standalone = false
}) => {
  const { isLight } = useTheme();
  const internalRefs = useRef<(HTMLInputElement | null)[]>([]);
  const otpInputRefs = externalInputRefs || internalRefs;

  const emailMfaAvailable = Boolean(challenge.emailMfaAvailable && challenge.emailMasked);

  const [emailSendState, setEmailSendState] = useState<'IDLE' | 'SENDING' | 'SENT' | 'FAILED'>('IDLE');
  const [emailSendDetail, setEmailSendDetail] = useState<EmailSendDetailState | null>(null);
  const [resendCooldown, setResendCooldown] = useState<number>(0);
  const [otpExpiresIn, setOtpExpiresIn] = useState<number>(0);

  // Prevents accidental double-clicks firing parallel network dispatches for the same attempt
  const sendLockRef = useRef(false);
  const attemptIdempotencyKeyRef = useRef<string | null>(null);

  useEffect(() => {
    setEmailSendState('IDLE');
    setEmailSendDetail(null);
    setResendCooldown(0);
    setOtpExpiresIn(0);
    sendLockRef.current = false;
    attemptIdempotencyKeyRef.current = null;
  }, [challenge.mfaSessionId]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = setInterval(() => {
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [resendCooldown]);

  useEffect(() => {
    if (otpExpiresIn <= 0) return;
    const timer = setInterval(() => {
      setOtpExpiresIn((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [otpExpiresIn]);

  const handleConfirmAndSendEmailCode = async () => {
    if (!emailMfaAvailable || sendLockRef.current || emailSendState === 'SENDING' || resendCooldown > 0 || loading) {
      return;
    }

    sendLockRef.current = true;
    setEmailSendState('SENDING');
    setEmailSendDetail(null);

    const idempotencyKey =
      attemptIdempotencyKeyRef.current ||
      (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `idem_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`);
    attemptIdempotencyKeyRef.current = idempotencyKey;

    const transientToken = getGmailAccessToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (transientToken) {
      headers['X-Gmail-Access-Token'] = transientToken;
    }

    try {
      onAddTerminalLog?.(
        'post',
        `[EMAIL MFA] User confirmed OK — dispatching single-use OTP for [${challenge.username}] to ${challenge.emailMasked}...`
      );

      const res = await fetch('/api/auth/mfa/email/send', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          mfaChallengeId: challenge.mfaSessionId,
          username: challenge.username,
          idempotencyKey
        })
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};

      if (!parsed.ok || !data.success || data.deliveryStatus !== 'SENT') {
        const providerErrorCode = String(data.providerErrorCode || (parsed.isHtmlFallback ? 'API_HTML_FALLBACK' : ''));
        const needsBridge =
          res.status === 503 ||
          res.status === 401 ||
          res.status === 403 ||
          providerErrorCode === 'EMAIL_PROVIDER_NOT_CONFIGURED' ||
          providerErrorCode === 'EMAIL_PROVIDER_UNCONFIGURED' ||
          providerErrorCode === 'NO_EMAIL_PROVIDER' ||
          providerErrorCode === 'GMAIL_AUTH_EXPIRED' ||
          providerErrorCode === 'GMAIL_TOKEN_EXPIRED' ||
          providerErrorCode === 'GMAIL_ACCESS_REVOKED' ||
          providerErrorCode === 'GMAIL_OAUTH_EXPIRED_OR_DENIED';

        // Allow a fresh retry attempt key on terminal failures
        attemptIdempotencyKeyRef.current = null;
        setEmailSendState('FAILED');
        setEmailSendDetail({
          provider: data.provider,
          providerErrorCode,
          maskedEmail: data.maskedEmail || challenge.emailMasked || undefined,
          error: data.error || parsed.error || 'Email delivery provider failed to dispatch verification code.',
          showOAuthBridge: needsBridge
        });
        if (typeof data.retryAfterSeconds === 'number' && data.retryAfterSeconds > 0) {
          setResendCooldown(data.retryAfterSeconds);
        }
        onAddTerminalLog?.('alert', `[EMAIL MFA FAILED] ${data.error || parsed.error || 'Provider rejected or unconfigured.'}`);
        return;
      }

      // Reset idempotency key after confirmed SENT so next explicit resend after cooldown requests a new OTP
      attemptIdempotencyKeyRef.current = null;
      setEmailSendState('SENT');
      setEmailSendDetail({
        provider: data.provider,
        providerMessageId: data.providerMessageId,
        maskedEmail: data.maskedEmail || challenge.emailMasked || undefined,
        expiresInSeconds: data.expiresInSeconds
      });
      const nextCooldown =
        typeof data.cooldownSeconds === 'number' && data.cooldownSeconds > 0 ? data.cooldownSeconds : 30;
      setResendCooldown(nextCooldown);
      setOtpExpiresIn(typeof data.expiresInSeconds === 'number' && data.expiresInSeconds > 0 ? data.expiresInSeconds : 300);
      onDigitsChange(['', '', '', '', '', '']);
      setTimeout(() => otpInputRefs.current[0]?.focus(), 50);

      onAddTerminalLog?.(
        'success',
        `[EMAIL MFA SENT] Accepted by ${data.provider} for ${data.maskedEmail || challenge.emailMasked} (Ref: ${data.providerMessageId}).`
      );
    } catch (err: any) {
      attemptIdempotencyKeyRef.current = null;
      setEmailSendState('FAILED');
      setEmailSendDetail({
        error: err?.message || 'Network fault while requesting Email OTP dispatch.',
        showOAuthBridge: true
      });
    } finally {
      sendLockRef.current = false;
    }
  };

  const handleDigitChange = (index: number, val: string) => {
    const clean = val.replace(/\D/g, '');
    if (!clean && val !== '') return;

    const newDigits = [...digits];
    if (clean.length > 1) {
      const chars = clean.slice(0, 6).split('');
      chars.forEach((c, i) => {
        if (index + i < 6) newDigits[index + i] = c;
      });
      onDigitsChange(newDigits);
      const nextIdx = Math.min(5, index + chars.length);
      otpInputRefs.current[nextIdx]?.focus();
      return;
    }

    newDigits[index] = clean;
    onDigitsChange(newDigits);

    if (clean && index < 5) {
      otpInputRefs.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace' && !digits[index] && index > 0) {
      otpInputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowLeft' && index > 0) {
      otpInputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowRight' && index < 5) {
      otpInputRefs.current[index + 1]?.focus();
    } else if (e.key === 'Enter') {
      const fullCode = digits.join('');
      if (fullCode.length === 6) {
        onSubmitCode(fullCode);
      }
    }
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    const pasted = e.clipboardData.getData('text').trim();

    if ((pasted.includes('-') || pasted.length >= 8) && onSwitchToBackupCode) {
      onSwitchToBackupCode(pasted.toUpperCase());
      return;
    }

    const numericOnly = pasted.replace(/\D/g, '').slice(0, 6);
    if (!numericOnly) return;
    const newDigits = [...digits];
    for (let i = 0; i < 6; i++) {
      newDigits[i] = numericOnly[i] || '';
    }
    onDigitsChange(newDigits);
    const targetIdx = Math.min(5, numericOnly.length);
    otpInputRefs.current[targetIdx]?.focus();

    if (numericOnly.length === 6) {
      onSubmitCode(numericOnly);
    }
  };

  const isCodeComplete = digits.every((d) => /^\d$/.test(d));
  const challengeExpired = challengeSecondsLeft <= 0;

  return (
    <div className="space-y-4">
      <div
        className={`p-4 rounded-xl border space-y-3.5 ${
          isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/60 border-slate-800/90'
        }`}
      >
        {!emailMfaAvailable ? (
          <div
            className={`p-3.5 rounded-lg border text-xs space-y-1.5 ${
              isLight
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : 'bg-amber-950/35 border-amber-500/40 text-amber-200'
            }`}
          >
            <div className="font-bold flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0" />
              <span>Email MFA Unavailable for [{challenge.username}]</span>
            </div>
            <p className="text-[11px] leading-relaxed">
              {challenge.emailMfaUnavailableReason ||
                'This account does not have a verified and administrator-approved authentication email yet. Use your Authenticator App or a single-use Recovery Code, then configure an Authentication Email in Account Profile.'}
            </p>
            {challenge.username.toLowerCase() === 'secops_admin' && (
              <p className="text-[11px] leading-relaxed font-medium">
                Designated administrator inbox <span className="font-mono">saidineshreddyp255@gmail.com</span> is bound to <span className="font-mono">secops_admin</span>. Sign in with a Recovery Code or Authenticator App, then click <strong>Direct Enter &amp; Verify</strong> inside Admin Command Center or Account Profile (or click the verification link once Resend / Gmail OAuth is configured).
              </p>
            )}
          </div>
        ) : (
          <>
            <div className="flex items-start justify-between gap-3 text-xs">
              <div className="space-y-0.5 min-w-0">
                <div className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <Mail className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                  <span>Approved Destination:</span>
                  <span className="font-mono">{challenge.emailMasked}</span>
                </div>
                <div className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Click OK below to generate and email a fresh single-use 6-digit OTP solely to your approved account inbox (30s resend window).
                </div>
                {otpExpiresIn > 0 && emailSendState === 'SENT' && (
                  <div className={`text-[11px] font-mono tabular-nums ${isLight ? 'text-emerald-700' : 'text-emerald-400'}`}>
                    Code expires {Math.floor(otpExpiresIn / 60)}:{String(otpExpiresIn % 60).padStart(2, '0')}
                  </div>
                )}
                <div className="pt-1 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                  <span
                    data-testid="email-delivery-state-badge"
                    className={`px-2 py-0.5 rounded border font-semibold ${
                      challengeExpired
                        ? isLight
                          ? 'bg-rose-50 border-rose-200 text-rose-700'
                          : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                        : emailSendState === 'SENT'
                        ? isLight
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                          : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                        : emailSendState === 'SENDING'
                        ? isLight
                          ? 'bg-blue-50 border-blue-200 text-blue-700'
                          : 'bg-blue-950/50 border-blue-500/40 text-blue-300'
                        : emailSendState === 'FAILED'
                        ? isLight
                          ? 'bg-rose-50 border-rose-200 text-rose-700'
                          : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                        : !challenge.providerStatus?.configured
                        ? isLight
                          ? 'bg-amber-50 border-amber-200 text-amber-800'
                          : 'bg-amber-950/50 border-amber-500/40 text-amber-300'
                        : isLight
                        ? 'bg-slate-100 border-slate-300 text-slate-700'
                        : 'bg-slate-800 border-slate-700 text-slate-300'
                    }`}
                  >
                    STATE:{' '}
                    {challengeExpired
                      ? 'Expired'
                      : emailSendState === 'SENT'
                      ? 'Provider accepted'
                      : emailSendState === 'SENDING'
                      ? 'Sending'
                      : emailSendState === 'FAILED'
                      ? 'Failed'
                      : challenge.providerStatus?.gmailSender?.connectionState === 'OAUTH_PENDING'
                      ? 'OAuth connection pending'
                      : challenge.providerStatus?.gmailSender?.connectionState === 'TOKEN_EXPIRED'
                      ? 'Token expired'
                      : challenge.providerStatus?.gmailSender?.connectionState === 'ACCESS_REVOKED'
                      ? 'Access revoked'
                      : !challenge.providerStatus?.configured
                      ? 'Not configured'
                      : challenge.providerStatus?.gmailSender?.connected
                      ? 'Connected'
                      : 'Connected'}
                  </span>
                </div>
              </div>

              <div
                data-testid="email-verify-qr-badge"
                title="Email Verification Session Reference QR (non-secret)"
                className="p-1 rounded-lg bg-white border border-slate-200 shrink-0 shadow-xs"
              >
                <QRCodeSVG
                  value={`https://secops.edge.verify/mfa/email?challenge=${encodeURIComponent(challenge.mfaSessionId)}`}
                  size={44}
                  level="L"
                />
              </div>
            </div>

            {!challenge.providerStatus?.configured && emailSendState === 'IDLE' && (
              <div
                className={`p-2.5 rounded-lg border text-[11px] leading-relaxed ${
                  isLight
                    ? 'bg-amber-50 border-amber-200 text-amber-900'
                    : 'bg-amber-950/35 border-amber-500/35 text-amber-200'
                }`}
              >
                <strong>Server Email Delivery Not Configured:</strong> Configure <code>RESEND_API_KEY</code> and a verified <code>EMAIL_FROM</code> sender on the server (recommended), or connect an authorized Google Workspace test account (if OAuth shows <code>403 access_denied</code>, add the Gmail address under Google Cloud OAuth Test Users).
              </div>
            )}

            {/* Mandatory Confirmation Button */}
            <button
              type="button"
              disabled={emailSendState === 'SENDING' || resendCooldown > 0 || loading || challengeExpired}
              onClick={handleConfirmAndSendEmailCode}
              className="w-full py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center justify-center gap-2 shadow-md shadow-emerald-600/20 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer transition-all"
            >
              {emailSendState === 'SENDING' ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>Sending verification code...</span>
                </>
              ) : resendCooldown > 0 ? (
                <>
                  <Clock className="w-3.5 h-3.5" />
                  <span className="tabular-nums">OK — Confirm &amp; Resend Code ({resendCooldown}s)</span>
                </>
              ) : (
                <>
                  <Send className="w-3.5 h-3.5" />
                  <span>OK — Confirm &amp; Send Code</span>
                </>
              )}
            </button>

            {/* Real-Time Provider Dispatch Telemetry (Sent ONLY after upstream accepts) */}
            {emailSendState === 'SENT' && emailSendDetail && (
              <div
                className={`p-3 rounded-lg border text-[11px] space-y-1 ${
                  isLight
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                    : 'bg-emerald-950/40 border-emerald-500/35 text-emerald-200'
                }`}
              >
                <div className="font-bold flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                  <span>Sent! Single-use verification code accepted by {emailSendDetail.provider || 'email provider'}.</span>
                </div>
                <div className="font-mono text-[10px] opacity-90 tabular-nums">
                  Inbox: {emailSendDetail.maskedEmail} · Delivery Ref: {emailSendDetail.providerMessageId || 'accepted'} · Valid ~
                  {Math.ceil((emailSendDetail.expiresInSeconds || 300) / 60)}m
                </div>
              </div>
            )}

            {emailSendState === 'FAILED' && emailSendDetail && (
              <div className="space-y-2.5">
                <div
                  className={`p-3 rounded-lg border text-[11px] flex items-start gap-2 ${
                    isLight
                      ? 'bg-rose-50 border-rose-200 text-rose-800'
                      : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
                  }`}
                >
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
                  <div className="space-y-1">
                    <strong className="block">Delivery Failed ({emailSendDetail.providerErrorCode || 'PROVIDER_ERROR'}):</strong>
                    <span>{emailSendDetail.error}</span>
                    {String(emailSendDetail.error || '').includes('403') || String(emailSendDetail.error || '').toLowerCase().includes('access_denied') ? (
                      <div className="text-[10px] opacity-90 pt-0.5">
                        Google OAuth <code>403 access_denied</code> occurs when the test user email is not listed under Google Cloud OAuth Consent Screen Test Users, or configure server-side <code>RESEND_API_KEY</code> + verified <code>EMAIL_FROM</code>.
                      </div>
                    ) : null}
                  </div>
                </div>

                {emailSendDetail.showOAuthBridge && (
                  <GmailMfaDispatchCard
                    compact
                    onAddTerminalLog={onAddTerminalLog}
                    subtitle="Server outbound provider credentials are missing or Google OAuth bridge needs authorization. Configure server RESEND_API_KEY + verified EMAIL_FROM, or connect a Google OAuth Test User below and retry."
                  />
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* 6-Digit Email OTP Input Boxes */}
      {emailMfaAvailable && (
        <div className="space-y-2">
          <label
            className={`block text-center text-xs font-mono uppercase font-medium ${
              isLight ? 'text-slate-600' : 'text-slate-400'
            }`}
          >
            Enter 6-Digit Email Verification Code
          </label>

          <div className="flex items-center justify-center gap-2 sm:gap-3">
            {digits.map((digit, idx) => (
              <input
                key={idx}
                ref={(el) => {
                  otpInputRefs.current[idx] = el;
                }}
                type="text"
                inputMode="numeric"
                maxLength={1}
                value={digit}
                onChange={(e) => handleDigitChange(idx, e.target.value)}
                onKeyDown={(e) => handleKeyDown(idx, e)}
                onPaste={handlePaste}
                disabled={loading || challengeExpired}
                aria-label={`Email verification digit ${idx + 1}`}
                className={`w-11 h-13 sm:w-12 sm:h-14 text-center text-xl font-mono font-bold tabular-nums rounded-xl border focus:border-blue-500 focus:ring-2 focus:ring-blue-500/30 outline-none transition-all shadow-inner ${
                  isLight
                    ? 'bg-slate-50 border-slate-300 text-slate-900'
                    : 'bg-slate-950 border-slate-700 text-white'
                }`}
              />
            ))}
          </div>

          {standalone && (
            <button
              type="button"
              disabled={!isCodeComplete || loading || challengeExpired}
              onClick={() => onSubmitCode()}
              className="w-full glossy-btn mt-2 py-3 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold text-sm shadow-lg shadow-blue-600/30 disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2 transition-all cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" />
              <span>{loading ? 'Verifying...' : 'Verify & Authorize Zero-Trust Session'}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
