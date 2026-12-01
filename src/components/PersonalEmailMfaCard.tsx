import React, { useState, useEffect } from 'react';
import { Mail, ShieldCheck, Send, Clock, RefreshCw, CheckCircle2, AlertTriangle } from 'lucide-react';
import { AuthSession } from '../types.ts';
import { getAuthRequestHeaders } from '../utils/authTokenStore.ts';
import { getGmailAccessToken, normalizeAndValidateAuthEmailClient } from '../utils/gmailMfaDelivery.ts';
import { parseApiJsonSafe } from '../utils/safeApiJson.ts';
import { useTheme } from '../context/ThemeContext.tsx';

export interface PersonalEmailMfaCardProps {
  currentSession: AuthSession;
  emailStatus: any;
  emailStatusLoading: boolean;
  onRefreshStatus: () => Promise<void> | void;
}

export const PersonalEmailMfaCard: React.FC<PersonalEmailMfaCardProps> = ({
  currentSession,
  emailStatus,
  emailStatusLoading,
  onRefreshStatus
}) => {
  const { isLight } = useTheme();
  const [adminEmailInput, setAdminEmailInput] = useState(
    emailStatus?.authEmail || emailStatus?.defaultAdminEmail || 'saidineshreddyp255@gmail.com'
  );
  const [changeEmailInput, setChangeEmailInput] = useState('');
  const [adminStepUpPassword, setAdminStepUpPassword] = useState('');
  const [renewalReason, setRenewalReason] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const isAdmin = Boolean(
    emailStatus?.isAdmin ||
      ['Admin', 'Super Administrator', 'Security Administrator'].includes(currentSession.user.role)
  );
  const defaultAdminEmail = emailStatus?.defaultAdminEmail || 'saidineshreddyp255@gmail.com';
  const monthlyExpired = Boolean(emailStatus?.authEmailMonthlyExpired);
  const approvalExpiresAt: string | null = emailStatus?.authEmailApprovalExpiresAt || null;
  const daysRemaining: number | null =
    typeof emailStatus?.authEmailDaysRemaining === 'number' ? emailStatus.authEmailDaysRemaining : null;
  const expiryWarning = Boolean(
    emailStatus?.authEmailExpiryWarning || (!isAdmin && !monthlyExpired && daysRemaining !== null && daysRemaining <= 3)
  );

  useEffect(() => {
    if (isAdmin && emailStatus?.authEmail) {
      setAdminEmailInput(emailStatus.authEmail);
    }
  }, [isAdmin, emailStatus?.authEmail]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handler = (ev: Event) => {
      const detail = (ev as CustomEvent)?.detail;
      if (detail?.type === 'EMAIL_GOVERNANCE_UPDATED') {
        onRefreshStatus();
      }
    };
    window.addEventListener('secops-realtime-update', handler);
    return () => window.removeEventListener('secops-realtime-update', handler);
  }, [onRefreshStatus]);

  const handleDirectAdminActivate = async () => {
    const check = normalizeAndValidateAuthEmailClient(adminEmailInput);
    if (!check.valid || !check.normalized) {
      setActionErr(check.error || 'Enter a valid administrator email address.');
      return;
    }
    setBusyAction('admin-direct');
    setActionMsg(null);
    setActionErr(null);
    try {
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
          email: check.normalized,
          ...(adminStepUpPassword ? { currentPassword: adminStepUpPassword } : {})
        })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success) {
        setAdminStepUpPassword('');
        setActionMsg(
          d.message ||
            `Step-up verified. Single-use 10-minute verification link sent to ${check.normalized}. Click the link in your inbox to activate Admin Email MFA.`
        );
        await onRefreshStatus();
      } else {
        setActionErr(
          d.error ||
            parsed.error ||
            'Step-up verification or live email delivery failed. Enter your current Admin password (or verify an Admin DO session <5m old) and ensure email delivery is configured.'
        );
      }
    } catch (err: any) {
      setActionErr(err?.message || 'Network exception dispatching admin verification link.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSendAdminVerificationLink = async () => {
    const check = normalizeAndValidateAuthEmailClient(adminEmailInput);
    if (!check.valid || !check.normalized) {
      setActionErr(check.error || 'Enter a valid administrator email address.');
      return;
    }
    setBusyAction('admin-link');
    setActionMsg(null);
    setActionErr(null);
    try {
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) hdrs['X-Gmail-Access-Token'] = gTok;

      const res = await fetch('/api/system/email-config/admin', {
        method: 'POST',
        headers: getAuthRequestHeaders(hdrs),
        body: JSON.stringify({ email: check.normalized })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success) {
        setActionMsg(
          d.verificationEmailSent
            ? `Ownership verification link dispatched to ${check.normalized}. Click the link in Gmail to confirm.`
            : d.deliveryError || 'Verification challenge prepared.'
        );
        await onRefreshStatus();
      } else {
        setActionErr(d.error || parsed.error || 'Failed to send administrator verification link.');
      }
    } catch (err: any) {
      setActionErr(err?.message || 'Network exception.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSubmitPersonalEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = normalizeAndValidateAuthEmailClient(changeEmailInput);
    if (!check.valid || !check.normalized) {
      setActionErr(check.error || 'Enter a valid personal Gmail / email address.');
      return;
    }
    setBusyAction('user-change');
    setActionMsg(null);
    setActionErr(null);
    try {
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) hdrs['X-Gmail-Access-Token'] = gTok;

      const res = await fetch('/api/auth/email/change-request', {
        method: 'POST',
        headers: getAuthRequestHeaders(hdrs),
        body: JSON.stringify({ email: check.normalized })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success) {
        setChangeEmailInput('');
        setActionMsg(
          d.verificationEmailSent
            ? `Verification link sent to ${check.normalized}. Verify ownership, then await Administrator approval (valid 21 days UTC per cycle).`
            : `Personal email request submitted for ${check.normalized} (${d.deliveryError || 'awaiting outbound verification link'}). Administrator approval required before activation.`
        );
        await onRefreshStatus();
      } else {
        setActionErr(d.error || parsed.error || 'Could not submit personal email request.');
      }
    } catch (err: any) {
      setActionErr(err?.message || 'Network exception.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResendVerification = async () => {
    if (!emailStatus?.latestRequest?.id) return;
    setBusyAction('resend');
    setActionMsg(null);
    setActionErr(null);
    try {
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${currentSession.token}`
      };
      const gTok = getGmailAccessToken();
      if (gTok) hdrs['X-Gmail-Access-Token'] = gTok;
      const res = await fetch('/api/auth/email/resend-verification', {
        method: 'POST',
        headers: getAuthRequestHeaders(hdrs),
        body: JSON.stringify({ requestId: emailStatus.latestRequest.id })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success) {
        setActionMsg(
          d.verificationEmailSent
            ? 'Verification link resent to your pending personal email.'
            : d.deliveryError || 'Verification request refreshed.'
        );
      } else {
        setActionErr(d.error || parsed.error || 'Could not resend verification link.');
      }
    } catch (err: any) {
      setActionErr(err?.message || 'Network error.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRequestMonthlyRenewal = async () => {
    setBusyAction('monthly-renewal');
    setActionMsg(null);
    setActionErr(null);
    try {
      const res = await fetch('/api/auth/email/request-monthly-renewal', {
        method: 'POST',
        headers: getAuthRequestHeaders({
          'Content-Type': 'application/json',
          Authorization: `Bearer ${currentSession.token}`
        }),
        body: JSON.stringify({ reason: renewalReason.trim() || undefined })
      });
      const parsed = await parseApiJsonSafe(res);
      const d = parsed.data || {};
      if (parsed.ok && d.success) {
        setRenewalReason('');
        setActionMsg(
          '21-day permission renewal submitted to Administrator in real time. Once approved, personal Email MFA continues for another 21 days (TOTP & recovery codes stay usable).'
        );
        await onRefreshStatus();
      } else {
        setActionErr(d.error || parsed.error || 'Failed to submit 21-day renewal request.');
      }
    } catch (err: any) {
      setActionErr(err?.message || 'Network error.');
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div
      data-testid="personal-email-mfa-card"
      className={`p-4 border rounded-xl space-y-3 ${
        isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900 border-slate-800'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3
          className={`text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${
            isLight ? 'text-slate-900' : 'text-white'
          }`}
        >
          <Mail className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
          <span>{isAdmin ? 'Administrator Direct Email & MFA Policy' : 'Personal Email Verification & 21-Day Permission'}</span>
        </h3>
        <button
          type="button"
          onClick={() => onRefreshStatus()}
          disabled={emailStatusLoading}
          className={`text-[11px] font-mono px-2.5 py-1 rounded border flex items-center gap-1 cursor-pointer ${
            isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-950 border-slate-700 text-slate-300'
          }`}
        >
          <RefreshCw className={`w-3 h-3 ${emailStatusLoading ? 'animate-spin' : ''}`} />
          <span>{emailStatusLoading ? 'Syncing...' : 'Refresh'}</span>
        </button>
      </div>

      {/* System Default Governance Address Banner */}
      <div
        className={`px-3 py-2 rounded-lg border text-[11px] flex flex-wrap items-center justify-between gap-2 ${
          isLight ? 'bg-blue-50/70 border-blue-200 text-blue-900' : 'bg-blue-950/30 border-blue-500/30 text-blue-200'
        }`}
      >
        <span>
          Default Admin Verification Inbox: <strong className="font-mono">{defaultAdminEmail}</strong>
        </span>
        <div className="flex flex-wrap items-center gap-2">
          {emailStatus?.providerStatus?.gmailSender && (
            <span
              data-testid="personal-card-gmail-status"
              className="px-2 py-0.5 rounded border border-current/25 font-mono text-[10px]"
            >
              Sender: {emailStatus.providerStatus.gmailSender.connectionLabel || 'Not configured'}
            </span>
          )}
          <span className="font-mono text-[10px] opacity-85">
            {isAdmin ? 'Step-Up 10m Link · No 21d Expiry' : 'Personal Gmail requires 21-day Admin permission'}
          </span>
        </div>
      </div>

      {actionErr && (
        <div
          className={`p-2.5 rounded-lg border text-xs flex items-start gap-2 ${
            isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
          }`}
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{actionErr}</span>
        </div>
      )}
      {actionMsg && (
        <div
          className={`p-2.5 rounded-lg border text-xs flex items-start gap-2 ${
            isLight ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{actionMsg}</span>
        </div>
      )}

      {isAdmin ? (
        /* ADMINISTRATOR DIRECT EMAIL CONFIGURATION PANEL */
        <div
          data-testid="admin-direct-email-panel"
          className={`p-3.5 rounded-xl border space-y-2.5 ${
            isLight ? 'bg-white border-emerald-200' : 'bg-slate-950/75 border-emerald-500/30'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className={isLight ? 'text-slate-600' : 'text-slate-400'}>Active Admin Verification Email:</span>
            <span
              className={`font-mono font-bold ${
                emailStatus?.emailMfaAvailable
                  ? isLight ? 'text-emerald-700' : 'text-emerald-400'
                  : isLight ? 'text-amber-700' : 'text-amber-300'
              }`}
            >
              {emailStatus?.authEmail || defaultAdminEmail} (
              {emailStatus?.emailMfaAvailable ? 'DIRECT ADMIN ACTIVE' : 'VERIFICATION REQUIRED'})
            </span>
          </div>
          <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
            Requires step-up authentication (enter your current Administrator password below or hold a fresh &lt;5m Admin DO Session). Sends a single-use 10-minute verification link to activate Email MFA.
          </p>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="email"
              value={adminEmailInput}
              onChange={(e) => setAdminEmailInput(e.target.value)}
              placeholder={defaultAdminEmail}
              className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
              }`}
            />
            <input
              type="password"
              value={adminStepUpPassword}
              onChange={(e) => setAdminStepUpPassword(e.target.value)}
              placeholder="Step-up password (or <5m DO session)"
              className={`sm:w-56 px-3 py-2 border rounded-lg text-xs font-mono ${
                isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
              }`}
            />
            <button
              type="button"
              data-testid="admin-direct-email-btn"
              disabled={busyAction === 'admin-direct'}
              onClick={handleDirectAdminActivate}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center justify-center gap-1.5 whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{busyAction === 'admin-direct' ? 'Dispatching 10m Link...' : 'Direct Enter & Verify'}</span>
            </button>
            <button
              type="button"
              disabled={busyAction === 'admin-link'}
              onClick={handleSendAdminVerificationLink}
              className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center justify-center gap-1.5 whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span>{busyAction === 'admin-link' ? 'Sending...' : 'Send Verify Link'}</span>
            </button>
          </div>
        </div>
      ) : (
        /* REGULAR USER PERSONAL EMAIL + MANDATORY MONTHLY ADMIN PERMISSION */
        <>
          <div
            className={`p-3 rounded-lg border text-xs space-y-2 ${
              isLight ? 'bg-white border-slate-200' : 'bg-slate-950/70 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={isLight ? 'text-slate-600' : 'text-slate-400'}>Approved Personal Email:</span>
              <span
                className={`font-mono font-bold ${
                  emailStatus?.emailMfaAvailable
                    ? isLight ? 'text-emerald-700' : 'text-emerald-400'
                    : monthlyExpired
                    ? 'text-rose-500'
                    : isLight ? 'text-slate-600' : 'text-slate-400'
                }`}
              >
                {emailStatus?.authEmail
                  ? `${emailStatus.authEmail} (${
                      emailStatus.emailMfaAvailable
                        ? 'ACTIVE'
                        : monthlyExpired
                        ? 'MONTHLY EXPIRED'
                        : 'PENDING APPROVAL'
                    })`
                  : `Using Admin Governance Default (${defaultAdminEmail} for recovery escalation)`}
              </span>
            </div>

            {emailStatus?.authEmail && emailStatus?.authEmailApproved && (
              <div
                className={`flex flex-wrap items-center justify-between gap-2 pt-2 border-t text-[11px] ${
                  isLight ? 'border-slate-200' : 'border-slate-800'
                }`}
              >
                <span className="flex items-center gap-1.5 font-mono">
                  <Clock className={`w-3.5 h-3.5 ${monthlyExpired ? 'text-rose-500' : expiryWarning ? 'text-amber-500' : 'text-blue-500'}`} />
                  {monthlyExpired ? (
                    <span className="text-rose-500 font-bold">
                      21-Day Permission Expired — Renew with Admin to continue Email MFA (TOTP &amp; recovery codes remain usable)
                    </span>
                  ) : approvalExpiresAt ? (
                    <span className={expiryWarning ? 'text-amber-600 dark:text-amber-300 font-semibold' : isLight ? 'text-slate-700' : 'text-slate-300'}>
                      21-Day Cycle: <strong>{daysRemaining ?? 21}d left</strong> (Expires{' '}
                      {new Date(approvalExpiresAt).toLocaleDateString()} UTC)
                      {expiryWarning ? ' · EXPIRING SOON (<=3d)' : ''}
                    </span>
                  ) : (
                    <span className={isLight ? 'text-slate-700' : 'text-slate-300'}>21-Day Permission Active</span>
                  )}
                </span>
              </div>
            )}

            {/* 21-Day Renewal Request Trigger */}
            {(emailStatus?.authEmailVerified || emailStatus?.authEmailApproved || monthlyExpired) && emailStatus?.authEmail && (
              <div className={`pt-2 border-t space-y-2 ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={renewalReason}
                    onChange={(e) => setRenewalReason(e.target.value)}
                    placeholder="Reason for 21-day personal Gmail continuation (optional)..."
                    className={`flex-1 px-2.5 py-1.5 border rounded-lg text-[11px] ${
                      isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
                    }`}
                  />
                  <button
                    type="button"
                    data-testid="request-monthly-renewal-btn"
                    disabled={busyAction === 'monthly-renewal'}
                    onClick={handleRequestMonthlyRenewal}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-bold flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                      monthlyExpired
                        ? 'bg-rose-600 hover:bg-rose-500 text-white'
                        : 'bg-indigo-600 hover:bg-indigo-500 text-white'
                    }`}
                  >
                    <RefreshCw className={`w-3 h-3 ${busyAction === 'monthly-renewal' ? 'animate-spin' : ''}`} />
                    <span>
                      {busyAction === 'monthly-renewal' ? 'Submitting...' : 'Request 21-Day Renewal (+21d)'}
                    </span>
                  </button>
                </div>
              </div>
            )}

            {emailStatus?.latestRequest && emailStatus.latestRequest.approvalStatus === 'PENDING' && (
              <div
                className={`text-[11px] pt-2 border-t ${
                  isLight ? 'border-slate-200 text-amber-800' : 'border-slate-800 text-amber-300'
                }`}
              >
                <div>
                  Pending Request:{' '}
                  <strong className="font-mono">{emailStatus.latestRequest.requestedEmail}</strong> (
                  {emailStatus.latestRequest.effectiveRequestType || emailStatus.latestRequest.requestType}) · Ownership:{' '}
                  <strong>{emailStatus.latestRequest.ownershipVerified ? 'Verified' : 'Awaiting Link Click'}</strong> · Admin:{' '}
                  <strong>{emailStatus.latestRequest.approvalStatus}</strong>
                </div>
                {!emailStatus.latestRequest.ownershipVerified && (
                  <button
                    type="button"
                    disabled={busyAction === 'resend'}
                    onClick={handleResendVerification}
                    className="mt-1.5 inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold cursor-pointer"
                  >
                    <Send className="w-3 h-3" />
                    <span>Resend Ownership Verification Link</span>
                  </button>
                )}
              </div>
            )}
          </div>

          <form onSubmit={handleSubmitPersonalEmail} className="flex flex-col sm:flex-row gap-2">
            <input
              type="email"
              value={changeEmailInput}
              onChange={(e) => setChangeEmailInput(e.target.value)}
              placeholder={
                emailStatus?.authEmail
                  ? 'Request new personal Gmail / email (needs 21-day Admin approval)...'
                  : 'Enter your personal Gmail for OTP verification (requires Admin permission)...'
              }
              className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono ${
                isLight ? 'bg-white border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
              }`}
              required
            />
            <button
              type="submit"
              disabled={busyAction === 'user-change'}
              className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold text-xs whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              {busyAction === 'user-change'
                ? 'Submitting...'
                : emailStatus?.authEmail
                ? 'Request Email Change'
                : 'Request Personal Gmail MFA'}
            </button>
          </form>
        </>
      )}
    </div>
  );
};
