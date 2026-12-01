import React, { useEffect, useState } from 'react';
import {
  Mail,
  ShieldAlert,
  CheckCircle2,
  RefreshCw,
  LogOut,
  Info
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext.tsx';
import {
  ADMIN_DESIGNATED_EMAIL,
  getGmailAccessToken,
  getGmailConnectedAccount,
  getGoogleOAuthProjectLabel,
  googleSignInDirectOAuth,
  googleSignInForGmail,
  gmailSignOut,
  parseGoogleOAuthError,
  subscribeGmailAuthState
} from '../utils/gmailMfaDelivery.ts';

interface GmailMfaDispatchCardProps {
  title?: string;
  subtitle?: string;
  onConnected?: (email: string | null) => void;
  onAddTerminalLog?: (type: 'info' | 'post' | 'get' | 'success' | 'alert' | 'error' | 'metric', text: string) => void;
  compact?: boolean;
}

export const GmailMfaDispatchCard: React.FC<GmailMfaDispatchCardProps> = ({
  title = 'Google Gmail OAuth Sender Bridge (Transient Memory Only)',
  subtitle = 'When backend Resend or Gmail Refresh Token credentials are not set on the server, an authorized Google Workspace test account can supply an in-memory Gmail send token for backend OTP / verification dispatch.',
  onConnected,
  onAddTerminalLog,
  compact = false
}) => {
  const { isLight } = useTheme();
  const [gmailConnected, setGmailConnected] = useState<boolean>(() => Boolean(getGmailAccessToken()));
  const [connectedEmail, setConnectedEmail] = useState<string | null>(() => getGmailConnectedAccount());
  const [signingIn, setSigningIn] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [accessDeniedHelp, setAccessDeniedHelp] = useState<string | null>(null);
  const [offerDirectOAuthRetry, setOfferDirectOAuthRetry] = useState(false);

  useEffect(() => {
    const unsubscribe = subscribeGmailAuthState((state) => {
      setGmailConnected(state.connected);
      setConnectedEmail(state.email);
    });
    return unsubscribe;
  }, []);

  const handleGoogleSignIn = async (useDirectOAuth = false) => {
    setSigningIn(true);
    setErrorMessage(null);
    setAccessDeniedHelp(null);
    setOfferDirectOAuthRetry(false);
    try {
      const { email } = useDirectOAuth
        ? await googleSignInDirectOAuth()
        : await googleSignInForGmail();
      setGmailConnected(true);
      setConnectedEmail(email);
      onConnected?.(email);
      onAddTerminalLog?.(
        'success',
        `[GMAIL OAUTH] Connected transient Gmail sender session (${email || 'Authorized Google Account'}) in memory.`
      );
    } catch (err: any) {
      const parsed = parseGoogleOAuthError(err);
      setErrorMessage(parsed.message);
      setAccessDeniedHelp(parsed.guidance || null);
      setOfferDirectOAuthRetry(true);
      onAddTerminalLog?.('alert', `[GMAIL OAUTH] ${parsed.message}`);
    } finally {
      setSigningIn(false);
    }
  };

  const handleGoogleSignOut = async () => {
    await gmailSignOut();
    setGmailConnected(false);
    setConnectedEmail(null);
    setErrorMessage(null);
    setAccessDeniedHelp(null);
    setOfferDirectOAuthRetry(false);
  };

  return (
    <div
      className={`rounded-xl border ${compact ? 'p-3.5' : 'p-4'} space-y-3 text-xs ${
        isLight
          ? 'bg-blue-50/75 border-blue-200 text-slate-800'
          : 'bg-blue-950/25 border-blue-500/35 text-slate-200'
      }`}
    >
      <div className="flex items-start justify-between gap-2.5 flex-wrap">
        <div className="flex items-start gap-2.5 min-w-0">
          <div
            className={`p-2 rounded-lg border shrink-0 ${
              isLight
                ? 'bg-white border-blue-200 text-blue-600'
                : 'bg-blue-500/15 border-blue-500/35 text-blue-400'
            }`}
          >
            <Mail className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <h4 className={`font-bold text-xs ${isLight ? 'text-slate-900' : 'text-white'}`}>
              {title}
            </h4>
            <p className={`text-[11px] mt-0.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-300'}`}>
              {subtitle}
            </p>
          </div>
        </div>
      </div>

      {!gmailConnected ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => handleGoogleSignIn(false)}
              disabled={signingIn}
              className="gsi-material-button"
            >
              <div className="gsi-material-button-content-wrapper">
                <div className="gsi-material-button-icon">
                  <svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" style={{ display: 'block' }}>
                    <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"></path>
                    <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"></path>
                    <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"></path>
                    <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"></path>
                  </svg>
                </div>
                <span className="gsi-material-button-contents">
                  {signingIn ? 'Connecting Google...' : 'Connect Gmail Sender via Google'}
                </span>
              </div>
            </button>

            {signingIn && (
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-blue-500">
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                Waiting for OAuth consent...
              </span>
            )}
          </div>
          <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
            Tokens stay strictly in JS memory (never written to localStorage/sessionStorage or exposed to other users).
          </p>
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-[11px] font-mono ${
              isLight
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-emerald-950/40 border-emerald-500/35 text-emerald-300'
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
            <span>OAuth Sender Ready: {connectedEmail || 'Authorized Google Account'}</span>
          </div>

          <button
            type="button"
            onClick={handleGoogleSignOut}
            className={`px-2.5 py-1.5 rounded-lg border text-[11px] flex items-center gap-1 cursor-pointer ${
              isLight
                ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-700'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300'
            }`}
          >
            <LogOut className="w-3 h-3" />
            <span>Disconnect</span>
          </button>
        </div>
      )}

      {errorMessage && (
        <div
          className={`p-3 rounded-lg border text-[11px] space-y-2 ${
            isLight
              ? 'bg-rose-50 border-rose-200 text-rose-800'
              : 'bg-rose-950/40 border-rose-500/35 text-rose-300'
          }`}
        >
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
            <span>{errorMessage}</span>
          </div>

          {accessDeniedHelp && (
            <div
              className={`p-2.5 rounded-md border flex items-start gap-2 text-[11px] leading-relaxed ${
                isLight
                  ? 'bg-amber-50 border-amber-200 text-amber-900'
                  : 'bg-amber-950/40 border-amber-500/35 text-amber-200'
              }`}
            >
              <Info className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-500" />
              <div>
                <strong>Google Testing Mode 403 Fix:</strong> Add{' '}
                <code className="font-mono font-semibold">{ADMIN_DESIGNATED_EMAIL}</code> under{' '}
                <strong>Google Cloud Console → Google Auth Platform → Audience → Test Users</strong> for project{' '}
                <code className="font-mono">{getGoogleOAuthProjectLabel()}</code>, OR configure backend{' '}
                <code className="font-mono">RESEND_API_KEY</code> / <code className="font-mono">GMAIL_REFRESH_TOKEN</code>.
              </div>
            </div>
          )}

          {offerDirectOAuthRetry && (
            <div className="flex items-center gap-2 pl-6">
              <button
                type="button"
                disabled={signingIn}
                onClick={() => handleGoogleSignIn(true)}
                className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-[11px] cursor-pointer disabled:opacity-50"
              >
                {signingIn ? 'Opening Google...' : 'Retry Direct Google OAuth'}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
