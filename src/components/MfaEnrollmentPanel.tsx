import React, { useState } from 'react';
import { ShieldCheck, Lock, Eye, EyeOff, Copy, Check, Download, KeyRound } from 'lucide-react';
import { useTheme } from '../context/ThemeContext.tsx';

export interface MfaEnrollmentPayload {
  username?: string;
  secret?: string;
  provisioningUri?: string;
  backupCodes?: string[];
  issuer?: string;
}

interface MfaEnrollmentPanelProps {
  enrollment: MfaEnrollmentPayload;
  title?: string;
  subtitle?: string;
}

export const MfaEnrollmentPanel: React.FC<MfaEnrollmentPanelProps> = ({
  enrollment,
  title = 'Protected Single-Use Recovery Codes Issued (Save Offline Now)',
  subtitle = 'Each recovery code is hashed with SHA-256 on the server, works once, and is never shown again or emailed via Gmail.'
}) => {
  const { isLight } = useTheme();
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const codes = Array.isArray(enrollment.backupCodes) ? enrollment.backupCodes : [];
  const username = enrollment.username || 'identity';

  const handleCopy = async () => {
    if (!codes.length) return;
    try {
      await navigator.clipboard?.writeText(codes.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors in headless environments
    }
  };

  const handleDownload = () => {
    if (!codes.length) return;
    const content = [
      'Zero-Trust Serverless Security Verification Framework',
      `Account: ${username}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'SINGLE-USE RECOVERY CODES (KEEP OFFLINE - NEVER SHARE):',
      ...codes.map((c, idx) => `${idx + 1}. ${c}`)
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `recovery-codes-${username}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div
      className={`p-4 rounded-xl border space-y-3 text-xs shadow-lg ${
        isLight
          ? 'bg-white border-emerald-300 shadow-slate-900/5'
          : 'bg-slate-950/90 border-emerald-500/35'
      }`}
    >
      <div className="flex items-start gap-2.5">
        <div
          className={`p-2 rounded-lg border shrink-0 ${
            isLight
              ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
              : 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
          }`}
        >
          <Lock className="w-4 h-4" />
        </div>
        <div>
          <h4
            className={`font-bold text-xs sm:text-sm flex items-center gap-2 flex-wrap ${
              isLight ? 'text-slate-900' : 'text-white'
            }`}
          >
            <span>{title}</span>
            <span
              className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                isLight
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
              }`}
            >
              NEVER EMAILED
            </span>
          </h4>
          <p className={`text-[11px] mt-0.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
            {subtitle}
          </p>
        </div>
      </div>

      {codes.length > 0 && (
        <div
          className={`p-3 rounded-xl border space-y-2.5 ${
            isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-900/80 border-slate-800'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className={`text-[11px] font-mono flex items-center gap-1.5 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
              <KeyRound className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>{codes.length} Single-Use Emergency Recovery Codes</span>
            </span>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setRevealed((v) => !v)}
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                  isLight
                    ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-800'
                    : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                {revealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                <span>{revealed ? 'Hide Codes' : 'Reveal Codes Once'}</span>
              </button>

              <button
                type="button"
                onClick={handleCopy}
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                  isLight
                    ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-800'
                    : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                {copied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>

              <button
                type="button"
                onClick={handleDownload}
                className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Download .txt</span>
              </button>
            </div>
          </div>

          {revealed ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
              {codes.map((code) => (
                <div
                  key={code}
                  className={`px-2.5 py-1.5 rounded-lg border font-mono text-center text-[11px] font-bold tracking-wider select-all ${
                    isLight
                      ? 'bg-white border-emerald-200 text-slate-900'
                      : 'bg-slate-950 border-emerald-500/30 text-emerald-300'
                  }`}
                >
                  {code}
                </div>
              ))}
            </div>
          ) : (
            <div
              className={`p-2.5 rounded-lg border text-[11px] font-mono text-center ${
                isLight ? 'bg-white border-slate-200 text-slate-500' : 'bg-slate-950 border-slate-800 text-slate-400'
              }`}
            >
              ••••-•••• · ••••-•••• · Click "Reveal Codes Once" or "Download .txt" to store offline
            </div>
          )}
        </div>
      )}

      <div className="flex items-center gap-1.5 text-[10px] text-slate-500 font-mono">
        <ShieldCheck className={`w-3.5 h-3.5 shrink-0 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
        <span>TOTP secrets &amp; recovery codes are never dispatched over email. Pair RFC 6238 Authenticator in Account Profile after login.</span>
      </div>
    </div>
  );
};
