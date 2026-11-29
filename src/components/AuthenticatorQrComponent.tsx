import React, { useState, useEffect, useRef, useCallback } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { QRCodeSVG } from 'qrcode.react';
import { QrReader } from 'react-qr-reader';
import jsQR from 'jsqr';

const QrReaderView = QrReader as React.ComponentType<any>;
import {
  Camera,
  CameraOff,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  X
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext.tsx';

export interface TotpPendingEnrollData {
  enrollmentId: string;
  secret: string;
  provisioningUri: string;
  qrDataUrl?: string;
  issuer: string;
}

export interface ParsedTotpQrPayload {
  valid: boolean;
  secret?: string;
  issuer?: string;
  account?: string;
  digits?: number;
  period?: number;
  algorithm?: string;
  rawUri?: string;
  error?: string;
}

export function parseTotpQrPayload(raw: string): ParsedTotpQrPayload {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'QR payload is empty.' };
  }

  // Case 1: Standard otpauth://totp/... URI
  if (/^otpauth:\/\/totp\//i.test(trimmed)) {
    try {
      const normalizedForUrl = trimmed.replace(/^otpauth:\/\//i, 'https://');
      const u = new URL(normalizedForUrl);
      const rawSecret = (u.searchParams.get('secret') || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
      if (rawSecret.length < 16) {
        return {
          valid: false,
          error: 'Scanned otpauth:// QR code is missing a valid Base32 secret (minimum 16 chars).'
        };
      }
      const rawLabel = decodeURIComponent(u.pathname.replace(/^\/+/, ''));
      let labelIssuer = '';
      let account = rawLabel;
      if (rawLabel.includes(':')) {
        const [iss, acc] = rawLabel.split(':', 2);
        labelIssuer = iss.trim();
        account = (acc || '').trim();
      }
      const issuer = (u.searchParams.get('issuer') || labelIssuer || 'Authenticator').trim();
      const digits = Number(u.searchParams.get('digits') || 6);
      const period = Number(u.searchParams.get('period') || 30);
      const algorithm = (u.searchParams.get('algorithm') || 'SHA1').toUpperCase();
      return {
        valid: true,
        secret: rawSecret,
        issuer,
        account: account || undefined,
        digits: Number.isFinite(digits) && digits > 0 ? digits : 6,
        period: Number.isFinite(period) && period > 0 ? period : 30,
        algorithm,
        rawUri: trimmed
      };
    } catch {
      return { valid: false, error: 'Malformed otpauth://totp URI in scanned QR code.' };
    }
  }

  // Case 2: Raw Base32 Secret Key
  const cleanedBase32 = trimmed.toUpperCase().replace(/[^A-Z2-7]/g, '');
  if (cleanedBase32.length >= 16 && /^[A-Z2-7\s-]+$/i.test(trimmed)) {
    return {
      valid: true,
      secret: cleanedBase32,
      issuer: 'Imported Base32 Key',
      digits: 6,
      period: 30,
      algorithm: 'SHA1'
    };
  }

  return {
    valid: false,
    error: 'QR code does not contain an otpauth://totp URI or valid Base32 TOTP secret.'
  };
}

function decodeBase32ToBytes(secret: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (let i = 0; i < clean.length; i++) {
    const idx = alphabet.indexOf(clean[i]);
    if (idx >= 0) {
      bits += idx.toString(2).padStart(5, '0');
    }
  }
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }
  return out;
}

export async function computeBrowserTotpCode(secret: string, period = 30, digits = 6): Promise<string> {
  const keyBytes = decodeBase32ToBytes(secret);
  const counter = Math.floor(Date.now() / 1000 / period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes.buffer as ArrayBuffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', cryptoKey, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const binCode =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binCode % Math.pow(10, digits)).padStart(digits, '0');
}

export interface AuthenticatorQrComponentProps {
  pendingEnroll?: TotpPendingEnrollData | null;
  secret?: string;
  issuer?: string;
  accountName?: string;
  isAuthenticated?: boolean;
  confirmCode: string;
  busy: boolean;
  onConfirmCodeChange: (val: string) => void;
  onConfirmEnroll: () => void;
  onCancelEnroll: () => void;
  onImportScannedSecret: (payload: { secret: string; currentPassword: string; code: string }) => Promise<boolean>;
  initialScannerOpen?: boolean;
  onScannerClose?: () => void;
}

export const AuthenticatorQrComponent: React.FC<AuthenticatorQrComponentProps> = ({
  pendingEnroll = null,
  secret,
  issuer,
  accountName,
  isAuthenticated = false,
  confirmCode,
  busy,
  onConfirmCodeChange,
  onConfirmEnroll,
  onCancelEnroll,
  onImportScannedSecret,
  initialScannerOpen = false,
  onScannerClose
}) => {
  const { isLight } = useTheme();
  const [backupConfirmed, setBackupConfirmed] = useState(false);
  const [showQrCode, setShowQrCode] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [totpSecondsLeft, setTotpSecondsLeft] = useState<number>(() => 30 - (Math.floor(Date.now() / 1000) % 30));

  const [scannerOpen, setScannerOpen] = useState(initialScannerOpen);
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [scannedData, setScannedData] = useState<ParsedTotpQrPayload | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [importPassword, setImportPassword] = useState('');
  const [importCode, setImportCode] = useState('');
  const [generatingPreviewCode, setGeneratingPreviewCode] = useState(false);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const effectiveSecret = (pendingEnroll?.secret || secret || '').trim();
  const effectiveIssuer = (pendingEnroll?.issuer || issuer || 'ServerlessSecOps').trim();
  const effectiveAccount = (accountName || 'principal').trim();
  const provisioningUri =
    pendingEnroll?.provisioningUri ||
    (effectiveSecret
      ? `otpauth://totp/${encodeURIComponent(effectiveIssuer)}:${encodeURIComponent(effectiveAccount)}?secret=${effectiveSecret}&issuer=${encodeURIComponent(effectiveIssuer)}&algorithm=SHA1&digits=6&period=30`
      : '');

  useEffect(() => {
    setScannerOpen(initialScannerOpen);
  }, [initialScannerOpen]);

  // Reset protected QR state whenever a fresh secret/enrollment challenge starts
  useEffect(() => {
    setBackupConfirmed(false);
    setShowQrCode(false);
  }, [pendingEnroll?.enrollmentId, effectiveSecret]);

  // Live 30-second RFC 6238 OTP refresh countdown timer
  useEffect(() => {
    const tick = () => setTotpSecondsLeft(30 - (Math.floor(Date.now() / 1000) % 30));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  const stopCameraStream = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore track cleanup error
        }
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      try {
        videoRef.current.srcObject = null;
      } catch {
        // ignore video cleanup error
      }
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => {
      stopCameraStream();
    };
  }, [stopCameraStream]);

  const handleDecodedQrString = useCallback(
    (rawText: string) => {
      const parsed = parseTotpQrPayload(rawText);
      if (!parsed.valid || !parsed.secret) {
        setScanError(parsed.error || 'Unrecognized QR code format.');
        return;
      }
      setScanError(null);
      setScannedData(parsed);
      stopCameraStream();

      // If scanning the currently displayed enrollment secret, auto-fill live TOTP confirmation code
      if (effectiveSecret && parsed.secret === effectiveSecret.toUpperCase().replace(/[^A-Z2-7]/g, '')) {
        computeBrowserTotpCode(parsed.secret, parsed.period || 30, parsed.digits || 6)
          .then((liveCode) => {
            onConfirmCodeChange(liveCode);
          })
          .catch(() => {});
      }
    },
    [effectiveSecret, onConfirmCodeChange, stopCameraStream]
  );

  const scanVideoFrameLoop = useCallback(() => {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas || !streamRef.current) return;

    if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: 'attemptBoth'
        });
        if (decoded?.data) {
          handleDecodedQrString(decoded.data);
          return;
        }
      }
    }

    rafRef.current = requestAnimationFrame(scanVideoFrameLoop);
  }, [handleDecodedQrString]);

  const startCameraScanner = async () => {
    setCameraError(null);
    setScanError(null);
    setScannedData(null);
    setScannerOpen(true);

    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      setCameraError('Camera API is unavailable in this browser context. Upload a QR screenshot image below instead.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
        audio: false
      });
      // Release probe stream immediately so react-qr-reader owns camera hardware cleanly
      for (const track of stream.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore
        }
      }
      setCameraActive(true);
    } catch (err: any) {
      setCameraError(
        err?.name === 'NotAllowedError'
          ? 'Camera permission denied. Allow camera access or upload a QR image below.'
          : err?.message || 'Unable to access camera hardware. Use QR image upload below.'
      );
      stopCameraStream();
    }
  };

  const handleImageFileScan = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setScanError(null);
    setCameraError(null);

    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = canvasRef.current || document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          setScanError('Unable to decode QR image buffer.');
          return;
        }
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: 'attemptBoth'
        });
        if (!decoded?.data) {
          setScanError('No valid QR code found in the selected image.');
          return;
        }
        handleDecodedQrString(decoded.data);
      };
      img.onerror = () => setScanError('Failed to read selected image file.');
      img.src = String(reader.result || '');
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  };

  const handleCopySecret = async () => {
    if (!effectiveSecret) return;
    try {
      await navigator.clipboard?.writeText(effectiveSecret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 1800);
    } catch {
      // ignore headless clipboard errors
    }
  };

  const closeScannerPanel = () => {
    stopCameraStream();
    setScannerOpen(false);
    setScannedData(null);
    setScanError(null);
    setCameraError(null);
    onScannerClose?.();
  };

  if (!isAuthenticated) {
    return (
      <div
        data-testid="authenticator-qr-locked"
        className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
          isLight ? 'bg-amber-50 border-amber-200 text-amber-900' : 'bg-amber-950/30 border-amber-500/35 text-amber-200'
        }`}
      >
        <Lock className="w-4 h-4 shrink-0 mt-0.5 text-amber-500" />
        <div>
          <strong className="block">Protected Authenticator Enrollment Locked</strong>
          <span className="text-[11px]">
            TOTP enrollment QR codes and secret keys are available only after initial authentication.
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-3">
        {scannerOpen ? (
          /* SCANNER VIEW */
          <motion.div
            key="totp-qr-scanner-panel"
            initial={{ opacity: 0, y: 10, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.98 }}
            transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
            data-testid="totp-qr-scanner-panel"
            className={`p-3.5 rounded-xl border space-y-3 ${
              isLight ? 'bg-slate-50 border-blue-200' : 'bg-slate-950/90 border-blue-500/35'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Camera className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                <span className={`text-xs font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Camera QR Code Scanner — Quick TOTP Key Import
                </span>
              </div>
              <button
                type="button"
                onClick={closeScannerPanel}
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                  isLight ? 'bg-white border-slate-300 text-slate-700 hover:bg-slate-100' : 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
                }`}
              >
                <X className="w-3.5 h-3.5" />
                <span>Cancel Scan</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {!cameraActive ? (
                <button
                  type="button"
                  onClick={startCameraScanner}
                  className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                >
                  <Camera className="w-3.5 h-3.5" />
                  <span>Start Camera Scan</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={stopCameraStream}
                  className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
                    isLight ? 'bg-rose-50 border-rose-300 text-rose-700' : 'bg-rose-950/60 border-rose-700 text-rose-300'
                  }`}
                >
                  <CameraOff className="w-3.5 h-3.5" />
                  <span>Stop Camera</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
                  isLight
                    ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-800'
                    : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Scan QR Image File</span>
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                onChange={handleImageFileScan}
                className="hidden"
              />
            </div>

            {cameraError && (
              <div
                className={`p-2.5 rounded-lg border text-[11px] flex items-center gap-2 ${
                  isLight ? 'bg-amber-50 border-amber-300 text-amber-900' : 'bg-amber-950/50 border-amber-500/40 text-amber-300'
                }`}
              >
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{cameraError}</span>
              </div>
            )}

            {scanError && (
              <div
                className={`p-2.5 rounded-lg border text-[11px] flex items-center gap-2 ${
                  isLight ? 'bg-rose-50 border-rose-300 text-rose-800' : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
                }`}
              >
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{scanError}</span>
              </div>
            )}

            {cameraActive && typeof navigator !== 'undefined' && Boolean(navigator.mediaDevices?.getUserMedia) && (
              <div
                data-testid="react-qr-reader-container"
                className="relative rounded-xl overflow-hidden border border-blue-500/40 bg-black aspect-video max-h-60 flex items-center justify-center"
              >
                <QrReaderView
                  constraints={{ facingMode: 'environment' }}
                  scanDelay={300}
                  videoId="totp-qr-reader-video"
                  containerStyle={{ width: '100%', height: '100%' }}
                  videoContainerStyle={{ width: '100%', height: '100%', paddingTop: 0 }}
                  videoStyle={{ width: '100%', height: '100%', objectFit: 'cover' }}
                  onResult={(result: any, error: any) => {
                    const text =
                      typeof result?.getText === 'function'
                        ? result.getText()
                        : typeof result?.text === 'string'
                        ? result.text
                        : '';
                    if (text) {
                      handleDecodedQrString(text);
                    } else if (error && error?.name === 'NotAllowedError') {
                      setCameraError('Camera permission denied. Allow camera access or upload a QR image below.');
                      stopCameraStream();
                    }
                  }}
                />
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                  <div className="w-40 h-40 rounded-xl border-2 border-emerald-400/90 shadow-[0_0_0_9999px_rgba(0,0,0,0.35)]" />
                </div>
                <span className="absolute bottom-2 left-2 px-2 py-0.5 rounded bg-black/70 text-[10px] font-mono text-emerald-300">
                  Scanning for otpauth://totp QR...
                </span>
              </div>
            )}
            <canvas ref={canvasRef} className="hidden" />

            {scannedData?.valid && scannedData.secret && (
              <motion.div
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                className={`p-3 rounded-xl border space-y-2.5 ${
                  isLight ? 'bg-white border-emerald-300' : 'bg-slate-900 border-emerald-500/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Scanned TOTP Key Detected ({scannedData.issuer || 'Authenticator'})</span>
                  </div>
                  {scannedData.account && (
                    <span className={`text-[10px] font-mono ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      {scannedData.account}
                    </span>
                  )}
                </div>

                <div
                  className={`p-2 rounded border text-[11px] font-mono flex items-center justify-between gap-2 ${
                    isLight ? 'bg-slate-50 border-slate-200 text-slate-700' : 'bg-slate-950 border-slate-800 text-slate-300'
                  }`}
                >
                  <span className="flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                    <span>
                      Key: {scannedData.secret.slice(0, 4)}••••{scannedData.secret.slice(-4)} ({scannedData.algorithm || 'SHA1'} / {scannedData.period || 30}s)
                    </span>
                  </span>
                  <button
                    type="button"
                    disabled={generatingPreviewCode}
                    onClick={async () => {
                      if (!scannedData.secret) return;
                      setGeneratingPreviewCode(true);
                      try {
                        const code = await computeBrowserTotpCode(
                          scannedData.secret,
                          scannedData.period || 30,
                          scannedData.digits || 6
                        );
                        setImportCode(code);
                      } finally {
                        setGeneratingPreviewCode(false);
                      }
                    }}
                    className={`px-2 py-0.5 rounded border text-[10px] font-semibold flex items-center gap-1 cursor-pointer ${
                      isLight
                        ? 'bg-blue-50 hover:bg-blue-100 border-blue-200 text-blue-700'
                        : 'bg-blue-500/15 hover:bg-blue-500/25 border-blue-500/35 text-blue-300'
                    }`}
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>{generatingPreviewCode ? 'Computing...' : 'Fill Live 6-Digit Code'}</span>
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    type="password"
                    value={importPassword}
                    onChange={(e) => setImportPassword(e.target.value)}
                    placeholder="Current password (reauthentication)"
                    className={`px-3 py-2 border rounded-lg text-xs font-mono ${
                      isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                    }`}
                  />
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={importCode}
                    onChange={(e) => setImportCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="6-digit verification code"
                    className={`px-3 py-2 border rounded-lg text-xs font-mono tracking-widest ${
                      isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-950 border-slate-800 text-white'
                    }`}
                  />
                </div>

                <div className="flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={closeScannerPanel}
                    className={`px-3 py-1.5 rounded-lg border text-xs cursor-pointer ${
                      isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-950 border-slate-700 text-slate-300'
                    }`}
                  >
                    Cancel Scan
                  </button>
                  <button
                    type="button"
                    disabled={busy || !importPassword || importCode.length !== 6}
                    onClick={async () => {
                      if (!scannedData.secret) return;
                      const ok = await onImportScannedSecret({
                        secret: scannedData.secret,
                        currentPassword: importPassword,
                        code: importCode
                      });
                      if (ok) {
                        setImportPassword('');
                        setImportCode('');
                        closeScannerPanel();
                      }
                    }}
                    className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Import &amp; Enable Authenticator</span>
                  </button>
                </div>
              </motion.div>
            )}
          </motion.div>
        ) : (pendingEnroll || effectiveSecret) ? (
          /* DISPLAY VIEW (PROTECTED QR VISIBILITY UNTIL BACKUP CONFIRMED) */
          <motion.div
            key={pendingEnroll?.enrollmentId || effectiveSecret}
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.97 }}
            transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
            data-testid="authenticator-qr-card"
            className={`p-3.5 rounded-xl border space-y-3 shadow-sm ${
              isLight ? 'bg-white border-blue-200' : 'bg-slate-950 border-blue-500/35'
            }`}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className={`font-bold text-xs flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                <QrCode className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                <span>Scan QR Code in Google Authenticator / Authy</span>
              </div>
              <div className="flex items-center gap-2">
                <span
                  className={`text-[11px] font-mono tabular-nums flex items-center gap-1 px-2 py-0.5 rounded border ${
                    isLight ? 'bg-blue-50 border-blue-200 text-blue-700' : 'bg-blue-500/15 border-blue-500/35 text-blue-300'
                  }`}
                >
                  <Clock className="w-3 h-3" />
                  <span>Refreshes in {totpSecondsLeft}s</span>
                </span>
                <button
                  type="button"
                  onClick={startCameraScanner}
                  className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                    isLight
                      ? 'bg-blue-50 hover:bg-blue-100 border-blue-200 text-blue-700'
                      : 'bg-blue-500/15 hover:bg-blue-500/25 border-blue-500/35 text-blue-300'
                  }`}
                >
                  <Camera className="w-3 h-3" />
                  <span>Scan Import</span>
                </button>
              </div>
            </div>

            {/* Step 1: Manual Secret Backup + Confirmation Checkbox */}
            <div
              className={`text-[11px] font-mono break-all p-2.5 rounded-lg border flex items-center justify-between gap-2 ${
                isLight ? 'bg-slate-50 border-slate-200 text-slate-800' : 'bg-slate-900 border-slate-800 text-slate-200'
              }`}
            >
              <span className="truncate">Secret: {effectiveSecret}</span>
              <button
                type="button"
                onClick={handleCopySecret}
                className={`px-2 py-0.5 rounded border text-[10px] font-semibold flex items-center gap-1 shrink-0 cursor-pointer ${
                  isLight ? 'bg-white border-slate-300 text-slate-700' : 'bg-slate-950 border-slate-700 text-slate-300'
                }`}
              >
                {copiedSecret ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                <span>{copiedSecret ? 'Copied' : 'Copy'}</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                className={`inline-flex items-center gap-2 text-xs cursor-pointer select-none ${
                  isLight ? 'text-slate-700' : 'text-slate-300'
                }`}
              >
                <input
                  type="checkbox"
                  data-testid="backup-confirm-checkbox"
                  checked={backupConfirmed}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setBackupConfirmed(checked);
                    if (!checked) setShowQrCode(false);
                  }}
                  className="w-3.5 h-3.5 rounded border-slate-400 text-blue-600 focus:ring-blue-500"
                />
                <span>I have safely backed up my manual secret key</span>
              </label>

              <button
                type="button"
                disabled={!backupConfirmed}
                onClick={() => setShowQrCode((prev) => !prev)}
                className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-45 disabled:cursor-not-allowed text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer transition-all"
              >
                {showQrCode ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{showQrCode ? 'Hide QR Code' : 'Show QR Code'}</span>
              </button>
            </div>

            {/* Step 2: Protected QR Code Display (qrcode.react SVG with fade-in animation) */}
            <AnimatePresence>
              {backupConfirmed && showQrCode && provisioningUri ? (
                <motion.div
                  key="qr-visible-frame"
                  initial={{ opacity: 0, scale: 0.92 }}
                  animate={{ opacity: 1, scale: 1 }}
                  exit={{ opacity: 0, scale: 0.94 }}
                  transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
                  data-testid="authenticator-qr-svg-wrap"
                  className="flex flex-col sm:flex-row items-center gap-4 pt-1"
                >
                  <div className="p-2.5 rounded-xl border border-slate-300 bg-white shadow-sm shrink-0">
                    <QRCodeSVG
                      value={provisioningUri}
                      size={140}
                      level="M"
                      includeMargin={false}
                    />
                  </div>
                  <div className={`text-[11px] space-y-1.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    <div className={`font-semibold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                      Issuer: {effectiveIssuer} · Account: {effectiveAccount}
                    </div>
                    <p>
                      Scan this QR code with Google Authenticator, Authy, or 1Password, then enter the live 6-digit verification code below to activate TOTP.
                    </p>
                  </div>
                </motion.div>
              ) : (
                <div
                  data-testid="authenticator-qr-protected-placeholder"
                  className={`p-3 rounded-xl border border-dashed text-[11px] flex items-center gap-2 ${
                    isLight ? 'bg-slate-50 border-slate-300 text-slate-600' : 'bg-slate-900/70 border-slate-700 text-slate-400'
                  }`}
                >
                  <Lock className="w-3.5 h-3.5 shrink-0 text-blue-500" />
                  <span>
                    QR code is hidden in protected state. Confirm manual secret backup above, then click <strong>Show QR Code</strong>.
                  </span>
                </div>
              )}
            </AnimatePresence>

            {pendingEnroll && (
              <div className="flex flex-col sm:flex-row gap-2 pt-1">
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={confirmCode}
                  onChange={(e) => onConfirmCodeChange(e.target.value.replace(/\D/g, ''))}
                  placeholder="Enter 6-digit app code to confirm"
                  className={`flex-1 px-3 py-2 border rounded-lg text-xs font-mono tracking-widest ${
                    isLight ? 'bg-slate-50 border-slate-300 text-slate-900' : 'bg-slate-900 border-slate-700 text-white'
                  }`}
                />
                <button
                  type="button"
                  disabled={busy || confirmCode.length !== 6}
                  onClick={onConfirmEnroll}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-bold text-xs cursor-pointer"
                >
                  Confirm &amp; Enable
                </button>
                <button
                  type="button"
                  onClick={() => {
                    stopCameraStream();
                    onCancelEnroll();
                  }}
                  className={`px-3 py-2 rounded-lg border text-xs cursor-pointer ${
                    isLight ? 'bg-slate-100 border-slate-300 text-slate-700' : 'bg-slate-900 border-slate-700 text-slate-300'
                  }`}
                >
                  Cancel
                </button>
              </div>
            )}
          </motion.div>
        ) : null}
    </div>
  );
};
