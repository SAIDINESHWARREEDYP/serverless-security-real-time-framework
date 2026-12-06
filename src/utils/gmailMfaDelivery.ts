import { initializeApp, getApps, type FirebaseApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  type Auth,
  type User as FirebaseUser
} from 'firebase/auth';

export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.send'] as const;
export const ADMIN_DESIGNATED_EMAIL = 'saidineshreddyp255@gmail.com';
/** @deprecated Kept strictly for legacy symbol compatibility; NEVER use as ordinary user destination */
export const DEFAULT_RECOVERY_GMAIL = ADMIN_DESIGNATED_EMAIL;

export function sanitizeFirebaseConfigValue(raw: string | undefined | null): string {
  if (typeof raw !== 'string') return '';
  let cleaned = raw.replace(/[\r\n\0\u200B-\u200D\uFEFF]/g, '').trim();
  while (
    cleaned.length >= 2 &&
    ((cleaned.startsWith('"') && cleaned.endsWith('"')) || (cleaned.startsWith("'") && cleaned.endsWith("'")))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned;
}

export function isPlaceholderFirebaseValue(raw: string | undefined | null): boolean {
  const cleaned = sanitizeFirebaseConfigValue(raw);
  if (!cleaned) return true;
  const lower = cleaned.toLowerCase();
  return (
    lower.includes('set_via_') ||
    lower.includes('your_firebase') ||
    lower.includes('your_google') ||
    lower.includes('your_api_key') ||
    lower.includes('your_oauth') ||
    lower.includes('placeholder') ||
    lower.includes('replace_with') ||
    lower === 'changeme' ||
    lower === 'undefined' ||
    lower === 'null' ||
    /^<[^>]+>$/.test(cleaned)
  );
}

export function isValidFirebaseWebApiKey(apiKey: string | undefined | null): boolean {
  const cleaned = sanitizeFirebaseConfigValue(apiKey);
  if (!cleaned || isPlaceholderFirebaseValue(cleaned)) return false;
  if (/\s/.test(cleaned)) return false;
  return /^AIza[0-9A-Za-z_-]{20,}$/.test(cleaned);
}

export function isValidBrowserGoogleOAuthClientId(clientId: string | undefined | null): boolean {
  const cleaned = sanitizeFirebaseConfigValue(clientId);
  if (!cleaned || isPlaceholderFirebaseValue(cleaned)) return false;
  if (/\s/.test(cleaned)) return false;
  return cleaned.length >= 28 && cleaned.endsWith('.apps.googleusercontent.com');
}

function readPublicEnv(viteReader: () => string | undefined, nodeEnvKey: string): string {
  try {
    const val = sanitizeFirebaseConfigValue(viteReader());
    if (val) return isPlaceholderFirebaseValue(val) ? '' : val;
  } catch {
    // import.meta.env is undefined in pure Node tsx test runtime
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[nodeEnvKey] === 'string') {
    const val = sanitizeFirebaseConfigValue(process.env[nodeEnvKey]);
    return val && !isPlaceholderFirebaseValue(val) ? val : '';
  }
  return '';
}

export function getFirebaseClientConfigFromEnv() {
  return {
    apiKey: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_API_KEY, 'VITE_FIREBASE_API_KEY'),
    authDomain: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_AUTH_DOMAIN, 'VITE_FIREBASE_AUTH_DOMAIN'),
    projectId: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_PROJECT_ID, 'VITE_FIREBASE_PROJECT_ID'),
    storageBucket: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_STORAGE_BUCKET, 'VITE_FIREBASE_STORAGE_BUCKET'),
    messagingSenderId: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_MESSAGING_SENDER_ID, 'VITE_FIREBASE_MESSAGING_SENDER_ID'),
    appId: readPublicEnv(() => import.meta.env?.VITE_FIREBASE_APP_ID, 'VITE_FIREBASE_APP_ID'),
    oAuthClientId: readPublicEnv(() => import.meta.env?.VITE_GOOGLE_OAUTH_CLIENT_ID, 'VITE_GOOGLE_OAUTH_CLIENT_ID')
  };
}

export function getFirebaseClientConfigValidation() {
  const rawApiKey = (() => {
    try {
      const v = sanitizeFirebaseConfigValue(import.meta.env?.VITE_FIREBASE_API_KEY);
      if (v) return v;
    } catch {
      // ignore
    }
    return typeof process !== 'undefined' && process.env ? sanitizeFirebaseConfigValue(process.env.VITE_FIREBASE_API_KEY) : '';
  })();

  const cfg = getFirebaseClientConfigFromEnv();
  const firebaseApiKeyValid = isValidFirebaseWebApiKey(rawApiKey);
  const firebaseConfigured = Boolean(
    firebaseApiKeyValid && cfg.authDomain && cfg.projectId && cfg.appId
  );
  const directOAuthConfigured = isValidBrowserGoogleOAuthClientId(cfg.oAuthClientId);

  let errorCode: string | null = null;
  let reason: string | null = null;
  if (rawApiKey && !firebaseApiKeyValid) {
    errorCode = 'FIREBASE_API_KEY_INVALID';
    reason =
      'VITE_FIREBASE_API_KEY is malformed or contains a placeholder value (expected a real Firebase Web API key starting with AIza...).';
  } else if (!firebaseConfigured && !directOAuthConfigured) {
    errorCode = 'FIREBASE_AND_GSI_NOT_CONFIGURED';
    reason =
      'Browser Firebase Sign-In (VITE_FIREBASE_API_KEY) and direct Google OAuth (VITE_GOOGLE_OAUTH_CLIENT_ID) are not configured. Prefer server-side Gmail OAuth Sender (GMAIL_CLIENT_ID + GMAIL_CLIENT_SECRET) in the Admin Console.';
  }

  return {
    firebaseConfigured,
    firebaseApiKeyValid,
    directOAuthConfigured,
    errorCode,
    reason
  };
}

export function getGoogleOAuthProjectLabel(): string {
  return getFirebaseClientConfigFromEnv().projectId || 'configured Google Cloud OAuth project';
}

export class GmailAuthExpiredError extends Error {
  constructor(message = 'Google Gmail session expired. Please sign in with Google again.') {
    super(message);
    this.name = 'GmailAuthExpiredError';
  }
}

export interface ParsedGoogleOAuthError {
  isAccessDenied: boolean;
  isInvalidFirebaseApiKey?: boolean;
  errorCode?: string;
  message: string;
  guidance?: string;
}

export function parseGoogleOAuthError(err: any): ParsedGoogleOAuthError {
  const rawCode = String(err?.code || err?.error || '').toLowerCase();
  const rawMessage = String(err?.message || err?.error_description || '');
  const lower = `${rawCode} ${rawMessage}`.toLowerCase();

  const isInvalidFirebaseApiKey =
    lower.includes('auth/api-key-not-valid') ||
    lower.includes('api-key-not-valid') ||
    lower.includes('auth/invalid-api-key') ||
    lower.includes('api key not valid');

  if (isInvalidFirebaseApiKey) {
    return {
      isAccessDenied: false,
      isInvalidFirebaseApiKey: true,
      errorCode: 'FIREBASE_API_KEY_INVALID',
      message:
        'Firebase Web API Key is invalid or missing (auth/api-key-not-valid). VITE_FIREBASE_API_KEY must be a valid Firebase Web API key (AIza...), not an OAuth Client ID or placeholder.',
      guidance:
        'Separation of credentials: Browser Firebase Sign-In uses VITE_FIREBASE_API_KEY (or direct GSI uses VITE_GOOGLE_OAUTH_CLIENT_ID ending in .apps.googleusercontent.com), whereas Server-Side Gmail OAuth Sender uses backend GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, GMAIL_TOKEN_ENCRYPTION_KEY, EMAIL_FROM, and GOOGLE_OAUTH_REDIRECT_URI.'
    };
  }

  const isAccessDenied =
    lower.includes('access_denied') ||
    lower.includes('403') ||
    lower.includes('not completed the google verification') ||
    lower.includes('developer-approved testers') ||
    lower.includes('admin_policy_enforced');

  if (isAccessDenied) {
    const projectLabel = getGoogleOAuthProjectLabel();
    return {
      isAccessDenied: true,
      errorCode: 'GOOGLE_OAUTH_ACCESS_DENIED',
      message:
        `Google OAuth Error 403 (access_denied): OAuth client in "${projectLabel}" is in Google Testing Mode and only developer-approved test accounts can sign in.`,
      guidance:
        'Fix options: (1) Open Google Cloud Console -> Google Auth Platform -> Audience -> Test Users and add saidineshreddyp255@gmail.com (or publish the app), (2) sign in with a registered Test User account, or (3) configure server RESEND_API_KEY / GMAIL_REFRESH_TOKEN so backend delivery works without client OAuth.'
    };
  }

  return {
    isAccessDenied: false,
    message: rawMessage || 'Google Sign-In failed or was cancelled.'
  };
}

// Strict in-memory token store (NEVER persisted to localStorage or sessionStorage)
let cachedAccessToken: string | null = null;
let cachedFirebaseUser: FirebaseUser | null = null;
let firebaseAppInstance: FirebaseApp | null = null;
let firebaseAuthInstance: Auth | null = null;
let authListenerBound = false;

const authListeners = new Set<(state: { connected: boolean; email: string | null }) => void>();

function notifyListeners() {
  const state = {
    connected: Boolean(cachedAccessToken),
    email: cachedFirebaseUser?.email || null
  };
  authListeners.forEach((cb) => {
    try {
      cb(state);
    } catch {
      // Ignore subscriber UI error
    }
  });
}

export function getFirebaseAuthSafe(): Auth | null {
  if (typeof window === 'undefined') return null;
  try {
    const cfg = getFirebaseClientConfigFromEnv();
    if (!isValidFirebaseWebApiKey(cfg.apiKey) || !cfg.authDomain || !cfg.projectId || !cfg.appId) {
      return null;
    }
    if (!firebaseAppInstance) {
      firebaseAppInstance = getApps().length > 0 ? getApps()[0] : initializeApp(cfg);
    }
    if (!firebaseAuthInstance) {
      firebaseAuthInstance = getAuth(firebaseAppInstance);
    }
    if (!authListenerBound && firebaseAuthInstance) {
      authListenerBound = true;
      onAuthStateChanged(firebaseAuthInstance, (user) => {
        cachedFirebaseUser = user;
        if (!user) {
          cachedAccessToken = null;
        }
        notifyListeners();
      });
    }
    return firebaseAuthInstance;
  } catch {
    return null;
  }
}

export function subscribeGmailAuthState(
  callback: (state: { connected: boolean; email: string | null }) => void
): () => void {
  authListeners.add(callback);
  getFirebaseAuthSafe();
  callback({
    connected: Boolean(cachedAccessToken),
    email: cachedFirebaseUser?.email || null
  });
  return () => {
    authListeners.delete(callback);
  };
}

export function getGmailAccessToken(): string | null {
  return cachedAccessToken;
}

export function getGmailConnectedAccount(): string | null {
  return cachedFirebaseUser?.email || null;
}

/**
 * Sets an in-memory access token (primarily for session OAuth / test harnesses; never touches Web Storage).
 */
export function setGmailAccessTokenInMemory(token: string | null, email?: string | null) {
  cachedAccessToken = token && token.trim() ? token.trim() : null;
  if (email !== undefined) {
    cachedFirebaseUser = email ? ({ email } as FirebaseUser) : null;
  }
  notifyListeners();
}

export function clearGmailAccessToken() {
  cachedAccessToken = null;
  notifyListeners();
}

export async function googleSignInDirectOAuth(): Promise<{ accessToken: string; email: string | null }> {
  if (typeof window === 'undefined') {
    throw new Error('Google OAuth is unavailable outside a browser context.');
  }

  const clientId = getFirebaseClientConfigFromEnv().oAuthClientId;
  if (!isValidBrowserGoogleOAuthClientId(clientId)) {
    throw new Error(
      'Browser Google OAuth Client ID (VITE_GOOGLE_OAUTH_CLIENT_ID) is missing or invalid (expected .apps.googleusercontent.com). Use Server-Side Gmail OAuth Sender in the Admin Console (configured via GMAIL_CLIENT_ID + GMAIL_CLIENT_SECRET) or configure valid VITE_FIREBASE_API_KEY / VITE_GOOGLE_OAUTH_CLIENT_ID.'
    );
  }

  const g = (window as any).google;
  if (!g?.accounts?.oauth2?.initTokenClient) {
    await new Promise<void>((resolve, reject) => {
      const existing = document.querySelector('script[src="https://accounts.google.com/gsi/client"]');
      if (existing) {
        existing.addEventListener('load', () => resolve(), { once: true });
        existing.addEventListener('error', () => reject(new Error('Failed to load Google Identity Services script.')), { once: true });
        setTimeout(() => {
          if ((window as any).google?.accounts?.oauth2?.initTokenClient) resolve();
          else reject(new Error('Timed out waiting for Google Identity Services.'));
        }, 4000);
        return;
      }
      const script = document.createElement('script');
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.defer = true;
      script.onload = () => resolve();
      script.onerror = () => reject(new Error('Failed to load Google Identity Services script.'));
      document.head.appendChild(script);
    });
  }

  const oauth2 = (window as any).google?.accounts?.oauth2;
  if (!oauth2?.initTokenClient) {
    throw new Error('Google Identity Services OAuth2 client is not ready. Please allow accounts.google.com and retry.');
  }

  const accessToken = await new Promise<string>((resolve, reject) => {
    let settled = false;
    const client = oauth2.initTokenClient({
      client_id: clientId,
      scope: GMAIL_SCOPES.join(' '),
      callback: (resp: any) => {
        if (settled) return;
        settled = true;
        if (resp?.error) {
          const parsed = parseGoogleOAuthError(resp);
          reject(new Error(parsed.guidance ? `${parsed.message} ${parsed.guidance}` : parsed.message));
          return;
        }
        if (!resp?.access_token) {
          reject(new Error('Google OAuth completed without granting a Gmail send access token.'));
          return;
        }
        resolve(resp.access_token);
      },
      error_callback: (err: any) => {
        if (settled) return;
        settled = true;
        if (err?.type === 'popup_closed') {
          reject(new Error('Google sign-in popup was closed before completing authorization.'));
          return;
        }
        if (err?.type === 'popup_failed_to_open') {
          reject(new Error('Browser blocked the Google sign-in popup. Allow popups for this preview and retry.'));
          return;
        }
        const parsed = parseGoogleOAuthError(err);
        reject(new Error(parsed.guidance ? `${parsed.message} ${parsed.guidance}` : parsed.message));
      }
    });
    client.requestAccessToken({ prompt: 'consent' });
  });

  cachedAccessToken = accessToken;
  if (!cachedFirebaseUser) {
    cachedFirebaseUser = { email: 'Authorized Google Account' } as FirebaseUser;
  }
  notifyListeners();
  return {
    accessToken,
    email: cachedFirebaseUser?.email || null
  };
}

export async function googleSignInForGmail(): Promise<{ accessToken: string; email: string | null }> {
  const cfgValidation = getFirebaseClientConfigValidation();
  const auth = getFirebaseAuthSafe();
  if (!auth) {
    if (cfgValidation.directOAuthConfigured) {
      return googleSignInDirectOAuth();
    }
    throw new Error(
      cfgValidation.reason ||
        'Browser Firebase Sign-In is unavailable because VITE_FIREBASE_API_KEY is missing or invalid. Use Server-Side Gmail OAuth Sender or set valid VITE_FIREBASE_API_KEY / VITE_GOOGLE_OAUTH_CLIENT_ID.'
    );
  }

  const provider = new GoogleAuthProvider();
  for (const scope of GMAIL_SCOPES) {
    provider.addScope(scope);
  }
  provider.setCustomParameters({
    prompt: 'select_account consent',
    include_granted_scopes: 'true'
  });

  try {
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    const accessToken = credential?.accessToken || null;
    if (!accessToken) {
      cachedFirebaseUser = result.user;
      return await googleSignInDirectOAuth();
    }

    cachedFirebaseUser = result.user;
    cachedAccessToken = accessToken;
    notifyListeners();
    return {
      accessToken,
      email: result.user?.email || null
    };
  } catch (err: any) {
    const code = String(err?.code || '').toLowerCase();
    const msgLower = String(err?.message || '').toLowerCase();
    if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
      throw new Error('Google sign-in window was closed before completion.');
    }
    if (
      code === 'auth/api-key-not-valid' ||
      code === 'auth/invalid-api-key' ||
      msgLower.includes('api-key-not-valid')
    ) {
      if (isValidBrowserGoogleOAuthClientId(getFirebaseClientConfigFromEnv().oAuthClientId)) {
        return googleSignInDirectOAuth();
      }
      const parsedApiKeyErr = parseGoogleOAuthError(err);
      throw new Error(
        parsedApiKeyErr.guidance
          ? `${parsedApiKeyErr.message} ${parsedApiKeyErr.guidance}`
          : parsedApiKeyErr.message
      );
    }
    if (
      code === 'auth/operation-not-allowed' ||
      code === 'auth/unauthorized-domain' ||
      code === 'auth/configuration-not-found' ||
      code === 'auth/internal-error'
    ) {
      return googleSignInDirectOAuth();
    }
    if (code === 'auth/popup-blocked') {
      throw new Error('Popup was blocked by your browser. Allow popups for this site and retry.');
    }
    const parsed = parseGoogleOAuthError(err);
    throw new Error(parsed.guidance ? `${parsed.message} ${parsed.guidance}` : parsed.message);
  }
}

export async function gmailSignOut(): Promise<void> {
  cachedAccessToken = null;
  cachedFirebaseUser = null;
  const auth = getFirebaseAuthSafe();
  if (auth) {
    try {
      await signOut(auth);
    } catch {
      // Ignore sign-out errors if running offline
    }
  }
  notifyListeners();
}

export function normalizeAndValidateAuthEmailClient(raw?: string | null): {
  valid: boolean;
  normalized?: string;
  error?: string;
} {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed) {
    return { valid: true, normalized: undefined };
  }
  if (/[\r\n\0\x01-\x1F\x7F]/.test(trimmed)) {
    return { valid: false, error: 'Authentication Email contains invalid control characters.' };
  }
  const normalized = trimmed.toLowerCase();
  if (normalized.length > 254) {
    return { valid: false, error: 'Authentication Email exceeds 254 characters.' };
  }
  const emailRegex = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
  if (!emailRegex.test(normalized)) {
    return { valid: false, error: 'Please enter a valid Authentication Email address (e.g. user@domain.com).' };
  }
  const [local, domain] = normalized.split('@');
  if (!local || local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return { valid: false, error: 'Invalid email local-part syntax.' };
  }
  if (!domain || !domain.includes('.')) {
    return { valid: false, error: 'Email domain must include a valid top-level domain.' };
  }
  return { valid: true, normalized };
}
