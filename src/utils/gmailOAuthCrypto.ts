/**
 * Shared AES-256-GCM encryption & OAuth helpers for Server-Side Gmail OAuth Sender.
 * Uses standard Web Crypto (crypto.subtle) so Express (Node 22+) and Cloudflare Workers
 * share identical encrypted credential formats, strict 32-byte keys, and key rotation.
 */

export const ADMIN_DESIGNATED_GMAIL_SENDER = 'saidineshreddyp255@gmail.com';
export const GMAIL_SEND_SCOPE = 'https://www.googleapis.com/auth/gmail.send';
export const GMAIL_USERINFO_EMAIL_SCOPE = 'https://www.googleapis.com/auth/userinfo.email';
export const GMAIL_OAUTH_SCOPES = [GMAIL_SEND_SCOPE, GMAIL_USERINFO_EMAIL_SCOPE] as const;
export const GMAIL_CALLBACK_PATH = '/api/oauth/gmail/callback';
export const GMAIL_OAUTH_BINDING_COOKIE = 'gmail_oauth_binding';

const EMAIL_RFC_SYNTAX_REGEX =
  /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

export function sanitizeEnvSecretValue(raw: string | undefined | null): string {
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

export interface NormalizedEmailFromResult {
  valid: boolean;
  configured: boolean;
  address: string;
  domain: string;
  displayName: string;
  formattedFrom: string;
  error?: string;
}

/**
 * Safely parses and validates EMAIL_FROM across Express and Cloudflare Workers.
 * Unwraps accidental balanced surrounding quotes (e.g. '"user@domain.com"'), strips zero-width characters,
 * rejects copy-paste UI artifacts (e.g. trailing 'Copy' / control chars), and verifies strict RFC syntax.
 */
export function parseNormalizedEmailFromConfig(rawFrom: string | undefined | null): NormalizedEmailFromResult {
  if (typeof rawFrom !== 'string' || !rawFrom.trim()) {
    return {
      valid: false,
      configured: false,
      address: '',
      domain: '',
      displayName: '',
      formattedFrom: '',
      error: 'EMAIL_FROM is not configured. Please provide a valid RFC-compliant email address.'
    };
  }

  if (/[\r\n\0\x01-\x1F\x7F]/.test(rawFrom)) {
    return {
      valid: false,
      configured: true,
      address: '',
      domain: '',
      displayName: '',
      formattedFrom: '',
      error: 'EMAIL_FROM contains invalid control characters.'
    };
  }

  let cleaned = rawFrom.replace(/[\u200B-\u200D\uFEFF]/g, '').trim();
  while (
    cleaned.length >= 2 &&
    ((cleaned.startsWith('"') && cleaned.endsWith('"')) || (cleaned.startsWith("'") && cleaned.endsWith("'")))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }

  if (!cleaned) {
    return {
      valid: false,
      configured: false,
      address: '',
      domain: '',
      displayName: '',
      formattedFrom: '',
      error: 'EMAIL_FROM is empty. Please provide a valid RFC-compliant email address.'
    };
  }

  let displayName = '';
  let addrPart = cleaned;
  const angleMatch = cleaned.match(/^(.*)<([^<>]+)>$/);
  if (angleMatch) {
    displayName = angleMatch[1].trim().replace(/^["']+|["']+$/g, '').replace(/[<>"]/g, '').trim();
    addrPart = angleMatch[2].trim();
  }

  addrPart = sanitizeEnvSecretValue(addrPart);
  if (!addrPart) {
    return {
      valid: false,
      configured: true,
      address: '',
      domain: '',
      displayName,
      formattedFrom: '',
      error: 'EMAIL_FROM address is invalid: Please provide a valid RFC-compliant email address.'
    };
  }

  if (/\s/.test(addrPart) || /(?:copy|copied)$/i.test(addrPart) && !/\.(?:com|org|net|edu|gov|io|ai|dev|co|in|uk|us)$/i.test(addrPart)) {
    return {
      valid: false,
      configured: true,
      address: '',
      domain: '',
      displayName,
      formattedFrom: '',
      error: 'EMAIL_FROM address is invalid: Contains whitespace or accidental copy/paste text. Provide a valid RFC-compliant email address.'
    };
  }

  if (addrPart.length > 254 || addrPart.includes('..') || !EMAIL_RFC_SYNTAX_REGEX.test(addrPart)) {
    return {
      valid: false,
      configured: true,
      address: '',
      domain: '',
      displayName,
      formattedFrom: '',
      error: 'EMAIL_FROM address is invalid: Please provide a valid RFC-compliant email address.'
    };
  }

  const lowerAddress = addrPart.toLowerCase();
  const [localPart, domain] = lowerAddress.split('@');
  if (!localPart || localPart.length > 64 || !domain || domain.length > 253 || !domain.includes('.')) {
    return {
      valid: false,
      configured: true,
      address: '',
      domain: '',
      displayName,
      formattedFrom: '',
      error: 'EMAIL_FROM address is invalid: Please provide a valid RFC-compliant email address.'
    };
  }

  const formattedFrom = displayName ? `${displayName} <${lowerAddress}>` : lowerAddress;
  return {
    valid: true,
    configured: true,
    address: lowerAddress,
    domain,
    displayName,
    formattedFrom
  };
}

export const RECOMMENDED_GMAIL_REDIRECT_URIS = [
  'https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback',
  'https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app/api/oauth/gmail/callback'
] as const;

export const TRUSTED_APP_ORIGINS = [
  'https://ais-dev-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app',
  'https://ais-pre-2gbvx5rv6rvvsia4jitmad-712384669760.asia-east1.run.app',
  'https://serverless-securityverification.ai.studio',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
] as const;

export type GmailConnectionState =
  | 'NOT_CONFIGURED'
  | 'OAUTH_PENDING'
  | 'CONNECTED'
  | 'TOKEN_EXPIRED'
  | 'ACCESS_REVOKED'
  | 'FAILED';

export type GmailDeliveryLifecycleState =
  | 'NOT_CONFIGURED'
  | 'OAUTH_PENDING'
  | 'CONNECTED'
  | 'TOKEN_EXPIRED'
  | 'ACCESS_REVOKED'
  | 'SENDING'
  | 'PROVIDER_ACCEPTED'
  | 'DELIVERY_CONFIRMED'
  | 'FAILED';

export type GmailCryptoErrorCode =
  | 'GMAIL_ENCRYPTION_KEY_MISSING'
  | 'GMAIL_ENCRYPTION_KEY_INVALID_LENGTH'
  | 'GMAIL_CIPHER_MALFORMED'
  | 'GMAIL_CIPHER_TAMPERED'
  | 'GMAIL_KEY_NOT_FOUND';

export class GmailCryptoError extends Error {
  public readonly code: GmailCryptoErrorCode;
  constructor(code: GmailCryptoErrorCode, message: string) {
    super(message);
    this.name = 'GmailCryptoError';
    this.code = code;
  }
}

export interface GmailEncryptionKeyRing {
  activeKeyId: string;
  activeKeyBytes: Uint8Array;
  keysById: Map<string, Uint8Array>;
  allKeys: Array<{ keyId: string; keyBytes: Uint8Array }>;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(b64u: string): Uint8Array {
  const clean = b64u.trim();
  const padded = clean.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((clean.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Strictly decodes an AES-256 encryption key to exactly 32 raw bytes.
 * Supported encodings:
 * - 64 hexadecimal characters -> 32 bytes
 * - Base64 or Base64URL string decoding to exact 32 bytes
 * - Raw 32-byte UTF-8 secret string (32 ASCII bytes)
 * Fails closed for missing or non-32-byte keys.
 */
export function decodeStrictAes256KeyBytes(rawKey: string | undefined | null): Uint8Array {
  const trimmed = typeof rawKey === 'string' ? rawKey.trim() : '';
  if (!trimmed) {
    throw new GmailCryptoError(
      'GMAIL_ENCRYPTION_KEY_MISSING',
      'GMAIL_TOKEN_ENCRYPTION_KEY is missing. Set a 32-byte AES-256-GCM key (64 hex chars or 44-char base64) on the server.'
    );
  }

  // 1. 64 hex chars -> exact 32 bytes
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      out[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  // 2. Base64 / Base64URL (32 raw bytes encodes to 43 unpadded or 44 padded chars)
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed) && (trimmed.length === 43 || trimmed.length === 44)) {
    try {
      const decoded = base64UrlToBytes(trimmed);
      if (decoded.length === 32) {
        return decoded;
      }
    } catch {
      // fall through to invalid length check
    }
  }

  // 3. Raw 32-byte UTF-8 string
  const utf8Bytes = new TextEncoder().encode(trimmed);
  if (utf8Bytes.length === 32) {
    return utf8Bytes;
  }

  throw new GmailCryptoError(
    'GMAIL_ENCRYPTION_KEY_INVALID_LENGTH',
    `GMAIL_TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits) via 64 hex chars, base64, or a 32-byte string.`
  );
}

export function resolveGmailEncryptionKeyRing(env: {
  GMAIL_TOKEN_ENCRYPTION_KEY?: string;
  GMAIL_TOKEN_ENCRYPTION_KEY_ID?: string;
  GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS?: string;
}): GmailEncryptionKeyRing {
  const activeKeyBytes = decodeStrictAes256KeyBytes(env.GMAIL_TOKEN_ENCRYPTION_KEY);
  const rawKeyId = env.GMAIL_TOKEN_ENCRYPTION_KEY_ID?.trim() || 'k1';
  const activeKeyId = rawKeyId.replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 32) || 'k1';

  const keysById = new Map<string, Uint8Array>();
  const allKeys: Array<{ keyId: string; keyBytes: Uint8Array }> = [];
  keysById.set(activeKeyId, activeKeyBytes);
  allKeys.push({ keyId: activeKeyId, keyBytes: activeKeyBytes });

  const prevRaw = env.GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS?.trim();
  if (prevRaw) {
    const entries = prevRaw.split(',').map((s) => s.trim()).filter(Boolean);
    let idx = 1;
    for (const entry of entries) {
      const colonIdx = entry.indexOf(':');
      const prevId =
        colonIdx > 0
          ? entry.slice(0, colonIdx).trim().replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 32)
          : `prev-${idx}`;
      const prevMaterial = colonIdx > 0 ? entry.slice(colonIdx + 1).trim() : entry;
      const prevBytes = decodeStrictAes256KeyBytes(prevMaterial);
      if (prevId && !keysById.has(prevId)) {
        keysById.set(prevId, prevBytes);
      }
      allKeys.push({ keyId: prevId || `prev-${idx}`, keyBytes: prevBytes });
      idx += 1;
    }
  }

  return {
    activeKeyId,
    activeKeyBytes,
    keysById,
    allKeys
  };
}

export function resolveGmailEncryptionKeyMaterial(env: {
  GMAIL_TOKEN_ENCRYPTION_KEY?: string;
  JWT_SECRET?: string;
  NODE_ENV?: string;
  ENVIRONMENT?: string;
}): string {
  // Validate strictly (throws GMAIL_ENCRYPTION_KEY_MISSING or GMAIL_ENCRYPTION_KEY_INVALID_LENGTH)
  decodeStrictAes256KeyBytes(env.GMAIL_TOKEN_ENCRYPTION_KEY);
  return env.GMAIL_TOKEN_ENCRYPTION_KEY!.trim();
}

function toKeyBytes(keyOrRing: string | Uint8Array | GmailEncryptionKeyRing): GmailEncryptionKeyRing {
  if (keyOrRing instanceof Uint8Array) {
    if (keyOrRing.length !== 32) {
      throw new GmailCryptoError('GMAIL_ENCRYPTION_KEY_INVALID_LENGTH', 'AES-256-GCM key must be 32 bytes.');
    }
    const keysById = new Map<string, Uint8Array>([['k1', keyOrRing]]);
    return { activeKeyId: 'k1', activeKeyBytes: keyOrRing, keysById, allKeys: [{ keyId: 'k1', keyBytes: keyOrRing }] };
  }
  if (typeof keyOrRing === 'string') {
    const bytes = decodeStrictAes256KeyBytes(keyOrRing);
    const keysById = new Map<string, Uint8Array>([['k1', bytes]]);
    return { activeKeyId: 'k1', activeKeyBytes: bytes, keysById, allKeys: [{ keyId: 'k1', keyBytes: bytes }] };
  }
  return keyOrRing;
}

async function importAes256GcmKey(raw32Bytes: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    raw32Bytes.buffer.slice(raw32Bytes.byteOffset, raw32Bytes.byteOffset + raw32Bytes.byteLength) as ArrayBuffer,
    { name: 'AES-GCM', length: 256 },
    false,
    usages
  );
}

export async function encryptGmailSecret(
  plaintext: string,
  keyOrRing: string | Uint8Array | GmailEncryptionKeyRing
): Promise<string> {
  const ring = toKeyBytes(keyOrRing);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await importAes256GcmKey(ring.activeKeyBytes, ['encrypt']);
  const encoded = new TextEncoder().encode(plaintext);
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
  return `v2:${ring.activeKeyId}:${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(encrypted))}`;
}

export async function decryptGmailSecret(
  ciphertext: string,
  keyOrRing: string | Uint8Array | GmailEncryptionKeyRing
): Promise<string> {
  if (typeof ciphertext !== 'string' || !ciphertext.trim()) {
    throw new GmailCryptoError('GMAIL_CIPHER_MALFORMED', 'Empty encrypted credential payload.');
  }

  const ring = toKeyBytes(keyOrRing);
  const parts = ciphertext.split(':');

  let ivBytes: Uint8Array;
  let payloadBytes: Uint8Array;
  let candidateKeys: Uint8Array[] = [];

  if (parts[0] === 'v2' && parts.length === 4) {
    const keyId = parts[1];
    ivBytes = base64UrlToBytes(parts[2]);
    payloadBytes = base64UrlToBytes(parts[3]);
    const matched = ring.keysById.get(keyId);
    if (matched) {
      candidateKeys = [matched];
    } else {
      candidateKeys = ring.allKeys.map((k) => k.keyBytes);
    }
  } else if (parts[0] === 'v1' && parts.length === 3) {
    ivBytes = base64UrlToBytes(parts[1]);
    payloadBytes = base64UrlToBytes(parts[2]);
    candidateKeys = ring.allKeys.map((k) => k.keyBytes);
  } else {
    throw new GmailCryptoError('GMAIL_CIPHER_MALFORMED', 'Unsupported or malformed encrypted credential envelope.');
  }

  if (ivBytes.length !== 12 || payloadBytes.length < 17) {
    throw new GmailCryptoError('GMAIL_CIPHER_MALFORMED', 'Invalid AES-GCM nonce or authentication tag length.');
  }

  let lastErr: any = null;
  for (const keyBytes of candidateKeys) {
    try {
      const key = await importAes256GcmKey(keyBytes, ['decrypt']);
      const decrypted = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: ivBytes.buffer.slice(ivBytes.byteOffset, ivBytes.byteOffset + ivBytes.byteLength) as ArrayBuffer
        },
        key,
        payloadBytes.buffer.slice(payloadBytes.byteOffset, payloadBytes.byteOffset + payloadBytes.byteLength) as ArrayBuffer
      );
      return new TextDecoder().decode(decrypted);
    } catch (err) {
      lastErr = err;
    }
  }

  throw new GmailCryptoError(
    'GMAIL_CIPHER_TAMPERED',
    lastErr?.message || 'AES-256-GCM authentication tag verification failed (tampered ciphertext or wrong encryption key).'
  );
}

export async function rotateEncryptedGmailSecret(
  ciphertext: string,
  ring: GmailEncryptionKeyRing
): Promise<{ ciphertext: string; rotated: boolean; keyId: string }> {
  const parts = ciphertext.split(':');
  const alreadyActiveV2 = parts[0] === 'v2' && parts.length === 4 && parts[1] === ring.activeKeyId;
  const plaintext = await decryptGmailSecret(ciphertext, ring);
  if (alreadyActiveV2) {
    return { ciphertext, rotated: false, keyId: ring.activeKeyId };
  }
  const reEncrypted = await encryptGmailSecret(plaintext, ring);
  return { ciphertext: reEncrypted, rotated: true, keyId: ring.activeKeyId };
}

export function generateCryptoUrlToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export interface GmailRedirectUriValidation {
  provided: boolean;
  valid: boolean;
  uri: string;
  envVarName?: 'GOOGLE_OAUTH_REDIRECT_URI' | 'GMAIL_REDIRECT_URI';
  reason?: string;
}

export function redactSensitiveAuthText(input: unknown): string {
  const raw = typeof input === 'string' ? input : input == null ? '' : String(input);
  if (!raw) return '';
  return raw
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/\bya29\.[A-Za-z0-9\-_]{8,}/g, '[REDACTED_OAUTH_TOKEN]')
    .replace(/\b1\/\/[A-Za-z0-9\-_]{8,}/g, '[REDACTED_REFRESH_TOKEN]')
    .replace(/\bre_[A-Za-z0-9_]{8,}/g, '[REDACTED_API_KEY]')
    .replace(/\bGOCSPX-[A-Za-z0-9\-_]{6,}/g, '[REDACTED_CLIENT_SECRET]')
    .replace(/\bAIza[0-9A-Za-z\-_]{20,}/g, '[REDACTED_API_KEY]')
    .replace(/(client_secret|refresh_token|access_token|encryption_key)=([^&\s]+)/gi, '$1=[REDACTED]')
    .replace(/\b\d{6}\b/g, '[REDACTED_OTP]');
}

export function validateConfiguredGmailRedirectUri(env: {
  GOOGLE_OAUTH_REDIRECT_URI?: string;
  GMAIL_REDIRECT_URI?: string;
}): GmailRedirectUriValidation {
  const entries: Array<{ name: 'GOOGLE_OAUTH_REDIRECT_URI' | 'GMAIL_REDIRECT_URI'; raw?: string }> = [
    { name: 'GOOGLE_OAUTH_REDIRECT_URI', raw: env.GOOGLE_OAUTH_REDIRECT_URI },
    { name: 'GMAIL_REDIRECT_URI', raw: env.GMAIL_REDIRECT_URI }
  ];

  for (const entry of entries) {
    if (typeof entry.raw !== 'string') continue;
    const trimmed = entry.raw.trim();
    if (!trimmed) continue;

    if (/[\r\n\0\x01-\x1F\x7F]/.test(entry.raw) || /\s/.test(trimmed)) {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} contains invalid whitespace or control characters.`
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} must be a valid HTTP/HTTPS callback URL ending in ${GMAIL_CALLBACK_PATH}.`
      };
    }

    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} must use https:// (or http:// for localhost).`
      };
    }

    if (parsed.username || parsed.password) {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} must not embed userinfo credentials.`
      };
    }

    if (parsed.search || parsed.hash) {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} must not include query parameters or hash fragments.`
      };
    }

    if (parsed.pathname !== GMAIL_CALLBACK_PATH) {
      return {
        provided: true,
        valid: false,
        uri: '',
        envVarName: entry.name,
        reason: `${entry.name} path must match exact callback route ${GMAIL_CALLBACK_PATH} (received "${parsed.pathname}").`
      };
    }

    return {
      provided: true,
      valid: true,
      uri: `${parsed.origin}${GMAIL_CALLBACK_PATH}`,
      envVarName: entry.name
    };
  }

  return {
    provided: false,
    valid: false,
    uri: '',
    reason: `GOOGLE_OAUTH_REDIRECT_URI is not set (expected exact callback URL ending with ${GMAIL_CALLBACK_PATH}).`
  };
}

export function getConfiguredGmailRedirectUri(env: {
  GOOGLE_OAUTH_REDIRECT_URI?: string;
  GMAIL_REDIRECT_URI?: string;
}): string {
  const checked = validateConfiguredGmailRedirectUri(env);
  return checked.valid ? checked.uri : '';
}

export function isValidGoogleOAuthClientId(clientId: string | undefined | null): boolean {
  if (!clientId || typeof clientId !== 'string') return false;
  const trimmed = clientId.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  return trimmed.length >= 28 && trimmed.endsWith('.apps.googleusercontent.com');
}

export function sanitizeTrustedAppOrigin(
  candidate: string | undefined | null,
  extraAllowedOrigins: Array<string | undefined | null> = []
): string | null {
  if (!candidate || typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!trimmed || trimmed === '*') return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }

  const origin = parsed.origin;
  const lower = origin.toLowerCase();

  // Loopback dev / test ports
  if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
    return origin;
  }

  if (TRUSTED_APP_ORIGINS.some((o) => o.toLowerCase() === lower)) {
    return origin;
  }

  for (const extra of extraAllowedOrigins) {
    if (!extra || typeof extra !== 'string') continue;
    try {
      const extraOrigin = new URL(extra.trim()).origin.toLowerCase();
      if (extraOrigin === lower) return origin;
    } catch {
      // ignore non-URL entries
    }
  }

  return null;
}

/**
 * Normalizes a displayed or copied Gmail OAuth callback URL to exact `${origin}/api/oauth/gmail/callback`.
 * Strips accidental trailing slashes, whitespace, zero-width chars, or UI button text ("Copy" / "Copied").
 * Note: env var configuration still uses strict `validateConfiguredGmailRedirectUri` (which rejects corrupted env values).
 */
export function normalizeExactGmailRedirectUri(rawUri: string | undefined | null): string | null {
  if (typeof rawUri !== 'string') return null;
  let cleaned = rawUri
    .replace(/[\r\n\t\0\u200B-\u200D\uFEFF]/g, '')
    .trim();
  if (!cleaned) return null;

  // Strip accidental trailing "Copy" / "Copied" suffixes or trailing slashes (in either order)
  cleaned = cleaned
    .replace(/\/+$/, '')
    .replace(/(?:\/|\s|%20)*(?:copied|copy)\s*$/i, '')
    .replace(/\/+$/, '');

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    return null;
  }

  const normalizedPath = parsed.pathname
    .replace(/\/+$/, '')
    .replace(/(?:\/|\s|%20)*(?:copied|copy)\s*$/i, '')
    .replace(/\/+$/, '');
  if (normalizedPath.toLowerCase() !== GMAIL_CALLBACK_PATH) {
    return null;
  }

  return `${parsed.origin}${GMAIL_CALLBACK_PATH}`;
}

/**
 * Matches `/api/oauth/gmail/callback` and common copy-paste suffix variants
 * (e.g., `/api/oauth/gmail/callback/`, `/api/oauth/gmail/callbackCopy`, `/api/oauth/gmail/callback%20Copy/`).
 */
export function isGmailCallbackPathWithOptionalSuffix(rawPathname: string | undefined | null): boolean {
  if (typeof rawPathname !== 'string') return false;
  let decoded = rawPathname;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    decoded = rawPathname;
  }
  const stripped = decoded
    .trim()
    .replace(/\/+$/, '')
    .replace(/(?:\/|\s)*(?:copied|copy)\s*$/i, '')
    .replace(/\/+$/, '');
  return stripped.toLowerCase() === GMAIL_CALLBACK_PATH;
}

/**
 * Validates the final reconstructed callback URL format (`http(s)://<host>/api/oauth/gmail/callback`).
 */
export function validateFinalGmailCallbackUrl(candidateUrl: string | undefined | null): {
  valid: boolean;
  url: string;
  reason?: string;
} {
  if (typeof candidateUrl !== 'string' || !candidateUrl.trim()) {
    return { valid: false, url: '', reason: 'Callback URL is empty.' };
  }
  const normalized = normalizeExactGmailRedirectUri(candidateUrl);
  if (!normalized) {
    return {
      valid: false,
      url: '',
      reason: `Callback URL must be a valid HTTP/HTTPS URL ending with exact path ${GMAIL_CALLBACK_PATH}.`
    };
  }
  return { valid: true, url: normalized };
}

/**
 * Strictly processes and sanitizes an incoming Google OAuth authorization `code` parameter.
 * Trims surrounding whitespace/control chars and accidental trailing UI "Copy" suffix separated by whitespace.
 */
export function sanitizeOAuthAuthorizationCode(rawCode: unknown): {
  valid: boolean;
  code: string;
  trimmed: boolean;
  reason?: string;
} {
  if (typeof rawCode !== 'string') {
    return { valid: false, code: '', trimmed: false, reason: 'Missing authorization code.' };
  }
  const withoutControls = rawCode.replace(/[\r\n\t\0\u200B-\u200D\uFEFF]/g, '');
  const trimmedOnly = withoutControls.trim();
  const strippedSuffix = trimmedOnly.replace(/\s+(?:copied|copy)$/i, '').trim();
  const trimmed = strippedSuffix !== rawCode;

  if (!strippedSuffix) {
    return { valid: false, code: '', trimmed, reason: 'Authorization code is empty.' };
  }
  if (strippedSuffix.length > 2048 || /\s/.test(strippedSuffix)) {
    return {
      valid: false,
      code: '',
      trimmed,
      reason: 'Authorization code contains invalid whitespace or exceeds safe length.'
    };
  }
  return { valid: true, code: strippedSuffix, trimmed };
}

export function buildGmailCallbackUrl(appOrigin: string, configuredRedirectUri?: string): string {
  const explicit = normalizeExactGmailRedirectUri(configuredRedirectUri);
  if (explicit) return explicit;
  try {
    const parsedOrigin = new URL((appOrigin || 'http://localhost:3000').trim()).origin;
    return `${parsedOrigin}${GMAIL_CALLBACK_PATH}`;
  } catch {
    const cleanOrigin = (appOrigin || 'http://localhost:3000').replace(/\/+$/, '');
    return `${cleanOrigin}${GMAIL_CALLBACK_PATH}`;
  }
}

export function escapeHtmlText(raw: string): string {
  return String(raw || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatConnectionStateLabel(state: GmailConnectionState): string {
  switch (state) {
    case 'NOT_CONFIGURED':
      return 'Not configured';
    case 'OAUTH_PENDING':
      return 'OAuth connection pending';
    case 'CONNECTED':
      return 'Connected';
    case 'TOKEN_EXPIRED':
      return 'Token expired';
    case 'ACCESS_REVOKED':
      return 'Access revoked';
    case 'FAILED':
      return 'Failed';
    default:
      return 'Not configured';
  }
}

export function renderGmailOAuthPopupHtml(params: {
  success: boolean;
  connectionState: GmailConnectionState;
  senderEmail?: string;
  errorCode?: string;
  message: string;
  openerOrigin?: string | null;
  allowedOrigins?: Array<string | undefined | null>;
}): string {
  const payload = {
    type: 'GMAIL_OAUTH_RESULT',
    success: params.success,
    connectionState: params.connectionState,
    senderEmail: params.senderEmail || ADMIN_DESIGNATED_GMAIL_SENDER,
    errorCode: params.errorCode || null,
    message: params.message
  };

  // Never emit wildcard '*' as postMessage targetOrigin
  const validatedTarget = sanitizeTrustedAppOrigin(params.openerOrigin, params.allowedOrigins || []);

  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');
  const safeTarget = JSON.stringify(validatedTarget).replace(/</g, '\\u003c');
  const title = params.success ? 'Gmail Sender Connected' : 'Gmail OAuth Failed';
  const badgeColor = params.success ? '#10b981' : '#f43f5e';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtmlText(title)}</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#090d16;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}
    .card{max-width:460px;width:100%;background:#0f172a;border:1px solid #1e293b;border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
    .badge{display:inline-block;padding:4px 10px;border-radius:6px;font-size:12px;font-weight:700;background:${badgeColor}22;color:${badgeColor};border:1px solid ${badgeColor}55;margin-bottom:12px}
    h1{font-size:18px;margin:0 0 8px}
    p{font-size:13px;line-height:1.5;color:#cbd5e1;margin:0 0 16px}
    button{background:#2563eb;color:#fff;border:none;border-radius:8px;padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">${escapeHtmlText(formatConnectionStateLabel(params.connectionState))}</div>
    <h1>${escapeHtmlText(title)}</h1>
    <p>${escapeHtmlText(params.message)}</p>
    <button type="button" onclick="window.close()">Close Window</button>
  </div>
  <script>
    (function(){
      var result = ${safeJson};
      var targetOrigin = ${safeTarget};
      try {
        if (targetOrigin && window.opener && !window.opener.closed) {
          window.opener.postMessage(result, targetOrigin);
        }
      } catch (e) {}
      setTimeout(function(){ try { window.close(); } catch (e) {} }, 350);
    })();
  </script>
</body>
</html>`;
}

export async function sha256HexWeb(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function constantTimeEqualWeb(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0) {
    return false;
  }
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

export function parseCookieHeader(cookieHeader: string | undefined | null, name: string): string | null {
  if (!cookieHeader || typeof cookieHeader !== 'string' || !name) return null;
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = pair.slice(0, eqIdx).trim();
    if (key !== name) continue;
    const rawVal = pair.slice(eqIdx + 1).trim();
    if (!rawVal) return null;
    try {
      return decodeURIComponent(rawVal);
    } catch {
      return rawVal;
    }
  }
  return null;
}

export function buildGmailOAuthBindingSetCookie(params: {
  token: string;
  isHttps: boolean;
  maxAgeSeconds?: number;
}): string {
  const maxAge = typeof params.maxAgeSeconds === 'number' && params.maxAgeSeconds >= 0
    ? Math.floor(params.maxAgeSeconds)
    : 600;
  return `${GMAIL_OAUTH_BINDING_COOKIE}=${encodeURIComponent(params.token)}; Path=/api/oauth/gmail; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${params.isHttps ? '; Secure' : ''}`;
}

export function buildGmailOAuthBindingClearCookie(isHttps: boolean): string {
  return `${GMAIL_OAUTH_BINDING_COOKIE}=; Path=/api/oauth/gmail; HttpOnly; SameSite=Lax; Max-Age=0${isHttps ? '; Secure' : ''}`;
}

