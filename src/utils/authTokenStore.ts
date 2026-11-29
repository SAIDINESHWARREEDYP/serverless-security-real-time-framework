/**
 * In-memory authentication & admin durable session token store.
 * Keeps active Bearer JWT and bound Admin Session ID strictly in JS runtime memory rather than persistent browser storage.
 */
let activeAuthToken: string | null = null;
let activeAdminSessionId: string | null = null;

export function setActiveAuthToken(token: string | null): void {
  activeAuthToken = token && token.trim() ? token.trim() : null;
  if (!activeAuthToken) {
    activeAdminSessionId = null;
  }
}

export function getActiveAuthToken(): string | null {
  return activeAuthToken;
}

export function setActiveAdminSessionId(sessionId: string | null): void {
  activeAdminSessionId = sessionId && sessionId.trim() ? sessionId.trim() : null;
}

export function getActiveAdminSessionId(): string | null {
  return activeAdminSessionId;
}

export function getAuthRequestHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (activeAuthToken && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${activeAuthToken}`;
  }
  if (activeAdminSessionId && !headers['X-Admin-Session-ID']) {
    headers['X-Admin-Session-ID'] = activeAdminSessionId;
  }
  return headers;
}
