export interface SafeApiResult<T = any> {
  ok: boolean;
  status: number;
  data: T | null;
  error?: string;
  isHtmlFallback?: boolean;
}

/**
 * Safely parse an HTTP API response that may return JSON, empty body, or an
 * unexpected HTML error/fallback page without throwing an uncaught JSON SyntaxError.
 */
export async function parseApiJsonSafe<T = any>(res: Response): Promise<SafeApiResult<T>> {
  const status = res.status;
  let rawText = '';
  try {
    rawText = await res.text();
  } catch (err: any) {
    return {
      ok: false,
      status,
      data: null,
      error: err?.message || `Failed reading HTTP ${status} response body.`
    };
  }

  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      ok: res.ok,
      status,
      data: null,
      ...(res.ok ? {} : { error: `Server returned empty HTTP ${status} response.` })
    };
  }

  const looksHtml =
    trimmed.startsWith('<!doctype') ||
    trimmed.startsWith('<!DOCTYPE') ||
    trimmed.startsWith('<html') ||
    trimmed.startsWith('<HTML') ||
    trimmed.startsWith('<');

  if (looksHtml) {
    return {
      ok: false,
      status,
      data: null,
      isHtmlFallback: true,
      error: `API endpoint returned an unexpected HTML page (HTTP ${status}) instead of JSON. Check route registration or backend server health.`
    };
  }

  try {
    const parsed = JSON.parse(trimmed) as T;
    return {
      ok: res.ok,
      status,
      data: parsed,
      ...(!res.ok
        ? {
            error:
              (parsed as any)?.error ||
              (parsed as any)?.message ||
              `Request failed with HTTP ${status}.`
          }
        : {})
    };
  } catch {
    return {
      ok: false,
      status,
      data: null,
      error: `Server returned malformed non-JSON payload (HTTP ${status}).`
    };
  }
}
