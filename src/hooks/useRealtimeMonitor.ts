import { useState, useEffect, useRef, useCallback } from 'react';
import { SecurityAuditLog } from '../types.ts';
import { getActiveAuthToken, getAuthRequestHeaders, setActiveAuthToken } from '../utils/authTokenStore.ts';

export type RealtimeConnectionStatus = 'LIVE_STREAMING' | 'POLLING_FALLBACK' | 'RECONNECTING';

export interface ExponentialBackoffOptions {
  initialDelayMs?: number;
  maxDelayMs?: number;
  multiplier?: number;
  jitterRatio?: number;
  randomFn?: () => number;
}

/**
 * Pure exponential backoff calculation for SSE stream reconnection in edge environments.
 * Uses baseDelay * 2^attempt (with 1-indexed attempts and 1250ms base -> 2500ms initial)
 * capped at maxDelayMs (default 30000ms) with a symmetric jitter factor (default ±20%)
 * to prevent synchronized thundering-herd reconnections.
 * Attempt 1 with default jitter stays strictly within [2000ms, 3000ms].
 */
export function computeExponentialBackoffDelay(
  attempt: number,
  options: ExponentialBackoffOptions = {}
): number {
  const initialDelayMs = Math.max(100, options.initialDelayMs ?? 2500);
  const maxDelayMs = Math.max(initialDelayMs, options.maxDelayMs ?? 30000);
  const multiplier = Math.max(1.1, options.multiplier ?? 2);
  const jitterRatio = Math.min(0.5, Math.max(0, options.jitterRatio ?? 0.2));
  const safeAttempt = Math.max(1, Math.floor(attempt));

  const rawDelay = initialDelayMs * Math.pow(multiplier, safeAttempt - 1);
  const cappedDelay = Math.min(maxDelayMs, rawDelay);

  if (jitterRatio === 0) {
    return Math.round(cappedDelay);
  }

  const rand = options.randomFn ? options.randomFn() : Math.random();
  // Symmetric jitter bounded strictly within [1 - jitterRatio, 1 + jitterRatio], never exceeding maxDelayMs
  const jitterFactor = 1 + (rand * 2 - 1) * jitterRatio;
  return Math.max(100, Math.min(maxDelayMs, Math.round(cappedDelay * jitterFactor)));
}

/**
 * Formats the active backoff countdown label consistently across UI components.
 */
export function formatReconnectCountdownLabel(
  nextRetryInSeconds?: number | null,
  attempt?: number
): string | null {
  if (typeof nextRetryInSeconds !== 'number' || !Number.isFinite(nextRetryInSeconds) || nextRetryInSeconds < 0) {
    return null;
  }
  const wholeSeconds = Math.max(0, Math.ceil(nextRetryInSeconds));
  const unit = wholeSeconds === 1 ? 'second' : 'seconds';
  const base = `Reconnecting in ${wholeSeconds} ${unit}`;
  return attempt && attempt > 1 ? `${base} (attempt ${attempt})` : base;
}

export interface AuthInvalidationInfo {
  status: number;
  errorCode?: string;
  detail?: string;
}

interface RealtimeMonitorOptions {
  isAuthenticated?: boolean;
  onAuthInvalidated?: (info: AuthInvalidationInfo) => void;
  onNewLog?: (log: SecurityAuditLog) => void;
  onNewAlert?: (alert: any) => void;
  onIncidentUpdate?: (incident: any) => void;
  onGovernanceUpdate?: (event: any) => void;
  pollingIntervalMs?: number;
  initialReconnectDelayMs?: number;
  maxReconnectDelayMs?: number;
  backoffMultiplier?: number;
  jitterRatio?: number;
  maxReconnectAttempts?: number;
}

export function useRealtimeMonitor(options: RealtimeMonitorOptions = {}) {
  const {
    isAuthenticated,
    onAuthInvalidated,
    onNewLog,
    onNewAlert,
    onIncidentUpdate,
    onGovernanceUpdate,
    pollingIntervalMs = 4000,
    initialReconnectDelayMs = 2500,
    maxReconnectDelayMs = 30000,
    backoffMultiplier = 2,
    jitterRatio = 0.2,
    maxReconnectAttempts = Infinity
  } = options;

  const [connectionStatus, setConnectionStatus] = useState<RealtimeConnectionStatus>('RECONNECTING');
  const [lastServerTime, setLastServerTime] = useState<string>(new Date().toISOString());
  const [streamEventsCount, setStreamEventsCount] = useState<number>(0);
  const [reconnectAttempts, setReconnectAttempts] = useState<number>(0);
  const [nextRetryDelayMs, setNextRetryDelayMs] = useState<number | null>(null);
  const [retryDeadlineAt, setRetryDeadlineAt] = useState<number | null>(null);
  const [nextRetryInSeconds, setNextRetryInSeconds] = useState<number | null>(null);
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator !== 'undefined' && typeof navigator.onLine === 'boolean' ? navigator.onLine : true
  );

  const onAuthInvalidatedRef = useRef(onAuthInvalidated);
  const isAuthenticatedRef = useRef(isAuthenticated);
  const authInvalidatedTokenRef = useRef<string | null>(null);
  const clearPollingRef = useRef<(() => void) | null>(null);
  const onNewLogRef = useRef(onNewLog);
  const onNewAlertRef = useRef(onNewAlert);
  const onIncidentUpdateRef = useRef(onIncidentUpdate);
  const onGovernanceUpdateRef = useRef(onGovernanceUpdate);

  useEffect(() => {
    onAuthInvalidatedRef.current = onAuthInvalidated;
    onNewLogRef.current = onNewLog;
    onNewAlertRef.current = onNewAlert;
    onIncidentUpdateRef.current = onIncidentUpdate;
    onGovernanceUpdateRef.current = onGovernanceUpdate;
  }, [onAuthInvalidated, onNewLog, onNewAlert, onIncidentUpdate, onGovernanceUpdate]);

  useEffect(() => {
    isAuthenticatedRef.current = isAuthenticated;
    if (isAuthenticated === false) {
      clearPollingRef.current?.();
    } else if (isAuthenticated === true) {
      authInvalidatedTokenRef.current = null;
    }
  }, [isAuthenticated]);

  // Set of seen event IDs to prevent duplicate processing (bounded to prevent memory growth)
  const processedEventIdsRef = useRef<Set<string>>(new Set());
  const highestSeenLogIdRef = useRef<number>(0);
  const connectedBaselineReceivedRef = useRef<boolean>(false);

  // SSE event source and timer refs
  const eventSourceRef = useRef<EventSource | null>(null);
  const pollingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const countdownTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const retryDeadlineRef = useRef<number | null>(null);
  const isOfflineRef = useRef<boolean>(
    typeof navigator !== 'undefined' && typeof navigator.onLine === 'boolean' ? !navigator.onLine : false
  );
  const reconnectAttemptRef = useRef<number>(0);
  const manualReconnectFnRef = useRef<(() => void) | null>(null);

  const trackAndCheckProcessed = (eventKey: string): boolean => {
    if (processedEventIdsRef.current.has(eventKey)) {
      return false;
    }
    if (processedEventIdsRef.current.size >= 2000) {
      let evicted = 0;
      for (const k of processedEventIdsRef.current) {
        processedEventIdsRef.current.delete(k);
        evicted += 1;
        if (evicted >= 500) break;
      }
    }
    processedEventIdsRef.current.add(eventKey);
    return true;
  };

  const processIncomingEvent = useCallback(
    (event: { type: string; data?: any; timestamp?: string; latestAuditId?: number }) => {
      setLastServerTime(event.timestamp || new Date().toISOString());

      if (event.type === 'CONNECTED') {
        connectedBaselineReceivedRef.current = true;
        if (typeof event.latestAuditId === 'number' && event.latestAuditId > highestSeenLogIdRef.current) {
          highestSeenLogIdRef.current = event.latestAuditId;
        }
        return;
      }

      if (event.type === 'NEW_INVOCATION' && event.data) {
        const eventKey = `log_${event.data.id}`;
        if (trackAndCheckProcessed(eventKey)) {
          if (typeof event.data.id === 'number' && event.data.id > highestSeenLogIdRef.current) {
            highestSeenLogIdRef.current = event.data.id;
          }
          setStreamEventsCount((prev) => prev + 1);
          onNewLogRef.current?.(event.data);
        }
      } else if (event.type === 'THREAT_ALERT' && event.data) {
        const eventKey = `alt_${event.data.id}`;
        if (trackAndCheckProcessed(eventKey)) {
          setStreamEventsCount((prev) => prev + 1);
          onNewAlertRef.current?.(event.data);
        }
      } else if ((event.type === 'INCIDENT_CREATED' || event.type === 'INCIDENT_UPDATED') && event.data) {
        const eventKey = `inc_${event.type}_${event.data.id}_${event.timestamp || ''}`;
        if (trackAndCheckProcessed(eventKey)) {
          setStreamEventsCount((prev) => prev + 1);
          onIncidentUpdateRef.current?.(event.data);
        }
      } else if (
        event.type === 'EMAIL_GOVERNANCE_UPDATED' ||
        event.type === 'RECOVERY_CODES_UPDATED' ||
        event.type === 'TOTP_STATUS_UPDATED' ||
        event.type === 'ADMIN_PANIC_REVOKE' ||
        event.type === 'ADMIN_PERIMETER_UPDATED'
      ) {
        const eventKey = `gov_${event.type}_${event.timestamp || ''}_${JSON.stringify(event.data || {}).slice(0, 64)}`;
        if (trackAndCheckProcessed(eventKey)) {
          setStreamEventsCount((prev) => prev + 1);
          onGovernanceUpdateRef.current?.(event);
          if (typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
            window.dispatchEvent(new CustomEvent('secops-realtime-update', { detail: event }));
          }
        }
      }
    },
    []
  );

  // Connect to SSE stream with polling fallback, exponential backoff & edge network recovery
  useEffect(() => {
    let isCancelled = false;

    const clearPolling = () => {
      if (pollingTimerRef.current) {
        clearInterval(pollingTimerRef.current);
        pollingTimerRef.current = null;
      }
    };
    clearPollingRef.current = clearPolling;

    const clearCountdownTimer = () => {
      if (countdownTimerRef.current) {
        clearInterval(countdownTimerRef.current);
        countdownTimerRef.current = null;
      }
      retryDeadlineRef.current = null;
      if (!isCancelled) {
        setRetryDeadlineAt(null);
        setNextRetryInSeconds(null);
      }
    };

    const clearReconnectTimer = () => {
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      clearCountdownTimer();
    };

    const handleUnauthorizedPollResponse = async (res: Response, invalidToken: string) => {
      authInvalidatedTokenRef.current = invalidToken;
      clearPolling();
      setActiveAuthToken(null);
      const errBody = await res.json().catch(() => ({}));
      if (!isCancelled) {
        onAuthInvalidatedRef.current?.({
          status: 401,
          errorCode: typeof errBody?.errorCode === 'string' ? errBody.errorCode : undefined,
          detail:
            typeof errBody?.detail === 'string'
              ? errBody.detail
              : typeof errBody?.error === 'string'
              ? errBody.error
              : undefined
        });
      }
    };

    const startPollingFallback = () => {
      if (isCancelled || pollingTimerRef.current) return;
      setConnectionStatus('POLLING_FALLBACK');
      if (isAuthenticatedRef.current === false) {
        return;
      }

      const poll = async () => {
        try {
          if (isAuthenticatedRef.current === false) {
            clearPolling();
            return;
          }

          const rawToken = getActiveAuthToken();
          const hasValidToken = Boolean(
            rawToken &&
              (!authInvalidatedTokenRef.current || authInvalidatedTokenRef.current !== rawToken)
          );
          const activeToken = hasValidToken ? rawToken : null;
          if (rawToken && authInvalidatedTokenRef.current && authInvalidatedTokenRef.current !== rawToken) {
            authInvalidatedTokenRef.current = null;
          }

          const authHeaders = activeToken ? getAuthRequestHeaders({ Accept: 'application/json' }) : undefined;
          const [healthRes, overviewRes] = await Promise.all([
            fetch('/api/system/health').catch(() => null),
            activeToken
              ? fetch('/api/system/overview', { headers: authHeaders }).catch(() => null)
              : Promise.resolve(null)
          ]);

          if (healthRes && healthRes.ok) {
            const data = await healthRes.json();
            if (!isCancelled) {
              setLastServerTime(data.timestamp || new Date().toISOString());
            }
          }

          if (overviewRes && overviewRes.status === 401 && activeToken) {
            await handleUnauthorizedPollResponse(overviewRes, activeToken);
            return;
          }

          let logs: SecurityAuditLog[] = [];
          if (overviewRes && overviewRes.ok && !isCancelled) {
            const ovData = await overviewRes.json();
            logs = Array.isArray(ovData?.logs) ? ovData.logs : [];
          } else if (overviewRes && overviewRes.status === 403 && activeToken && !isCancelled) {
            const scopedRes = await fetch('/api/v1/audit/logs?limit=25', { headers: authHeaders }).catch(() => null);
            if (scopedRes && scopedRes.status === 401) {
              await handleUnauthorizedPollResponse(scopedRes, activeToken);
              return;
            }
            if (scopedRes && scopedRes.ok) {
              const scopedData = await scopedRes.json();
              logs = Array.isArray(scopedData?.events)
                ? scopedData.events
                : Array.isArray(scopedData?.logs)
                ? scopedData.logs
                : [];
            }
          }

          if (logs.length > 0 && !isCancelled) {
            const sortedAsc = [...logs].sort((a, b) => a.id - b.id);
            if (highestSeenLogIdRef.current === 0 && !connectedBaselineReceivedRef.current) {
              highestSeenLogIdRef.current = sortedAsc[sortedAsc.length - 1].id;
              connectedBaselineReceivedRef.current = true;
            } else {
              for (const item of sortedAsc) {
                if (item.id > highestSeenLogIdRef.current) {
                  processIncomingEvent({
                    type: 'NEW_INVOCATION',
                    data: item,
                    timestamp: item.timestamp
                  });
                }
              }
            }
          }
        } catch {
          // ignore transient poll failure
        }
      };

      poll();
      if (!pollingTimerRef.current && !(isAuthenticatedRef.current === false)) {
        pollingTimerRef.current = setInterval(poll, pollingIntervalMs);
      }
    };

    const scheduleReconnectWithBackoff = () => {
      if (isCancelled) return;
      if (isOfflineRef.current) {
        startPollingFallback();
        return;
      }
      if (reconnectTimerRef.current) {
        // Avoid double-scheduling on burst error callbacks for the same closed stream
        return;
      }
      if (reconnectAttemptRef.current >= maxReconnectAttempts) {
        setNextRetryDelayMs(null);
        clearCountdownTimer();
        return;
      }

      reconnectAttemptRef.current += 1;
      const attemptNum = reconnectAttemptRef.current;
      setReconnectAttempts(attemptNum);
      startPollingFallback();

      const backoffMs = computeExponentialBackoffDelay(attemptNum, {
        initialDelayMs: initialReconnectDelayMs,
        maxDelayMs: maxReconnectDelayMs,
        multiplier: backoffMultiplier,
        jitterRatio
      });
      setNextRetryDelayMs(backoffMs);

      clearReconnectTimer();
      const deadline = Date.now() + backoffMs;
      retryDeadlineRef.current = deadline;
      setRetryDeadlineAt(deadline);
      setNextRetryInSeconds(Math.max(1, Math.ceil((deadline - Date.now()) / 1000)));
      countdownTimerRef.current = setInterval(() => {
        if (isCancelled) {
          if (countdownTimerRef.current) {
            clearInterval(countdownTimerRef.current);
            countdownTimerRef.current = null;
          }
          return;
        }
        const activeDeadline = retryDeadlineRef.current;
        if (activeDeadline === null) {
          return;
        }
        const remainingMs = activeDeadline - Date.now();
        if (remainingMs <= 0) {
          setNextRetryInSeconds(0);
          if (countdownTimerRef.current) {
            clearInterval(countdownTimerRef.current);
            countdownTimerRef.current = null;
          }
        } else {
          setNextRetryInSeconds(Math.ceil(remainingMs / 1000));
        }
      }, 250);

      reconnectTimerRef.current = setTimeout(() => {
        reconnectTimerRef.current = null;
        clearCountdownTimer();
        if (!isCancelled) {
          setConnectionStatus('RECONNECTING');
          initEventSource();
        }
      }, backoffMs);
    };

    const initEventSource = () => {
      if (isCancelled) return;
      clearReconnectTimer();

      if (typeof EventSource === 'undefined') {
        startPollingFallback();
        return;
      }

      try {
        if (eventSourceRef.current) {
          eventSourceRef.current.close();
          eventSourceRef.current = null;
        }
        const streamUrl =
          highestSeenLogIdRef.current > 0
            ? `/api/v1/realtime/stream?sinceId=${encodeURIComponent(String(highestSeenLogIdRef.current))}`
            : '/api/v1/realtime/stream';
        const es = new EventSource(streamUrl);
        eventSourceRef.current = es;

        es.onopen = () => {
          if (!isCancelled) {
            reconnectAttemptRef.current = 0;
            setConnectionStatus('LIVE_STREAMING');
            setReconnectAttempts(0);
            setNextRetryDelayMs(null);
            clearReconnectTimer();
            clearPolling();
          }
        };

        es.onmessage = (e) => {
          if (isCancelled) return;
          try {
            const parsed = JSON.parse(e.data);
            processIncomingEvent(parsed);
          } catch {
            // non-json or heartbeat message
          }
        };

        es.onerror = () => {
          if (isCancelled) return;
          es.close();
          if (eventSourceRef.current === es) {
            eventSourceRef.current = null;
          }
          scheduleReconnectWithBackoff();
        };
      } catch {
        scheduleReconnectWithBackoff();
      }
    };

    manualReconnectFnRef.current = () => {
      if (isCancelled) return;
      reconnectAttemptRef.current = 0;
      setReconnectAttempts(0);
      setNextRetryDelayMs(null);
      clearReconnectTimer();
      setConnectionStatus('RECONNECTING');
      initEventSource();
    };

    const handleOnline = () => {
      if (isCancelled) return;
      isOfflineRef.current = false;
      setIsOnline(true);
      if (eventSourceRef.current === null) {
        reconnectAttemptRef.current = 0;
        setReconnectAttempts(0);
        setNextRetryDelayMs(null);
        clearReconnectTimer();
        setConnectionStatus('RECONNECTING');
        initEventSource();
      }
    };

    const handleOffline = () => {
      if (isCancelled) return;
      isOfflineRef.current = true;
      setIsOnline(false);
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      clearReconnectTimer();
      setNextRetryDelayMs(null);
      startPollingFallback();
    };

    const handleVisibilityChange = () => {
      if (isCancelled || typeof document === 'undefined') return;
      if (document.visibilityState !== 'visible' || isOfflineRef.current) return;

      const activeDeadline = retryDeadlineRef.current;
      if (activeDeadline !== null) {
        const remainingMs = activeDeadline - Date.now();
        if (remainingMs <= 0) {
          clearReconnectTimer();
          setConnectionStatus('RECONNECTING');
          initEventSource();
        } else {
          setNextRetryInSeconds(Math.ceil(remainingMs / 1000));
        }
        return;
      }

      if (eventSourceRef.current === null && !reconnectTimerRef.current) {
        reconnectAttemptRef.current = 0;
        setReconnectAttempts(0);
        setNextRetryDelayMs(null);
        setConnectionStatus('RECONNECTING');
        initEventSource();
      }
    };

    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('online', handleOnline);
      window.addEventListener('offline', handleOffline);
    }
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', handleVisibilityChange);
    }

    initEventSource();

    return () => {
      isCancelled = true;
      manualReconnectFnRef.current = null;
      clearPollingRef.current = null;
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('online', handleOnline);
        window.removeEventListener('offline', handleOffline);
      }
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', handleVisibilityChange);
      }
      clearReconnectTimer();
      clearPolling();
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
    };
  }, [
    pollingIntervalMs,
    initialReconnectDelayMs,
    maxReconnectDelayMs,
    backoffMultiplier,
    jitterRatio,
    maxReconnectAttempts,
    processIncomingEvent
  ]);

  const reconnectNow = useCallback(() => {
    manualReconnectFnRef.current?.();
  }, []);

  const uiConnectionStatus: 'connected' | 'syncing' | 'reconnecting' =
    connectionStatus === 'LIVE_STREAMING'
      ? 'connected'
      : connectionStatus === 'POLLING_FALLBACK'
      ? 'syncing'
      : 'reconnecting';

  return {
    connectionStatus,
    uiConnectionStatus,
    lastServerTime,
    streamEventsCount,
    reconnectAttempts,
    nextRetryDelayMs,
    nextRetryInSeconds,
    reconnectionIn: nextRetryInSeconds,
    retryDeadlineAt,
    isOnline,
    reconnectNow,
    isLive: connectionStatus === 'LIVE_STREAMING'
  };
}
