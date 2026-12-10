import React, { useState } from 'react';
import {
  Code,
  Terminal,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Cpu,
  Layers,
  Zap,
  Lock,
  Unlock,
  Shield,
  Bot,
  FileCode,
  ArrowRight,
  Sparkles,
  Mail,
  Send
} from 'lucide-react';
import { motion } from 'motion/react';
import { AuthSession, FunctionRule, SecurityAuditLog, TelemetrySourceMetadata } from '../types.ts';
import { AICloudThreatShield } from './AICloudThreatShield.tsx';
import { useTheme } from '../context/ThemeContext.tsx';
import { getAuthRequestHeaders } from '../utils/authTokenStore.ts';
import { getGmailAccessToken } from '../utils/gmailMfaDelivery.ts';
import { parseApiJsonSafe } from '../utils/safeApiJson.ts';

const DEFAULT_LOCAL_TELEMETRY_SOURCE: TelemetrySourceMetadata = {
  source: 'LOCAL_EXPRESS_SQLITE',
  verified: true,
  endpoint: '/api/v1/audit/logs'
};

interface DeveloperWorkbenchProps {
  currentSession: AuthSession;
  rules: FunctionRule[];
  logs: SecurityAuditLog[];
  onFireFunction: (functionName: string) => Promise<void>;
  isFiring?: boolean;
  onOpenArchitecture?: () => void;
  telemetrySource?: TelemetrySourceMetadata;
}

export const DeveloperWorkbench: React.FC<DeveloperWorkbenchProps> = ({
  currentSession,
  rules,
  logs,
  onFireFunction,
  isFiring = false,
  onOpenArchitecture,
  telemetrySource = DEFAULT_LOCAL_TELEMETRY_SOURCE
}) => {
  const { isLight } = useTheme();
  const [activeSubTab, setActiveSubTab] = useState<'sandbox' | 'aiShield' | 'tokenInspector'>('sandbox');
  const [selectedEndpoint, setSelectedEndpoint] = useState<string>('viewSecurityLogs');
  const [lastResponse, setLastResponse] = useState<any | null>(null);
  const [executionTime, setExecutionTime] = useState<number | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);

  const [isTestingSmtp, setIsTestingSmtp] = useState(false);
  const [smtpTestResult, setSmtpTestResult] = useState<any | null>(null);
  const [smtpTestError, setSmtpTestError] = useState<string | null>(null);

  // Filter logs to developer's events
  const developerLogs = logs.filter(
    (l) => l.username.toLowerCase() === currentSession.user.username.toLowerCase()
  );

  const developerEndpoints = [
    {
      name: 'getDashboardMetrics',
      tier: 'Tier 1 (Safe)',
      desc: 'Retrieves cluster health telemetry and operational statistics.',
      risk: 10,
      permitted: true
    },
    {
      name: 'viewSecurityLogs',
      tier: 'Tier 2 (Internal)',
      desc: 'Queries distributed security audit logs and sequence records.',
      risk: 25,
      permitted: true
    },
    {
      name: 'deployWorkerCode',
      tier: 'Tier 2 (Internal)',
      desc: 'Triggers edge V8 isolate serverless bundle deployment.',
      risk: 35,
      permitted: true
    },
    {
      name: 'updateSystemPolicy',
      tier: 'Tier 3 (Admin Restricted)',
      desc: 'Pushes dynamic Markov rules and risk thresholds. (Will be blocked)',
      risk: 80,
      permitted: false
    }
  ];

  const handleExecute = async (endpointToFire?: string) => {
    const target = endpointToFire || selectedEndpoint;
    setIsExecuting(true);
    const start = performance.now();
    try {
      await onFireFunction(target);
      const res = await fetch(`/api/${target}`, {
        headers: {
          Authorization: `Bearer ${currentSession.token}`
        }
      });
      const data = await res.json();
      setLastResponse(data);
    } catch (err: any) {
      setLastResponse({ error: err?.message || 'Invocation failed' });
    } finally {
      setExecutionTime(Math.round(performance.now() - start));
      setIsExecuting(false);
    }
  };

  const handleRunSmtpConnectivityTest = async () => {
    setIsTestingSmtp(true);
    setSmtpTestError(null);
    try {
      const headers = getAuthRequestHeaders({
        'Content-Type': 'application/json',
        ...(currentSession?.token ? { Authorization: `Bearer ${currentSession.token}` } : {})
      });
      const transientToken = getGmailAccessToken();
      if (transientToken) {
        headers['X-Gmail-Access-Token'] = transientToken;
      }

      const res = await fetch('/api/auth/email/connectivity-test', {
        method: 'POST',
        headers,
        body: JSON.stringify({})
      });
      const parsed = await parseApiJsonSafe(res);
      const data = parsed.data || {};
      if (parsed.isHtmlFallback || (!parsed.ok && !data?.apiVerification)) {
        setSmtpTestResult(null);
        setSmtpTestError(data?.error || parsed.error || `Connectivity test returned HTTP ${res.status}`);
      } else {
        setSmtpTestResult({ ...data, httpStatus: res.status });
      }
    } catch (err: any) {
      setSmtpTestError(err?.message || 'Network error executing SMTP / Gmail API connectivity probe.');
    } finally {
      setIsTestingSmtp(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
      className="space-y-6"
    >
      {/* Developer Header Banner */}
      <div className={`border rounded-xl p-5 shadow-sm ${
        isLight ? 'bg-white border-slate-200' : 'bg-slate-900/90 border-slate-800'
      }`}>
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className={`p-2.5 rounded-lg border shrink-0 ${
              isLight
                ? 'bg-blue-50 border-blue-200 text-blue-600'
                : 'bg-blue-500/10 border-blue-500/30 text-blue-400'
            }`}>
              <Code className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className={`text-base sm:text-lg font-bold tracking-tight ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Developer Cloud &amp; Edge Workbench
                </h2>
                <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border font-semibold ${
                  isLight
                    ? 'bg-blue-50 text-blue-700 border-blue-200'
                    : 'bg-blue-500/15 text-blue-300 border-blue-500/30'
                }`}>
                  Tier 1 &amp; 2 Verified Clearance
                </span>
              </div>
              <p className={`text-xs mt-1 max-w-2xl ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                Integrated cloud microservices sandbox with edge isolate execution, state transition telemetry, and Next-Gen AI threat inspection.
              </p>
            </div>
          </div>

          {/* Sub-tab switcher */}
          <div className={`flex items-center gap-1.5 p-1 rounded-lg border text-xs font-mono ${
            isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
          }`}>
            <button
              onClick={() => setActiveSubTab('sandbox')}
              className={`px-3 py-1.5 rounded-md transition-colors cursor-pointer ${
                activeSubTab === 'sandbox'
                  ? 'bg-blue-600 text-white font-medium'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Cloud Sandbox
            </button>
            <button
              onClick={() => setActiveSubTab('aiShield')}
              className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors cursor-pointer ${
                activeSubTab === 'aiShield'
                  ? 'bg-blue-600 text-white font-medium'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <Bot className="w-3.5 h-3.5" />
              AI Threat Shield
            </button>
            <button
              onClick={() => setActiveSubTab('tokenInspector')}
              className={`px-3 py-1.5 rounded-md transition-colors cursor-pointer ${
                activeSubTab === 'tokenInspector'
                  ? 'bg-blue-600 text-white font-medium'
                  : isLight
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              JWT Session
            </button>
          </div>
        </div>
      </div>

      {/* VIEW 1: CLOUD SANDBOX */}
      {activeSubTab === 'sandbox' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Column: Microservice Invocation & Sequence Playground */}
          <div className="lg:col-span-6 space-y-4">
            <div className={`border rounded-xl p-5 font-mono text-xs ${
              isLight ? 'bg-white border-slate-200 shadow-xs' : 'bg-slate-900/90 border-slate-800'
            }`}>
              <div className={`flex items-center justify-between pb-3 mb-4 border-b ${
                isLight ? 'border-slate-200' : 'border-slate-800'
              }`}>
                <span className={`font-bold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <Play className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                  Edge Microservice Invocation
                </span>
                <span className="text-[10px] text-slate-500">Cloudflare Worker Simulator</span>
              </div>

              {/* Endpoint Selection Grid */}
              <div className="space-y-2 mb-4">
                {developerEndpoints.map((ep) => (
                  <button
                    key={ep.name}
                    onClick={() => setSelectedEndpoint(ep.name)}
                    className={`w-full p-3 rounded-lg border text-left transition-all flex items-center justify-between cursor-pointer ${
                      selectedEndpoint === ep.name
                        ? isLight
                          ? 'bg-blue-50 border-blue-400 text-slate-900 shadow-sm'
                          : 'bg-blue-950/40 border-blue-500/50 text-white shadow-sm'
                        : isLight
                        ? 'bg-slate-50 border-slate-200 text-slate-700 hover:border-slate-300 hover:text-slate-900'
                        : 'bg-slate-950/70 border-slate-800/80 text-slate-300 hover:border-slate-700 hover:text-white'
                    }`}
                  >
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <code className="text-xs font-bold">{ep.name}</code>
                        <span className={`text-[10px] px-1.5 py-0.5 rounded border ${
                          ep.permitted
                            ? isLight
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                            : isLight
                            ? 'bg-rose-50 text-rose-700 border-rose-200'
                            : 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                        }`}>
                          {ep.tier}
                        </span>
                      </div>
                      <p className={`text-[11px] mt-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                        {ep.desc}
                      </p>
                    </div>

                    <div className="text-right shrink-0 ml-3">
                      <span className="text-[10px] text-slate-500 block">Base Risk</span>
                      <span className={`text-xs font-bold tabular-nums ${isLight ? 'text-slate-800' : 'text-slate-300'}`}>{ep.risk}%</span>
                    </div>
                  </button>
                ))}
              </div>

              {/* Invocation Action Buttons */}
              <div className={`flex items-center justify-between pt-2 border-t ${
                isLight ? 'border-slate-200' : 'border-slate-800/80'
              }`}>
                <div className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Principal: <strong className={isLight ? 'text-blue-700' : 'text-blue-300'}>{currentSession.user.username}</strong>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleExecute()}
                    disabled={isExecuting || isFiring}
                    className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs transition-colors disabled:opacity-50 shadow-sm cursor-pointer"
                  >
                    <Play className={`w-3.5 h-3.5 ${isExecuting ? 'animate-spin' : ''}`} />
                    <span>{isExecuting ? 'Dispatching...' : 'Dispatch Invocation'}</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Sequence Transition Architecture Guide */}
            <div className={`border rounded-xl p-4 font-mono text-xs ${
              isLight ? 'bg-white border-slate-200 shadow-xs' : 'bg-slate-900/90 border-slate-800'
            }`}>
              <div className={`flex items-center justify-between pb-2 mb-3 border-b ${
                isLight ? 'border-slate-200' : 'border-slate-800'
              }`}>
                <span className={`font-semibold flex items-center gap-1.5 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <Layers className={`w-3.5 h-3.5 ${isLight ? 'text-indigo-600' : 'text-indigo-400'}`} />
                  Permitted Markov Transition Rules ({rules.length})
                </span>
                {onOpenArchitecture && (
                  <button
                    onClick={onOpenArchitecture}
                    className={`text-[10px] hover:underline cursor-pointer ${isLight ? 'text-blue-600' : 'text-blue-400'}`}
                  >
                    View Cloud Blueprint →
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                {rules.map((rule) => (
                  <div
                    key={rule.id}
                    className={`p-2 rounded border flex items-center justify-between text-[11px] ${
                      isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800/80'
                    }`}
                  >
                    <code className={`truncate ${isLight ? 'text-blue-700' : 'text-blue-300'}`}>{rule.current_function}</code>
                    <ArrowRight className="w-3 h-3 text-slate-500 shrink-0 mx-1" />
                    <code className={`truncate ${isLight ? 'text-emerald-700' : 'text-emerald-300'}`}>{rule.allowed_next_function}</code>
                  </div>
                ))}
              </div>
            </div>

            {/* SMTP / Gmail API Connectivity Test Utility */}
            <div
              data-testid="smtp-connectivity-test-card"
              className={`border rounded-xl p-5 font-mono text-xs ${
                isLight ? 'bg-white border-slate-200 shadow-xs' : 'bg-slate-900/90 border-slate-800'
              }`}
            >
              <div
                className={`flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 mb-4 border-b ${
                  isLight ? 'border-slate-200' : 'border-slate-800'
                }`}
              >
                <div>
                  <span className={`font-bold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                    <Mail className={`w-4 h-4 ${isLight ? 'text-blue-600' : 'text-blue-400'}`} />
                    SMTP &amp; Gmail API Connectivity Diagnostic
                  </span>
                  <p className={`text-[11px] mt-1 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    Triggers server-side delivery probe to designated mailbox (<code className="font-semibold">saidineshreddyp255@gmail.com</code>) and reports separate API vs. inbox delivery truth.
                  </p>
                </div>

                <button
                  type="button"
                  data-testid="btn-run-smtp-connectivity-test"
                  onClick={handleRunSmtpConnectivityTest}
                  disabled={isTestingSmtp}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs whitespace-nowrap shrink-0 transition-colors disabled:opacity-50 cursor-pointer"
                >
                  <Send className={`w-3.5 h-3.5 ${isTestingSmtp ? 'animate-pulse' : ''}`} />
                  <span>{isTestingSmtp ? 'Running Probe...' : 'Run SMTP Connectivity Test'}</span>
                </button>
              </div>

              {smtpTestError && (
                <div
                  data-testid="smtp-connectivity-error"
                  className={`p-3 rounded-lg border text-[11px] mb-3 ${
                    isLight ? 'bg-rose-50 border-rose-200 text-rose-800' : 'bg-rose-950/30 border-rose-500/30 text-rose-300'
                  }`}
                >
                  {smtpTestError}
                </div>
              )}

              {smtpTestResult?.apiVerification ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {/* Block 1: Server API Execution Response */}
                  <div
                    data-testid="connectivity-api-verification"
                    className={`p-3.5 rounded-lg border space-y-2 ${
                      smtpTestResult.apiVerification.statusLabel === 'PROVIDER_ACCEPTED'
                        ? isLight
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                          : 'bg-emerald-950/25 border-emerald-500/30 text-emerald-100'
                        : isLight
                        ? 'bg-rose-50 border-rose-200 text-rose-900'
                        : 'bg-rose-950/25 border-rose-500/30 text-rose-100'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-bold uppercase tracking-wider">
                        1. API Call Verification
                      </span>
                      <span data-testid="connectivity-api-status" className="text-[11px] font-bold">
                        {smtpTestResult.apiVerification.statusLabel}
                      </span>
                    </div>
                    <div className="text-[11px] space-y-1">
                      <div>
                        Provider: <strong>{smtpTestResult.apiVerification.provider}</strong> · HTTP{' '}
                        <span className="tabular-nums font-bold">{smtpTestResult.apiVerification.httpStatus}</span>
                      </div>
                      {smtpTestResult.apiVerification.providerMessageId && (
                        <div className="truncate">
                          Message ID: <code>{smtpTestResult.apiVerification.providerMessageId}</code>
                        </div>
                      )}
                      {smtpTestResult.apiVerification.errorCode && (
                        <div>
                          Error Code: <code>{smtpTestResult.apiVerification.errorCode}</code>
                        </div>
                      )}
                      <div className={`text-[10px] pt-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        {smtpTestResult.apiVerification.providerResponse}
                      </div>
                    </div>
                  </div>

                  {/* Block 2: Actual Mailbox Delivery Expectation */}
                  <div
                    data-testid="connectivity-mailbox-expectation"
                    className={`p-3.5 rounded-lg border space-y-2 ${
                      smtpTestResult.mailboxDeliveryExpectation?.state === 'MANUAL_INBOX_CONFIRMATION_REQUIRED'
                        ? isLight
                          ? 'bg-amber-50 border-amber-200 text-amber-950'
                          : 'bg-amber-950/25 border-amber-500/30 text-amber-100'
                        : isLight
                        ? 'bg-slate-50 border-slate-200 text-slate-800'
                        : 'bg-slate-950 border-slate-800 text-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-bold uppercase tracking-wider">
                        2. Mailbox Delivery Expectation
                      </span>
                      <span data-testid="connectivity-mailbox-state" className="text-[11px] font-bold">
                        {smtpTestResult.mailboxDeliveryExpectation?.state || 'NOT_DELIVERED'}
                      </span>
                    </div>
                    <div className="text-[11px] space-y-1">
                      <div>
                        Recipient: <code>{smtpTestResult.mailboxDeliveryExpectation?.designatedRecipient || smtpTestResult.designatedRecipient || 'saidineshreddyp255@gmail.com'}</code>
                      </div>
                      <div>
                        Inbox Delivery Verified: <strong>{smtpTestResult.mailboxDeliveryExpectation?.verified ? 'YES' : 'NO (External Check Required)'}</strong>
                      </div>
                      <p className={`text-[10px] pt-1 ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                        {smtpTestResult.mailboxDeliveryExpectation?.note}
                      </p>
                    </div>
                  </div>
                </div>
              ) : (
                <p className={`text-[11px] ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                  Click &ldquo;Run SMTP Connectivity Test&rdquo; to invoke the server-side email transport (`POST /api/auth/email/connectivity-test`) and inspect both provider API acceptance and mailbox delivery expectations separately.
                </p>
              )}
            </div>
          </div>

          {/* Right Column: Execution Output & Response Telemetry */}
          <div className="lg:col-span-6 space-y-4">
            <div className={`border rounded-xl p-5 font-mono text-xs shadow-sm ${
              isLight ? 'bg-white border-slate-200' : 'bg-slate-900/90 border-slate-800'
            }`}>
              <div className={`flex items-center justify-between pb-3 mb-4 border-b ${
                isLight ? 'border-slate-200' : 'border-slate-800'
              }`}>
                <span className={`font-bold flex items-center gap-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  <Terminal className={`w-4 h-4 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
                  Live Execution Telemetry &amp; Payload
                </span>
                {executionTime !== null && (
                  <span className={`text-[10px] font-mono tabular-nums ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                    Latency: <strong className={isLight ? 'text-emerald-700' : 'text-emerald-400'}>{executionTime}ms</strong>
                  </span>
                )}
              </div>

              {lastResponse ? (
                <div className="space-y-3">
                  <div className={`p-3 rounded-lg border text-xs flex items-center justify-between ${
                    lastResponse.status === 'BLOCKED' || lastResponse.error
                      ? isLight
                        ? 'bg-rose-50 border-rose-200 text-rose-800'
                        : 'bg-rose-950/30 border-rose-500/30 text-rose-300'
                      : isLight
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                      : 'bg-emerald-950/30 border-emerald-500/30 text-emerald-300'
                  }`}>
                    <div className="flex items-center gap-2">
                      {lastResponse.status === 'BLOCKED' || lastResponse.error ? (
                        <AlertTriangle className={`w-4 h-4 shrink-0 ${isLight ? 'text-rose-600' : 'text-rose-400'}`} />
                      ) : (
                        <CheckCircle2 className={`w-4 h-4 shrink-0 ${isLight ? 'text-emerald-600' : 'text-emerald-400'}`} />
                      )}
                      <span>
                        Status:{' '}
                        <strong>
                          {lastResponse.status || (lastResponse.error ? 'ERROR' : 'HTTP 200 OK')}
                        </strong>
                      </span>
                    </div>
                    {lastResponse.calculated_risk !== undefined && (
                      <span className="text-[11px] font-mono tabular-nums">
                        Calculated Risk: <strong>{lastResponse.calculated_risk}%</strong>
                      </span>
                    )}
                  </div>

                  {lastResponse.reason && (
                    <div className={`p-2.5 border rounded text-[11px] ${
                      isLight ? 'bg-slate-50 border-slate-200 text-slate-700' : 'bg-slate-950 border-slate-800 text-slate-300'
                    }`}>
                      <strong className={`block mb-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>Interceptor Policy Decision:</strong>
                      {lastResponse.reason}
                    </div>
                  )}

                  <div>
                    <span className="text-slate-500 text-[10px] uppercase block mb-1">
                      Raw JSON Response
                    </span>
                    <pre className={`p-3 border rounded-lg text-[11px] overflow-x-auto max-h-56 ${
                      isLight ? 'bg-slate-50 border-slate-200 text-slate-800' : 'bg-slate-950 border-slate-800 text-slate-300'
                    }`}>
                      {JSON.stringify(lastResponse, null, 2)}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="text-center py-14 text-slate-500">
                  <Terminal className={`w-8 h-8 mx-auto mb-2 ${isLight ? 'text-slate-400' : 'text-slate-600'}`} />
                  <p className="text-xs">Select a microservice endpoint on the left and click &ldquo;Dispatch Invocation&rdquo;.</p>
                </div>
              )}
            </div>

            {/* My Developer Audit Logs */}
            <div className={`border rounded-xl p-4 font-mono text-xs ${
              isLight ? 'bg-white border-slate-200 shadow-xs' : 'bg-slate-900/90 border-slate-800'
            }`}>
              <div className={`flex items-center justify-between pb-2 mb-3 border-b ${
                isLight ? 'border-slate-200' : 'border-slate-800'
              }`}>
                <span className={`font-semibold tabular-nums ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  My Recent Invocations ({developerLogs.length})
                </span>
                <span className="text-[10px] text-slate-500">Filtered by {currentSession.user.username}</span>
              </div>

              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {developerLogs.length > 0 ? (
                  developerLogs.slice(0, 8).map((log) => (
                    <div
                      key={log.id}
                      className={`p-2 rounded border flex items-center justify-between text-[11px] ${
                        isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800/80'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <span className={`w-1.5 h-1.5 rounded-full ${
                          log.status === 'ALLOWED' ? 'bg-emerald-500' : 'bg-rose-500'
                        }`} />
                        <code className={isLight ? 'text-slate-800' : 'text-slate-300'}>{log.requested_function}</code>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-slate-500 text-[10px] tabular-nums">
                          Risk: {log.calculated_risk}%
                        </span>
                        <span className={`text-[10px] px-1 rounded font-semibold ${
                          log.status === 'ALLOWED'
                            ? isLight ? 'bg-emerald-100 text-emerald-700' : 'bg-emerald-500/10 text-emerald-400'
                            : isLight ? 'bg-rose-100 text-rose-700' : 'bg-rose-500/10 text-rose-400'
                        }`}>
                          {log.status}
                        </span>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="text-center py-4 text-slate-500 text-xs">
                    No invocations logged for this session yet.
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 2: NEXT-GEN AI CLOUD THREAT SHIELD */}
      {activeSubTab === 'aiShield' && (
        <AICloudThreatShield
          currentUsername={currentSession.user.username}
          userRole={currentSession.user.role}
          auditLogs={logs}
          telemetrySource={telemetrySource}
        />
      )}

      {/* VIEW 3: JWT TOKEN & SESSION INSPECTOR */}
      {activeSubTab === 'tokenInspector' && (
        <div className={`border rounded-xl p-5 font-mono text-xs space-y-4 ${
          isLight ? 'bg-white border-slate-200 shadow-xs' : 'bg-slate-900/90 border-slate-800'
        }`}>
          <div className={`flex items-center justify-between pb-3 border-b ${
            isLight ? 'border-slate-200' : 'border-slate-800'
          }`}>
            <div>
              <h3 className={`font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>Cryptographic Session &amp; Claims Inspector</h3>
              <p className={`text-[11px] ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>RFC-7519 HMAC-SHA256 Token State</p>
            </div>
            <span className={`text-[10px] px-2 py-0.5 rounded border font-semibold ${
              isLight
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
            }`}>
              Session Active
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className={`p-3.5 border rounded-lg space-y-2 ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
            }`}>
              <span className={`text-[10px] uppercase font-bold ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>Decoded Payload Claims</span>
              <div className="space-y-1.5 text-[11px]">
                <div className="flex justify-between">
                  <span className="text-slate-500">sub (Username):</span>
                  <span className={`font-bold ${isLight ? 'text-blue-700' : 'text-blue-300'}`}>{currentSession.user.username}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">role (Clearance):</span>
                  <span className={`font-bold ${isLight ? 'text-purple-700' : 'text-purple-300'}`}>{currentSession.user.role}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">base_risk:</span>
                  <span className={`font-bold tabular-nums ${isLight ? 'text-amber-700' : 'text-amber-300'}`}>{currentSession.user.base_risk_score}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">status:</span>
                  <span className={`font-bold ${isLight ? 'text-emerald-700' : 'text-emerald-300'}`}>{currentSession.user.status || 'APPROVED'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">amr (MFA Factor 2):</span>
                  <span className={`font-bold ${isLight ? 'text-cyan-700' : 'text-cyan-300'}`}>{currentSession.mfaMethod ? currentSession.mfaMethod.toUpperCase() : 'RECOVERY CODE / TOTP (VERIFIED)'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">issued_at:</span>
                  <span className={`tabular-nums ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>{currentSession.loginTime}</span>
                </div>
              </div>
            </div>

            <div className={`p-3.5 border rounded-lg space-y-2 ${
              isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
            }`}>
              <span className={`text-[10px] uppercase font-bold ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>Raw Bearer Header</span>
              <div className={`p-2.5 rounded border text-[11px] break-all font-mono ${
                isLight ? 'bg-white border-slate-200 text-slate-800' : 'bg-slate-900 border-slate-800 text-slate-300'
              }`}>
                <code>Authorization: Bearer {currentSession.token}</code>
              </div>
              <p className="text-[10px] text-slate-500">
                Validated at edge interceptors before Markov sequence analysis.
              </p>
            </div>
          </div>
        </div>
      )}
    </motion.div>
  );
};
