import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Clock,
  Database,
  GitBranch,
  KeyRound,
  RefreshCw,
  Table2,
  ZoomIn,
  ZoomOut
} from 'lucide-react';
import { FunctionRule } from '../types.ts';
import { useTheme } from '../context/ThemeContext.tsx';

export interface D1LatencyTelemetry {
  status: 'HEALTHY' | 'UNHEALTHY' | 'ERROR' | 'CHECKING';
  connectionStatus: string;
  activeConnections: number;
  d1LatencyMs: number | null;
  avgLatencyMs: number | null;
  p95LatencyMs: number | null;
  recordsVerified: number;
  engine: string;
  lastSyncedAt: string | null;
  error?: string | null;
}

interface D1ArchitectureStatusWidgetProps {
  refreshTrigger?: number;
}

export const D1ArchitectureStatusWidget: React.FC<D1ArchitectureStatusWidgetProps> = ({
  refreshTrigger = 0
}) => {
  const { isLight } = useTheme();
  const [telemetry, setTelemetry] = useState<D1LatencyTelemetry>({
    status: 'CHECKING',
    connectionStatus: 'SYNCING',
    activeConnections: 0,
    d1LatencyMs: null,
    avgLatencyMs: null,
    p95LatencyMs: null,
    recordsVerified: 0,
    engine: 'Cloudflare D1 Relational SQLite',
    lastSyncedAt: null,
    error: null
  });
  const [isRefreshing, setIsRefreshing] = useState(false);

  const pollD1Health = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const res = await fetch('/api/system/d1-latency', {
        headers: { Accept: 'application/json' }
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) {
        setTelemetry((prev) => ({
          ...prev,
          status: 'UNHEALTHY',
          connectionStatus: data?.connectionStatus || 'DISCONNECTED',
          error: data?.error || `HTTP ${res.status}`
        }));
        return;
      }

      const nowIso = new Date().toISOString();
      setTelemetry({
        status: data.status === 'HEALTHY' ? 'HEALTHY' : 'UNHEALTHY',
        connectionStatus: data.connectionStatus || 'ACTIVE',
        activeConnections: typeof data.activeConnections === 'number' ? data.activeConnections : 0,
        d1LatencyMs: typeof data.d1LatencyMs === 'number' ? data.d1LatencyMs : null,
        avgLatencyMs: typeof data.avgLatencyMs === 'number' ? data.avgLatencyMs : null,
        p95LatencyMs: typeof data.p95LatencyMs === 'number' ? data.p95LatencyMs : null,
        recordsVerified: typeof data.recordsVerified === 'number' ? data.recordsVerified : 0,
        engine: data.engine || 'Cloudflare D1 Relational SQLite',
        lastSyncedAt: nowIso,
        error: null
      });
    } catch (err: any) {
      setTelemetry((prev) => ({
        ...prev,
        status: 'UNHEALTHY',
        connectionStatus: 'DISCONNECTED',
        error: err?.message || 'Unable to query D1 latency telemetry'
      }));
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    pollD1Health();
    const timer = setInterval(pollD1Health, 5000);
    return () => clearInterval(timer);
  }, [pollD1Health, refreshTrigger]);

  const formattedSyncTime = useMemo(() => {
    if (!telemetry.lastSyncedAt) return 'Not synced yet';
    const d = new Date(telemetry.lastSyncedAt);
    if (Number.isNaN(d.getTime())) return telemetry.lastSyncedAt;
    return d.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  }, [telemetry.lastSyncedAt]);

  const isHealthy = telemetry.status === 'HEALTHY';

  return (
    <section
      data-testid="d1-architecture-status-widget"
      aria-label="D1 Database Health Status"
      className={`rounded-2xl border p-4 sm:p-5 transition-colors font-mono ${
        isLight ? 'bg-white border-slate-200 text-slate-900' : 'bg-slate-900 border-slate-800 text-slate-100'
      }`}
    >
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="flex items-start gap-3 min-w-0">
          <div
            className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 ${
              isHealthy
                ? isLight
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                  : 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
                : telemetry.status === 'CHECKING'
                ? isLight
                  ? 'bg-blue-50 border-blue-200 text-blue-700'
                  : 'bg-blue-500/15 border-blue-500/30 text-blue-400'
                : isLight
                ? 'bg-rose-50 border-rose-200 text-rose-700'
                : 'bg-rose-500/15 border-rose-500/30 text-rose-400'
            }`}
          >
            <Database className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-bold tracking-tight">D1 Database Health</h3>
              <span aria-hidden="true" className="text-slate-400">
                ·
              </span>
              <span
                data-testid="d1-health-state-label"
                className={`text-xs font-bold ${
                  isHealthy
                    ? isLight
                      ? 'text-emerald-700'
                      : 'text-emerald-400'
                    : telemetry.status === 'CHECKING'
                    ? 'text-blue-500'
                    : 'text-rose-500'
                }`}
              >
                {telemetry.status} ({telemetry.connectionStatus})
              </span>
            </div>
            <p className={`text-[11px] mt-0.5 truncate ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              {telemetry.engine} · Verified ledger rows: <span className="tabular-nums font-semibold">{telemetry.recordsVerified}</span>
              {telemetry.error ? ` · ${telemetry.error}` : ''}
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-5 items-center shrink-0">
          <div>
            <div className="text-[10px] text-slate-500">Active Connections</div>
            <div
              data-testid="d1-active-connections"
              className="text-sm font-bold tabular-nums flex items-center gap-1.5 mt-0.5"
            >
              <Activity className="w-3.5 h-3.5 text-blue-500 shrink-0" />
              <span>{telemetry.activeConnections}</span>
            </div>
          </div>

          <div>
            <div className="text-[10px] text-slate-500">Query Latency</div>
            <div data-testid="d1-latency-ms" className="text-sm font-bold tabular-nums mt-0.5">
              {telemetry.d1LatencyMs !== null ? `${telemetry.d1LatencyMs.toFixed(3)} ms` : 'Pending'}
            </div>
          </div>

          <div>
            <div className="text-[10px] text-slate-500">Last Successful Sync</div>
            <div
              data-testid="d1-last-sync-timestamp"
              title={telemetry.lastSyncedAt || 'Not synced yet'}
              className="text-xs font-semibold tabular-nums flex items-center gap-1 mt-0.5 whitespace-nowrap"
            >
              <Clock className="w-3 h-3 text-slate-400 shrink-0" />
              <span>{formattedSyncTime}</span>
            </div>
          </div>

          <div className="flex justify-start sm:justify-end">
            <button
              type="button"
              data-testid="btn-refresh-d1-health"
              onClick={pollD1Health}
              disabled={isRefreshing}
              className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer disabled:opacity-60 ${
                isLight
                  ? 'bg-slate-50 hover:bg-slate-100 border-slate-300 text-slate-800'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              <span>Sync Probe</span>
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};

export interface SchemaColumn {
  name: string;
  type: string;
  keyType?: 'PK' | 'FK' | 'UQ' | 'IDX';
  references?: string;
}

export interface SchemaTableNode {
  id: 'Users' | 'AuditLogs' | 'Rules' | 'ActiveSessions' | 'Policies';
  tableName: string;
  title: string;
  subtitle: string;
  category: 'core' | 'supporting';
  accent: string;
  x: number;
  y: number;
  width: number;
  height: number;
  columns: SchemaColumn[];
  notes: string;
}

export interface SchemaRelationEdge {
  id: string;
  from: SchemaTableNode['id'];
  to: SchemaTableNode['id'];
  fromLabel: string;
  toLabel: string;
  cardinality: '1:N' | 'N:1' | '1:1' | 'policy';
  group: 'identity' | 'audit';
  sqlRelation: string;
}

export const D1_SCHEMA_TABLES: SchemaTableNode[] = [
  {
    id: 'Users',
    tableName: 'users',
    title: 'Users',
    subtitle: 'Principals & Identity Clearance',
    category: 'core',
    accent: '#2563eb',
    x: 40,
    y: 44,
    width: 248,
    height: 184,
    columns: [
      { name: 'id', type: 'TEXT', keyType: 'PK' },
      { name: 'username', type: 'TEXT', keyType: 'UQ' },
      { name: 'role', type: 'TEXT', keyType: 'IDX' },
      { name: 'base_risk_score', type: 'INTEGER' },
      { name: 'status', type: 'TEXT' },
      { name: 'email_mfa_enabled', type: 'INTEGER' }
    ],
    notes: 'Authoritative RBAC principal directory backing authentication, risk baselines, MFA state, and user-level audit attribution.'
  },
  {
    id: 'AuditLogs',
    tableName: 'audit_events',
    title: 'AuditLogs',
    subtitle: 'Immutable Hash-Chained Ledger',
    category: 'core',
    accent: '#059669',
    x: 378,
    y: 44,
    width: 266,
    height: 196,
    columns: [
      { name: 'id', type: 'INTEGER', keyType: 'PK' },
      { name: 'user_id', type: 'TEXT', keyType: 'FK', references: 'users.id' },
      { name: 'username', type: 'TEXT', keyType: 'FK', references: 'users.username' },
      { name: 'requested_function', type: 'TEXT', keyType: 'FK', references: 'function_rules.allowed_next_function' },
      { name: 'calculated_risk', type: 'INTEGER' },
      { name: 'status', type: 'TEXT' },
      { name: 'entry_hash', type: 'TEXT', keyType: 'IDX' }
    ],
    notes: 'Stores every ALLOWED and BLOCKED edge invocation, computed risk score, latency, and HMAC/SHA-256 hash-chain link alongside security_audit_logs.'
  },
  {
    id: 'Rules',
    tableName: 'function_rules',
    title: 'Rules',
    subtitle: 'Markov Sequence Transition Matrix',
    category: 'core',
    accent: '#d97706',
    x: 728,
    y: 44,
    width: 244,
    height: 150,
    columns: [
      { name: 'id', type: 'INTEGER', keyType: 'PK' },
      { name: 'current_function', type: 'TEXT', keyType: 'IDX' },
      { name: 'allowed_next_function', type: 'TEXT', keyType: 'IDX' },
      { name: 'created_at', type: 'TEXT' }
    ],
    notes: 'Defines allowed edge transition pairs (current_function -> allowed_next_function) enforced before downstream serverless handlers execute.'
  },
  {
    id: 'ActiveSessions',
    tableName: 'active_sessions',
    title: 'ActiveSessions',
    subtitle: 'Tracked Tokens & Revocation State',
    category: 'supporting',
    accent: '#0284c7',
    x: 112,
    y: 288,
    width: 256,
    height: 162,
    columns: [
      { name: 'id', type: 'TEXT', keyType: 'PK' },
      { name: 'user_id', type: 'TEXT', keyType: 'FK', references: 'users.id' },
      { name: 'username', type: 'TEXT', keyType: 'IDX' },
      { name: 'last_function', type: 'TEXT', keyType: 'FK', references: 'function_rules.current_function' },
      { name: 'revoked', type: 'INTEGER' },
      { name: 'expires_at', type: 'TEXT' }
    ],
    notes: 'Tracks live Bearer sessions, last invoked function for Markov state progression, and instant admin panic/session revocation.'
  },
  {
    id: 'Policies',
    tableName: 'policies',
    title: 'Policies',
    subtitle: 'Global Risk & Lockdown Guardrails',
    category: 'supporting',
    accent: '#7c3aed',
    x: 564,
    y: 288,
    width: 266,
    height: 152,
    columns: [
      { name: 'id', type: 'TEXT', keyType: 'PK' },
      { name: 'max_risk_threshold', type: 'INTEGER' },
      { name: 'sequence_violation_penalty', type: 'INTEGER' },
      { name: 'enforce_strict_sequence', type: 'INTEGER' },
      { name: 'global_lockdown', type: 'INTEGER' }
    ],
    notes: 'Controls global risk cutoff boundaries (default 75%), Markov violation penalties (+40%), and emergency perimeter lockdown.'
  }
];

export const D1_SCHEMA_EDGES: SchemaRelationEdge[] = [
  {
    id: 'users-to-auditlogs',
    from: 'Users',
    to: 'AuditLogs',
    fromLabel: 'users.id / username',
    toLabel: 'audit_events.user_id',
    cardinality: '1:N',
    group: 'audit',
    sqlRelation: 'Users (1) -> AuditLogs (N): Each audit event attributes an invocation and risk score to an authenticated or attempted principal.'
  },
  {
    id: 'users-to-sessions',
    from: 'Users',
    to: 'ActiveSessions',
    fromLabel: 'users.id',
    toLabel: 'active_sessions.user_id',
    cardinality: '1:N',
    group: 'identity',
    sqlRelation: 'Users (1) -> ActiveSessions (N): Foreign key ON DELETE CASCADE revokes active token sessions whenever a user principal is deleted.'
  },
  {
    id: 'sessions-to-rules',
    from: 'ActiveSessions',
    to: 'Rules',
    fromLabel: 'last_function',
    toLabel: 'current_function',
    cardinality: 'N:1',
    group: 'identity',
    sqlRelation: 'ActiveSessions -> Rules: Interceptor compares session last_function -> requested_function against allowed Markov pairs in function_rules.'
  },
  {
    id: 'rules-to-auditlogs',
    from: 'Rules',
    to: 'AuditLogs',
    fromLabel: 'allowed_next_function',
    toLabel: 'requested_function',
    cardinality: '1:N',
    group: 'audit',
    sqlRelation: 'Rules -> AuditLogs: Sequence compliance or anomaly violations directly generate audit_events verdicts with penalty context.'
  },
  {
    id: 'policies-to-rules',
    from: 'Policies',
    to: 'Rules',
    fromLabel: 'enforce_strict_sequence',
    toLabel: 'function_rules',
    cardinality: 'policy',
    group: 'audit',
    sqlRelation: 'Policies -> Rules: Global policy toggle enables/disables strict Markov rule matching and sets the violation risk penalty.'
  },
  {
    id: 'policies-to-auditlogs',
    from: 'Policies',
    to: 'AuditLogs',
    fromLabel: 'max_risk_threshold',
    toLabel: 'status verdict',
    cardinality: 'policy',
    group: 'audit',
    sqlRelation: 'Policies -> AuditLogs: Threshold boundary determines whether calculated_risk resolves to ALLOWED or BLOCKED.'
  }
];

interface D1SchemaDiagramD3Props {
  usersCount: number;
  logsCount: number;
  rulesCount: number;
  rules?: FunctionRule[];
}

const SVG_WIDTH = 1012;
const SVG_HEIGHT = 486;

export const D1SchemaDiagramD3: React.FC<D1SchemaDiagramD3Props> = ({
  usersCount,
  logsCount,
  rulesCount,
  rules = []
}) => {
  const { isLight } = useTheme();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [selectedTableId, setSelectedTableId] = useState<SchemaTableNode['id']>('Users');
  const [hoveredTableId, setHoveredTableId] = useState<SchemaTableNode['id'] | null>(null);
  const [relationFilter, setRelationFilter] = useState<'all' | 'identity' | 'audit'>('all');
  const [zoomScale, setZoomScale] = useState<number>(1);

  const visibleEdges = useMemo(() => {
    if (relationFilter === 'all') return D1_SCHEMA_EDGES;
    return D1_SCHEMA_EDGES.filter((e) => e.group === relationFilter);
  }, [relationFilter]);

  const activeFocusId = hoveredTableId || selectedTableId;

  const connectedTableIds = useMemo(() => {
    const set = new Set<SchemaTableNode['id']>([activeFocusId]);
    for (const edge of visibleEdges) {
      if (edge.from === activeFocusId) set.add(edge.to);
      if (edge.to === activeFocusId) set.add(edge.from);
    }
    return set;
  }, [activeFocusId, visibleEdges]);

  const tableById = useMemo(() => {
    const map = new Map<SchemaTableNode['id'], SchemaTableNode>();
    for (const t of D1_SCHEMA_TABLES) {
      map.set(t.id, t);
    }
    return map;
  }, []);

  const edgeGeometries = useMemo(() => {
    const linkGen = d3
      .linkHorizontal<{ source: [number, number]; target: [number, number] }, [number, number]>()
      .x((d) => d[0])
      .y((d) => d[1]);

    return visibleEdges.map((edge) => {
      const fromTable = tableById.get(edge.from)!;
      const toTable = tableById.get(edge.to)!;

      const fromCenterX = fromTable.x + fromTable.width / 2;
      const toCenterX = toTable.x + toTable.width / 2;
      const fromCenterY = fromTable.y + fromTable.height / 2;
      const toCenterY = toTable.y + toTable.height / 2;

      let sx = fromCenterX;
      let sy = fromCenterY;
      let tx = toCenterX;
      let ty = toCenterY;

      if (Math.abs(toTable.y - fromTable.y) < 40) {
        // Horizontal neighbors
        if (toCenterX >= fromCenterX) {
          sx = fromTable.x + fromTable.width;
          tx = toTable.x;
        } else {
          sx = fromTable.x;
          tx = toTable.x + toTable.width;
        }
        sy = fromTable.y + 52;
        ty = toTable.y + 52;
      } else {
        // Vertical / diagonal connections
        sx = toCenterX >= fromCenterX ? fromTable.x + fromTable.width * 0.72 : fromTable.x + fromTable.width * 0.28;
        tx = toCenterX >= fromCenterX ? toTable.x + toTable.width * 0.28 : toTable.x + toTable.width * 0.72;
        sy = toCenterY > fromCenterY ? fromTable.y + fromTable.height : fromTable.y;
        ty = toCenterY > fromCenterY ? toTable.y : toTable.y + toTable.height;
      }

      const d =
        Math.abs(toTable.y - fromTable.y) < 40
          ? linkGen({ source: [sx, sy], target: [tx, ty] }) || `M ${sx} ${sy} L ${tx} ${ty}`
          : `M ${sx} ${sy} C ${sx} ${(sy + ty) / 2}, ${tx} ${(sy + ty) / 2}, ${tx} ${ty}`;

      const midX = (sx + tx) / 2;
      const midY = (sy + ty) / 2;
      const isHighlighted = edge.from === activeFocusId || edge.to === activeFocusId;

      return {
        ...edge,
        d,
        midX,
        midY,
        sx,
        sy,
        tx,
        ty,
        isHighlighted
      };
    });
  }, [visibleEdges, tableById, activeFocusId]);

  useEffect(() => {
    if (!svgRef.current) return;
    const root = d3.select(svgRef.current);
    root
      .selectAll<SVGPathElement, unknown>('path.d3-schema-edge')
      .attr('stroke-opacity', function () {
        return this.getAttribute('data-highlighted') === 'true' ? 0.95 : 0.35;
      });
  }, [edgeGeometries, isLight]);

  const selectedTable = tableById.get(selectedTableId) || D1_SCHEMA_TABLES[0];
  const selectedRelations = useMemo(
    () => D1_SCHEMA_EDGES.filter((e) => e.from === selectedTable.id || e.to === selectedTable.id),
    [selectedTable.id]
  );

  const liveCountsByTable: Record<SchemaTableNode['id'], string> = {
    Users: `${usersCount} rows`,
    AuditLogs: `${logsCount} rows`,
    Rules: `${rulesCount} rules`,
    ActiveSessions: 'Live tokens',
    Policies: '1 global row'
  };

  return (
    <section
      data-testid="d3-schema-diagram-card"
      className={`rounded-2xl border p-5 sm:p-6 transition-colors font-mono ${
        isLight ? 'bg-white border-slate-200 text-slate-900' : 'bg-slate-900 border-slate-800 text-slate-100'
      }`}
    >
      <div
        className={`flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 mb-5 border-b ${
          isLight ? 'border-slate-200' : 'border-slate-800'
        }`}
      >
        <div className="flex items-start gap-3">
          <div
            className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 ${
              isLight
                ? 'bg-blue-50 border-blue-200 text-blue-700'
                : 'bg-blue-500/15 border-blue-500/30 text-blue-400'
            }`}
          >
            <GitBranch className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold tracking-tight">
              Interactive D1 Relational Schema Diagram (D3-SVG)
            </h3>
            <p className={`text-[11px] mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Select any table node (`Users`, `AuditLogs`, `Rules`, `ActiveSessions`, `Policies`) to trace foreign keys and runtime policy dependencies.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className={`flex items-center gap-1 p-1 rounded-lg border text-[11px] ${
              isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
            }`}
          >
            {(
              [
                { id: 'all', label: 'All Dependencies' },
                { id: 'identity', label: 'Identity & Sessions' },
                { id: 'audit', label: 'Audit & Rules' }
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setRelationFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                  relationFilter === opt.id
                    ? isLight
                      ? 'bg-white text-slate-900 font-bold shadow-xs'
                      : 'bg-blue-600 text-white font-bold'
                    : isLight
                    ? 'text-slate-600 hover:text-slate-900'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div
            className={`flex items-center gap-1 p-1 rounded-lg border text-[11px] ${
              isLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
            }`}
          >
            <button
              type="button"
              aria-label="Zoom out schema diagram"
              onClick={() => setZoomScale((z) => Math.max(0.8, Number((z - 0.1).toFixed(2))))}
              className="p-1.5 rounded hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <span className="px-1.5 tabular-nums font-semibold">{Math.round(zoomScale * 100)}%</span>
            <button
              type="button"
              aria-label="Zoom in schema diagram"
              onClick={() => setZoomScale((z) => Math.min(1.25, Number((z + 0.1).toFixed(2))))}
              className="p-1.5 rounded hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Interactive D3-SVG Canvas */}
        <div
          className={`xl:col-span-8 rounded-xl border overflow-x-auto p-3 ${
            isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
          }`}
        >
          <svg
            ref={svgRef}
            data-testid="d3-schema-diagram-svg"
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            className="w-full h-auto min-w-[680px] select-none"
            role="img"
            aria-label="Interactive D3 SVG relational schema diagram for D1 database tables Users, AuditLogs, Rules, ActiveSessions, and Policies"
          >
            <defs>
              <marker
                id="schema-arrow-active"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 8 5 L 0 9 z" fill="#3b82f6" />
              </marker>
              <marker
                id="schema-arrow-muted"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 8 5 L 0 9 z" fill={isLight ? '#94a3b8' : '#475569'} />
              </marker>
            </defs>

            <g
              transform={`translate(${((1 - zoomScale) * SVG_WIDTH) / 2}, ${
                ((1 - zoomScale) * SVG_HEIGHT) / 2
              }) scale(${zoomScale})`}
            >
              {/* Dependency Relationship Paths */}
              {edgeGeometries.map((edge) => (
                <g key={edge.id} data-edge-id={edge.id}>
                  <path
                    className="d3-schema-edge transition-all duration-200"
                    data-highlighted={edge.isHighlighted ? 'true' : 'false'}
                    d={edge.d}
                    fill="none"
                    stroke={edge.isHighlighted ? '#3b82f6' : isLight ? '#94a3b8' : '#475569'}
                    strokeWidth={edge.isHighlighted ? 2.4 : 1.5}
                    strokeDasharray={edge.cardinality === 'policy' ? '5,4' : undefined}
                    markerEnd={`url(#${edge.isHighlighted ? 'schema-arrow-active' : 'schema-arrow-muted'})`}
                  />
                  <rect
                    x={edge.midX - 24}
                    y={edge.midY - 10}
                    width={48}
                    height={20}
                    rx={6}
                    fill={
                      edge.isHighlighted
                        ? isLight
                          ? '#eff6ff'
                          : '#1e3a8a'
                        : isLight
                        ? '#ffffff'
                        : '#0f172a'
                    }
                    stroke={edge.isHighlighted ? '#3b82f6' : isLight ? '#cbd5e1' : '#334155'}
                  />
                  <text
                    x={edge.midX}
                    y={edge.midY + 3.5}
                    textAnchor="middle"
                    fontSize={10}
                    fontWeight="bold"
                    fill={
                      edge.isHighlighted
                        ? isLight
                          ? '#1d4ed8'
                          : '#bfdbfe'
                        : isLight
                        ? '#475569'
                        : '#94a3b8'
                    }
                  >
                    {edge.cardinality}
                  </text>
                </g>
              ))}

              {/* Table Nodes */}
              {D1_SCHEMA_TABLES.map((table) => {
                const isSelected = selectedTableId === table.id;
                const isDimmed = !connectedTableIds.has(table.id);
                const cardFill = isLight ? '#ffffff' : '#0f172a';
                const headerFill = isLight ? '#f8fafc' : '#111c33';
                const borderColor = isSelected
                  ? table.accent
                  : isLight
                  ? '#cbd5e1'
                  : '#334155';

                return (
                  <g
                    key={table.id}
                    data-testid={`schema-node-${table.id}`}
                    transform={`translate(${table.x}, ${table.y})`}
                    opacity={isDimmed ? 0.48 : 1}
                    className="cursor-pointer transition-opacity duration-150"
                    tabIndex={0}
                    role="button"
                    aria-pressed={isSelected}
                    aria-label={`Inspect D1 table ${table.title} (${table.tableName})`}
                    onMouseEnter={() => setHoveredTableId(table.id)}
                    onMouseLeave={() => setHoveredTableId(null)}
                    onClick={() => setSelectedTableId(table.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedTableId(table.id);
                      }
                    }}
                  >
                    <rect
                      x={0}
                      y={0}
                      width={table.width}
                      height={table.height}
                      rx={12}
                      fill={cardFill}
                      stroke={borderColor}
                      strokeWidth={isSelected ? 2.5 : 1.25}
                    />
                    <rect
                      x={1}
                      y={1}
                      width={table.width - 2}
                      height={42}
                      rx={11}
                      fill={headerFill}
                    />
                    <line
                      x1={0}
                      x2={table.width}
                      y1={43}
                      y2={43}
                      stroke={isLight ? '#e2e8f0' : '#1e293b'}
                    />
                    <circle cx={16} cy={22} r={5} fill={table.accent} />
                    <text
                      x={28}
                      y={20}
                      fontSize={12.5}
                      fontWeight="bold"
                      fill={isLight ? '#0f172a' : '#f8fafc'}
                    >
                      {table.title}
                    </text>
                    <text
                      x={28}
                      y={34}
                      fontSize={9.5}
                      fill={isLight ? '#64748b' : '#94a3b8'}
                    >
                      {table.tableName}
                    </text>
                    <text
                      x={table.width - 12}
                      y={25}
                      textAnchor="end"
                      fontSize={9.5}
                      fontWeight="bold"
                      fill={table.accent}
                    >
                      {liveCountsByTable[table.id]}
                    </text>

                    {table.columns.map((col, idx) => {
                      const rowY = 62 + idx * 20;
                      const keyColor =
                        col.keyType === 'PK'
                          ? '#f59e0b'
                          : col.keyType === 'FK'
                          ? '#3b82f6'
                          : isLight
                          ? '#64748b'
                          : '#94a3b8';

                      return (
                        <g key={col.name} transform={`translate(12, ${rowY})`}>
                          {col.keyType && (
                            <text
                              x={0}
                              y={0}
                              fontSize={8.5}
                              fontWeight="bold"
                              fill={keyColor}
                            >
                              {col.keyType}
                            </text>
                          )}
                          <text
                            x={26}
                            y={0}
                            fontSize={10}
                            fontWeight={col.keyType === 'PK' ? 'bold' : 'normal'}
                            fill={isLight ? '#1e293b' : '#e2e8f0'}
                          >
                            {col.name}
                          </text>
                          <text
                            x={table.width - 24}
                            y={0}
                            textAnchor="end"
                            fontSize={9}
                            fill={isLight ? '#64748b' : '#94a3b8'}
                          >
                            {col.type}
                          </text>
                        </g>
                      );
                    })}
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {/* Interactive Table & Dependency Inspector */}
        <div
          data-testid="d3-schema-inspector-panel"
          className={`xl:col-span-4 rounded-xl border p-4 flex flex-col justify-between gap-4 ${
            isLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'
          }`}
        >
          <div className="space-y-3">
            <div className={`flex items-center justify-between border-b pb-2.5 ${isLight ? 'border-slate-200' : 'border-slate-800'}`}>
              <div className="flex items-center gap-2 min-w-0">
                <Table2 className="w-4 h-4 shrink-0" style={{ color: selectedTable.accent }} />
                <div className="min-w-0">
                  <div className="text-xs font-bold truncate">
                    {selectedTable.title} ({selectedTable.tableName})
                  </div>
                  <div className="text-[10px] text-slate-500 truncate">{selectedTable.subtitle}</div>
                </div>
              </div>
              <span className="text-[11px] font-bold tabular-nums shrink-0" style={{ color: selectedTable.accent }}>
                {liveCountsByTable[selectedTable.id]}
              </span>
            </div>

            <p className={`text-[11px] leading-relaxed ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
              {selectedTable.notes}
            </p>

            <div>
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 mb-1.5">
                Columns &amp; Keys
              </div>
              <div className={`divide-y rounded-lg border overflow-hidden ${isLight ? 'divide-slate-200 border-slate-200 bg-white' : 'divide-slate-800 border-slate-800 bg-slate-900'}`}>
                {selectedTable.columns.map((col) => (
                  <div key={col.name} className="px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px]">
                    <span className="flex items-center gap-1.5 min-w-0 truncate">
                      {col.keyType === 'PK' && <KeyRound className="w-3 h-3 text-amber-500 shrink-0" />}
                      <span className="font-semibold truncate">{col.name}</span>
                      {col.references && (
                        <span className="text-[10px] text-blue-500 truncate">→ {col.references}</span>
                      )}
                    </span>
                    <span className="text-[10px] text-slate-500 shrink-0">{col.keyType || col.type}</span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 mb-1.5">
                Relational Dependencies ({selectedRelations.length})
              </div>
              <ul className="space-y-1.5 text-[11px]">
                {selectedRelations.map((rel) => (
                  <li
                    key={rel.id}
                    className={`p-2 rounded-lg border ${
                      isLight ? 'bg-white border-slate-200 text-slate-700' : 'bg-slate-900 border-slate-800 text-slate-300'
                    }`}
                  >
                    <div className="font-semibold text-blue-500">
                      {rel.from} ({rel.cardinality}) → {rel.to}
                    </div>
                    <div className="text-[10px] text-slate-500 mt-0.5">{rel.sqlRelation}</div>
                  </li>
                ))}
              </ul>
            </div>

            {selectedTable.id === 'Rules' && rules.length > 0 && (
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 mb-1">
                  Sample Active Transitions
                </div>
                <div className="text-[10px] space-y-1">
                  {rules.slice(0, 3).map((r) => (
                    <div key={r.id} className={isLight ? 'text-slate-700' : 'text-slate-300'}>
                      #{r.id}: {r.current_function} → {r.allowed_next_function}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-700/25">
            {D1_SCHEMA_TABLES.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSelectedTableId(t.id)}
                className={`px-2 py-1 rounded border text-[10px] font-semibold whitespace-nowrap cursor-pointer transition-colors ${
                  selectedTableId === t.id
                    ? isLight
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-blue-600 text-white border-blue-500'
                    : isLight
                    ? 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                    : 'bg-slate-900 text-slate-300 border-slate-700 hover:bg-slate-800'
                }`}
              >
                {t.title}
              </button>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
