import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { BarChart3, ShieldAlert, Users } from 'lucide-react';
import { SecurityAuditLog, User } from '../types.ts';
import { useTheme } from '../context/ThemeContext.tsx';

export interface ActiveUserRiskMember {
  username: string;
  role: string;
  riskScore: number;
  baseRisk: number;
  avgObservedRisk: number;
}

export interface RiskDistributionBucket {
  id: 'nominal' | 'moderate' | 'elevated' | 'critical';
  label: string;
  rangeLabel: string;
  color: string;
  count: number;
  pct: number;
  members: ActiveUserRiskMember[];
}

export function computeActiveUserRiskBuckets(
  users: User[],
  logs: SecurityAuditLog[],
  maxThreshold = 75
): { activeUsers: ActiveUserRiskMember[]; buckets: RiskDistributionBucket[] } {
  const threshold = Math.max(50, Math.min(95, Number(maxThreshold) || 75));
  const activeOnly = users.filter((u) => !u.status || u.status === 'APPROVED');

  const activeUsers: ActiveUserRiskMember[] = activeOnly.map((u) => {
    const userLogs = logs.filter((l) => l.username === u.username);
    const avgObservedRisk =
      userLogs.length > 0
        ? Math.round(userLogs.reduce((acc, l) => acc + l.calculated_risk, 0) / userLogs.length)
        : u.base_risk_score;
    const riskScore = Math.max(u.base_risk_score ?? 0, avgObservedRisk);
    return {
      username: u.username,
      role: u.role,
      riskScore,
      baseRisk: u.base_risk_score ?? 0,
      avgObservedRisk
    };
  });

  const bucketDefs: Array<{
    id: RiskDistributionBucket['id'];
    label: string;
    rangeLabel: string;
    color: string;
    match: (score: number) => boolean;
  }> = [
    { id: 'nominal', label: 'Nominal', rangeLabel: '0–24%', color: '#10b981', match: (s) => s < 25 },
    { id: 'moderate', label: 'Moderate', rangeLabel: '25–49%', color: '#0ea5e9', match: (s) => s >= 25 && s < 50 },
    {
      id: 'elevated',
      label: 'Elevated',
      rangeLabel: `50–${threshold - 1}%`,
      color: '#f59e0b',
      match: (s) => s >= 50 && s < threshold
    },
    {
      id: 'critical',
      label: 'Critical Cluster',
      rangeLabel: `>=${threshold}%`,
      color: '#f43f5e',
      match: (s) => s >= threshold
    }
  ];

  const total = activeUsers.length || 1;
  const buckets: RiskDistributionBucket[] = bucketDefs.map((def) => {
    const members = activeUsers
      .filter((m) => def.match(m.riskScore))
      .sort((a, b) => b.riskScore - a.riskScore);
    return {
      id: def.id,
      label: def.label,
      rangeLabel: def.rangeLabel,
      color: def.color,
      count: members.length,
      pct: activeUsers.length > 0 ? Math.round((members.length / total) * 100) : 0,
      members
    };
  });

  return { activeUsers, buckets };
}

interface UserRiskDistributionD3ChartProps {
  users: User[];
  logs: SecurityAuditLog[];
  maxThreshold?: number;
}

const CHART_WIDTH = 560;
const CHART_HEIGHT = 250;
const MARGIN = { top: 24, right: 20, bottom: 42, left: 44 };

export const UserRiskDistributionD3Chart: React.FC<UserRiskDistributionD3ChartProps> = ({
  users,
  logs,
  maxThreshold = 75
}) => {
  const { isLight } = useTheme();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [selectedBucketId, setSelectedBucketId] = useState<RiskDistributionBucket['id'] | null>(null);
  const [hoveredBucketId, setHoveredBucketId] = useState<RiskDistributionBucket['id'] | null>(null);

  const { activeUsers, buckets } = useMemo(
    () => computeActiveUserRiskBuckets(users, logs, maxThreshold),
    [users, logs, maxThreshold]
  );

  const highRiskCount = useMemo(
    () => buckets.filter((b) => b.id === 'elevated' || b.id === 'critical').reduce((sum, b) => sum + b.count, 0),
    [buckets]
  );

  const innerWidth = CHART_WIDTH - MARGIN.left - MARGIN.right;
  const innerHeight = CHART_HEIGHT - MARGIN.top - MARGIN.bottom;

  const { xScale, yScale, yTicks } = useMemo(() => {
    const maxCount = Math.max(1, d3.max<RiskDistributionBucket, number>(buckets, (d) => d.count) ?? 1);
    const x = d3
      .scaleBand<string>()
      .domain(buckets.map((b) => b.rangeLabel))
      .range([0, innerWidth])
      .padding(0.28);

    const y = d3.scaleLinear().domain([0, maxCount + 1]).nice().range([innerHeight, 0]);
    const ticks = y.ticks(Math.min(5, maxCount + 1)).filter((t) => Number.isInteger(t));
    return { xScale: x, yScale: y, yTicks: ticks };
  }, [buckets, innerWidth, innerHeight]);

  // Enhance D3 SVG axes/bars subtly with d3 selection in browser environments
  useEffect(() => {
    if (!svgRef.current) return;
    const root = d3.select(svgRef.current);
    root
      .selectAll<SVGRectElement, RiskDistributionBucket>('rect.d3-risk-bar')
      .attr('opacity', (d, idx) => {
        const bucket = buckets[idx];
        if (!bucket) return 0.92;
        if (selectedBucketId && selectedBucketId !== bucket.id) return 0.45;
        if (hoveredBucketId === bucket.id) return 1;
        return 0.92;
      });
  }, [buckets, selectedBucketId, hoveredBucketId]);

  const inspectedBucket = useMemo(() => {
    const targetId = hoveredBucketId || selectedBucketId;
    if (targetId) return buckets.find((b) => b.id === targetId) || null;
    const critical = buckets.find((b) => b.id === 'critical' && b.count > 0);
    if (critical) return critical;
    const elevated = buckets.find((b) => b.id === 'elevated' && b.count > 0);
    return elevated || null;
  }, [buckets, hoveredBucketId, selectedBucketId]);

  const axisColor = isLight ? '#64748b' : '#94a3b8';
  const gridColor = isLight ? '#e2e8f0' : '#1e2e4a';

  return (
    <div
      data-testid="d3-user-risk-distribution-card"
      className="lg:col-span-12 glossy-panel rounded-2xl p-4 sm:p-5 flex flex-col shadow-xs transition-colors"
    >
      <div
        className={`flex flex-col sm:flex-row sm:items-center justify-between mb-3 border-b pb-2.5 gap-2 ${
          isLight ? 'border-slate-200' : 'border-[#1c2b42]'
        }`}
      >
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-500 shrink-0">
            <BarChart3 className="w-4 h-4" />
          </div>
          <div>
            <h3 className={`text-xs font-bold uppercase tracking-wider ${isLight ? 'text-slate-900' : 'text-white'}`}>
              Active Users Risk Score Distribution (D3 Cluster Bar Chart)
            </h3>
            <p className="text-[10px] text-slate-400 mt-0.5">
              D3 histogram across {activeUsers.length} active approved principals (click a bar to inspect users in that cluster)
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums flex-wrap">
          <span className="flex items-center gap-1.5 text-slate-500 dark:text-slate-300">
            <Users className="w-3.5 h-3.5 text-blue-500" />
            Active Users: <strong>{activeUsers.length}</strong>
          </span>
          <span
            className={`flex items-center gap-1.5 font-semibold ${
              highRiskCount > 0 ? 'text-rose-500' : 'text-emerald-500'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            High-Risk Cluster (&gt;=50%): <strong>{highRiskCount}</strong>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* D3 Responsive SVG Bar Chart */}
        <div className="lg:col-span-8">
          <div
            className={`rounded-xl border p-3 ${
              isLight ? 'bg-slate-50/70 border-slate-200' : 'bg-[#090d16] border-[#1e2e4a]'
            }`}
          >
            <svg
              ref={svgRef}
              data-testid="d3-user-risk-distribution-svg"
              viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
              className="w-full h-auto max-h-[260px] select-none font-mono"
              role="img"
              aria-label="Bar chart displaying risk score distribution among active users"
            >
              <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
                {/* Horizontal Gridlines & Y-Axis Ticks */}
                {yTicks.map((tick) => {
                  const yPos = yScale(tick);
                  return (
                    <g key={`y-${tick}`} transform={`translate(0,${yPos})`}>
                      <line x1={0} x2={innerWidth} y1={0} y2={0} stroke={gridColor} strokeDasharray="3,3" />
                      <text
                        x={-10}
                        y={4}
                        textAnchor="end"
                        fill={axisColor}
                        fontSize={10}
                      >
                        {tick}
                      </text>
                    </g>
                  );
                })}

                {/* Y-Axis Line & Label */}
                <line x1={0} x2={0} y1={0} y2={innerHeight} stroke={axisColor} strokeOpacity={0.5} />
                <text
                  x={-innerHeight / 2}
                  y={-30}
                  transform="rotate(-90)"
                  textAnchor="middle"
                  fill={axisColor}
                  fontSize={10}
                >
                  Active Users
                </text>

                {/* X-Axis Line */}
                <line x1={0} x2={innerWidth} y1={innerHeight} y2={innerHeight} stroke={axisColor} strokeOpacity={0.6} />

                {/* D3 Scaled Bars */}
                {buckets.map((bucket) => {
                  const xPos = xScale(bucket.rangeLabel) ?? 0;
                  const bw = xScale.bandwidth();
                  const barTop = yScale(bucket.count);
                  const barHeight = Math.max(0, innerHeight - barTop);
                  const isSelected = selectedBucketId === bucket.id;

                  return (
                    <g
                      key={bucket.id}
                      transform={`translate(${xPos},0)`}
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredBucketId(bucket.id)}
                      onMouseLeave={() => setHoveredBucketId(null)}
                      onClick={() => setSelectedBucketId((prev) => (prev === bucket.id ? null : bucket.id))}
                    >
                      <rect
                        className="d3-risk-bar transition-all duration-200"
                        data-bucket={bucket.id}
                        x={0}
                        y={barTop}
                        width={bw}
                        height={barHeight}
                        rx={6}
                        fill={bucket.color}
                        stroke={isSelected ? (isLight ? '#0f172a' : '#ffffff') : 'none'}
                        strokeWidth={isSelected ? 2 : 0}
                      />
                      <text
                        x={bw / 2}
                        y={Math.max(12, barTop - 7)}
                        textAnchor="middle"
                        fill={isLight ? '#0f172a' : '#f8fafc'}
                        fontSize={11}
                        fontWeight="bold"
                      >
                        {bucket.count} ({bucket.pct}%)
                      </text>
                      <text
                        x={bw / 2}
                        y={innerHeight + 16}
                        textAnchor="middle"
                        fill={isLight ? '#1e293b' : '#e2e8f0'}
                        fontSize={10}
                        fontWeight="bold"
                      >
                        {bucket.label}
                      </text>
                      <text
                        x={bw / 2}
                        y={innerHeight + 30}
                        textAnchor="middle"
                        fill={axisColor}
                        fontSize={9}
                      >
                        {bucket.rangeLabel}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>
        </div>

        {/* High-Risk Cluster Inspector Panel */}
        <div
          className={`lg:col-span-4 rounded-xl border p-3.5 flex flex-col justify-between ${
            isLight ? 'bg-slate-50/70 border-slate-200' : 'bg-[#090d16] border-[#1e2e4a]'
          }`}
        >
          <div className="space-y-2.5">
            <div className="flex items-center justify-between border-b pb-2 border-slate-700/25">
              <span className={`text-[11px] font-bold uppercase tracking-wider ${isLight ? 'text-slate-800' : 'text-slate-100'}`}>
                {inspectedBucket
                  ? `${inspectedBucket.label} (${inspectedBucket.rangeLabel})`
                  : 'Cluster Breakdown'}
              </span>
              {selectedBucketId && (
                <button
                  type="button"
                  onClick={() => setSelectedBucketId(null)}
                  className="text-[10px] text-blue-500 hover:underline cursor-pointer"
                >
                  Clear selection
                </button>
              )}
            </div>

            {inspectedBucket ? (
              inspectedBucket.members.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">
                  No active users currently fall into the {inspectedBucket.label} ({inspectedBucket.rangeLabel}) tier.
                </p>
              ) : (
                <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                  {inspectedBucket.members.map((m) => (
                    <div
                      key={m.username}
                      className={`px-2.5 py-2 rounded-lg border flex items-center justify-between text-xs font-mono ${
                        isLight ? 'bg-white border-slate-200 text-slate-900' : 'bg-slate-900/90 border-slate-800 text-slate-100'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-bold truncate">{m.username}</div>
                        <div className="text-[10px] text-slate-500">
                          {m.role} · Base {m.baseRisk}%
                        </div>
                      </div>
                      <span
                        className="font-bold tabular-nums shrink-0 ml-2"
                        style={{ color: inspectedBucket.color }}
                      >
                        {m.riskScore}%
                      </span>
                    </div>
                  ))}
                </div>
              )
            ) : (
              <p className="text-xs text-emerald-500 font-semibold py-4">
                All {activeUsers.length} active users are currently below the elevated 50% risk cluster threshold.
              </p>
            )}
          </div>

          <div className="grid grid-cols-2 gap-1.5 pt-3 mt-3 border-t border-slate-700/25 text-[10px] font-mono tabular-nums">
            {buckets.map((b) => (
              <button
                key={b.id}
                type="button"
                onClick={() => setSelectedBucketId((prev) => (prev === b.id ? null : b.id))}
                className={`px-2 py-1 rounded border flex items-center justify-between cursor-pointer transition-colors ${
                  selectedBucketId === b.id
                    ? isLight
                      ? 'bg-white border-slate-900 text-slate-900 font-bold'
                      : 'bg-slate-800 border-white text-white font-bold'
                    : isLight
                    ? 'bg-white border-slate-200 text-slate-700'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300'
                }`}
              >
                <span className="flex items-center gap-1.5 truncate">
                  <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: b.color }} />
                  <span className="truncate">{b.label}</span>
                </span>
                <span className="font-bold ml-1">{b.count}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
