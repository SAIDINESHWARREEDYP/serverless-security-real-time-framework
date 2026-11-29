import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Shield,
  Bot,
  BarChart3,
  Users,
  Cpu,
  FileText,
  Code,
  UserCheck,
  LayoutGrid,
  X,
  Zap,
  Cloud,
  Database,
  Lock,
  ChevronRight,
  LogOut,
  AlertTriangle,
  FileDown,
  Search,
  Clock,
  Timer,
  KeyRound,
  ShieldCheck,
  Layers,
  Sliders,
  LifeBuoy
} from 'lucide-react';
import { FeatureTabId } from './Header.tsx';
import { AuthSession } from '../types.ts';
import { useTheme } from '../context/ThemeContext.tsx';
import { SECTIONS_CONFIG, SectionMeta } from '../utils/sectionThemes.ts';

// Helper to decode JWT exp claim
const decodeJwtExp = (token?: string): number | null => {
  if (!token) return null;
  try {
    const parts = token.split('.');
    if (parts.length >= 2) {
      const payload = JSON.parse(atob(parts[1]));
      if (typeof payload.exp === 'number') {
        return payload.exp * 1000;
      }
    }
  } catch {
    // ignore
  }
  return null;
};

interface SidebarNavigationProps {
  isOpen: boolean;
  onClose: () => void;
  activeTab: FeatureTabId;
  onSelectTab: (tab: FeatureTabId) => void;
  currentSession: AuthSession | null;
  logsCount?: number;
  usersCount?: number;
  blockedCount?: number;
  pendingApprovalCount?: number;
  onOpenCloudGuide: () => void;
  onOpenDbModal: () => void;
  onOpenAuthModal: () => void;
  onOpenRecoveryCodesMenu?: () => void;
  onOpenSecurityReport?: () => void;
  onOpenRbacModal?: () => void;
  onLogout?: () => void;
  onRunCredentialStuffing?: () => void;
  onRunLateralMovementDrill?: () => void;
  onToggleEmergencyLockdown?: () => void;
  isEmergencyLockdownActive?: boolean;
}

export const SidebarNavigation: React.FC<SidebarNavigationProps> = ({
  isOpen,
  onClose,
  activeTab,
  onSelectTab,
  currentSession,
  logsCount = 0,
  usersCount = 0,
  blockedCount = 0,
  pendingApprovalCount = 0,
  onOpenCloudGuide,
  onOpenDbModal,
  onOpenAuthModal,
  onOpenRecoveryCodesMenu,
  onOpenSecurityReport,
  onOpenRbacModal,
  onLogout,
  onRunCredentialStuffing,
  onRunLateralMovementDrill,
  onToggleEmergencyLockdown,
  isEmergencyLockdownActive = false
}) => {
  const { isLight } = useTheme();
  const [filterQuery, setFilterQuery] = useState('');
  const currentRole = currentSession?.user.role || 'Guest';

  // JWT Session countdown tracking
  const [remainingSeconds, setRemainingSeconds] = useState<number>(() => {
    if (!currentSession) return 0;
    const jwtExp = decodeJwtExp(currentSession.token);
    const totalDurationMs = (currentSession.expiresInSeconds || 3600) * 1000;
    const loginMs = currentSession.loginTime ? new Date(currentSession.loginTime).getTime() : Date.now();
    const expiryMs = jwtExp || (loginMs + totalDurationMs);
    return Math.max(0, Math.floor((expiryMs - Date.now()) / 1000));
  });

  useEffect(() => {
    if (!currentSession) return;
    const update = () => {
      const jwtExp = decodeJwtExp(currentSession.token);
      const totalDurationMs = (currentSession.expiresInSeconds || 3600) * 1000;
      const loginMs = currentSession.loginTime ? new Date(currentSession.loginTime).getTime() : Date.now();
      const expiryMs = jwtExp || (loginMs + totalDurationMs);
      const diff = Math.max(0, Math.floor((expiryMs - Date.now()) / 1000));
      setRemainingSeconds(diff);
    };

    update();
    const interval = setInterval(update, 1000);
    return () => clearInterval(interval);
  }, [currentSession]);

  const totalSessionSeconds = currentSession?.expiresInSeconds || 3600;
  const isExpiringSoon = remainingSeconds > 0 && remainingSeconds <= 300; // <= 5 minutes
  const isSessionExpired = remainingSeconds <= 0;

  const formatCountdown = (totalSec: number) => {
    const hours = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    if (hours > 0) {
      return `${hours}h ${mins.toString().padStart(2, '0')}m ${secs.toString().padStart(2, '0')}s`;
    }
    return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  };

  // Navigation items grouped by 4 disciplined sections with dedicated section colors
  const navSections = [
    {
      meta: SECTIONS_CONFIG.operations,
      items: [
        {
          id: 'admin' as FeatureTabId,
          label: 'SecOps Command Center',
          subtitle: 'System health, emergency controls & access clearances',
          icon: ShieldAlert,
          badge: 'Executive',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'functions' as FeatureTabId,
          label: 'Function Inventory & Invocations',
          subtitle: 'Serverless catalog, runtimes & 15-step verification explorer',
          icon: Layers,
          badge: '15-Step',
          tier: 'Tier 2+ Dev',
          allowedRoles: ['Admin', 'Developer', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'incidents' as FeatureTabId,
          label: 'Incident Response & Containment',
          subtitle: 'Triage critical alerts, assign containment & log mitigation',
          icon: AlertTriangle,
          badge: 'Live Triage',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Security Administrator', 'Super Administrator', 'Security Analyst']
        },
        {
          id: 'interceptor' as FeatureTabId,
          label: 'Runtime Interceptor',
          subtitle: 'Live traffic simulation & packet policy verification',
          icon: Shield,
          badge: 'Live Sim',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'ai-threats' as FeatureTabId,
          label: 'AI Threat Sentinel',
          subtitle: 'Autonomous anomaly detection & Markov drift neural analysis',
          icon: Bot,
          badge: 'Autonomous',
          tier: 'Tier 2+ Dev',
          allowedRoles: ['Admin', 'Developer', 'Super Administrator', 'Security Administrator', 'Security Analyst']
        }
      ]
    },
    {
      meta: SECTIONS_CONFIG.telemetry,
      items: [
        {
          id: 'health' as FeatureTabId,
          label: 'Threat Intelligence',
          subtitle: 'Multi-vector threat distribution & Markov metrics',
          icon: BarChart3,
          badge: blockedCount > 0 ? `${blockedCount} Blocked` : 'Nominal',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator', 'Security Analyst']
        },
        {
          id: 'audit' as FeatureTabId,
          label: 'Compliance Audit Ledger',
          subtitle: 'Immutable real-time zero-trust event stream',
          icon: FileText,
          badge: `${logsCount} Events`,
          tier: 'Public / All',
          allowedRoles: ['Admin', 'Developer', 'Guest', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Viewer']
        },
        {
          id: 'docs' as FeatureTabId,
          label: 'Help & Technical Documentation',
          subtitle: 'Theory, risk formula, 15-step pipeline & viva defense Q&A',
          icon: FileText,
          badge: 'Engineering',
          tier: 'Public / All',
          allowedRoles: ['Admin', 'Developer', 'Guest', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Viewer']
        }
      ]
    },
    {
      meta: SECTIONS_CONFIG.policies,
      items: [
        {
          id: 'iam' as FeatureTabId,
          label: 'Identity & Governance',
          subtitle: 'Principals roster, role assignments & dynamic IAM onboarding',
          icon: Users,
          badge: `${usersCount} Principals`,
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'architecture' as FeatureTabId,
          label: 'Policy Architecture & Blueprint',
          subtitle: 'Markov transition state machine & D1 SQL schema rules (SecOps Admin Only)',
          icon: Cpu,
          badge: 'Admin Only',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'settings' as FeatureTabId,
          label: 'Policy Engine Settings',
          subtitle: 'Risk cutoffs, sequence penalties & fail-closed guarantee',
          icon: Sliders,
          badge: 'Policy',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        }
      ]
    },
    {
      meta: SECTIONS_CONFIG.workbenches,
      items: [
        {
          id: 'api-testing' as FeatureTabId,
          label: 'API Testing Console & Fuzzer',
          subtitle: 'Interactive live payload probe with security header inspection',
          icon: Code,
          badge: 'Live Probe',
          tier: 'Tier 2+ Dev',
          allowedRoles: ['Developer', 'Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'developer' as FeatureTabId,
          label: 'Developer Console',
          subtitle: 'Cloud & edge mesh function testbed & payload sandbox',
          icon: Code,
          badge: 'Tier 2 Mesh',
          tier: 'Tier 2+ Dev',
          allowedRoles: ['Developer', 'Admin', 'Super Administrator', 'Security Administrator']
        },
        {
          id: 'guest' as FeatureTabId,
          label: 'Access Gateway',
          subtitle: 'Public read-only portal & guest sandbox experience',
          icon: UserCheck,
          badge: 'Public Tier 1',
          tier: 'Public / All',
          allowedRoles: ['Guest', 'Admin', 'Developer', 'Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Viewer']
        },
        {
          id: 'overview' as FeatureTabId,
          label: 'Consolidated Matrix',
          subtitle: 'Executive synthesis & enterprise telemetry overview',
          icon: LayoutGrid,
          badge: 'Synthesis',
          tier: 'Tier 3 Admin',
          allowedRoles: ['Admin', 'Super Administrator', 'Security Administrator']
        }
      ]
    }
  ];

  if (!isOpen || !currentSession) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden flex">
      {/* Backdrop with glossy blur */}
      <div
        className="fixed inset-0 bg-slate-950/75 backdrop-blur-md transition-opacity duration-300 ease-out animate-fade-in"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Glossy Slide-out Sidebar Panel */}
      <div
        className={`relative w-full max-w-md sm:max-w-lg glossy-sidebar h-full flex flex-col z-10 transition-transform duration-300 ease-out shadow-2xl border-r ${
          isLight
            ? 'bg-white/95 border-slate-200 text-slate-800'
            : 'bg-[#080d1a]/95 border-slate-800/90 text-slate-100'
        }`}
        role="dialog"
        aria-modal="true"
        aria-label="Enterprise Navigation Menu"
      >
        {/* Drawer Header */}
        <div className={`p-5 border-b flex items-center justify-between ${
          isLight ? 'border-slate-200 bg-slate-50/70' : 'border-slate-800/80 bg-slate-900/40'
        }`}>
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-blue-500 inline-block"></span>
              <h2 className="text-base font-bold tracking-tight">Navigation &amp; Workspaces</h2>
            </div>
            <p className={`text-xs mt-0.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Disciplined 4-Section Enterprise Matrix
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            className={`p-2 rounded-xl border transition-all ${
              isLight
                ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-200'
                : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-800'
            }`}
            aria-label="Close navigation menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Current Active Identity Strip */}
        <div className={`px-5 py-3 border-b text-xs ${
          isLight ? 'bg-slate-100/70 border-slate-200' : 'bg-slate-900/70 border-slate-800/80'
        }`}>
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-7 h-7 rounded-lg bg-blue-600 text-white font-bold text-xs flex items-center justify-center shrink-0 shadow-xs">
                {currentSession?.user.username?.[0]?.toUpperCase() || 'U'}
              </div>
              <div className="min-w-0">
                <div className="text-xs font-bold truncate">
                  {currentSession?.user.username || 'Unauthenticated'}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono flex items-center gap-1.5">
                  <span>Role:</span>
                  <span className="font-semibold text-slate-700 dark:text-slate-300">
                    {currentRole}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                data-testid="sidebar-recovery-codes-btn"
                onClick={() => {
                  onClose();
                  if (onOpenRecoveryCodesMenu) onOpenRecoveryCodesMenu();
                  else onOpenAuthModal();
                }}
                className={`text-[11px] font-mono font-semibold px-2.5 py-1.5 rounded-xl border transition-all flex items-center gap-1.5 cursor-pointer ${
                  isLight
                    ? 'bg-amber-50 hover:bg-amber-100 text-amber-800 border-amber-300 shadow-xs'
                    : 'bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border-amber-500/40'
                }`}
                title="View recovery codes status, 24-hour expiration, refresh 7 codes & notify admin"
              >
                <LifeBuoy className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>Recovery Codes (7 · 24h)</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenAuthModal();
                }}
                className={`text-xs font-mono font-medium px-3 py-1.5 rounded-xl border transition-all shrink-0 cursor-pointer ${
                  isLight
                    ? 'bg-white hover:bg-slate-100 text-slate-800 border-slate-300 shadow-xs'
                    : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-700 hover:border-slate-500'
                }`}
              >
                Switch Role
              </button>
            </div>
          </div>

          {/* Real-time JWT Session Countdown Timer & Visual Expiration Alerts */}
          <div className={`mt-2.5 pt-2 border-t flex flex-col gap-1.5 ${
            isLight ? 'border-slate-200/80' : 'border-slate-800/60'
          }`}>
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className={`flex items-center gap-1.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                <Clock className={`w-3.5 h-3.5 ${
                  isSessionExpired
                    ? 'text-rose-500'
                    : isExpiringSoon
                    ? 'text-amber-500'
                    : 'text-blue-500'
                }`} />
                <span>JWT Session:</span>
              </span>
              <div className="flex items-center gap-2 tabular-nums">
                <span className={`font-bold px-2 py-0.5 rounded text-[11px] ${
                  isSessionExpired
                    ? (isLight ? 'bg-rose-100 text-rose-800 border border-rose-300' : 'bg-rose-500/20 text-rose-400 border border-rose-500/40')
                    : isExpiringSoon
                    ? (isLight ? 'bg-amber-100 text-amber-800 border border-amber-300' : 'bg-amber-500/20 text-amber-400 border border-amber-500/40')
                    : isLight
                    ? 'bg-slate-200 text-slate-800'
                    : 'bg-slate-800 text-slate-200'
                }`}>
                  {isSessionExpired ? 'EXPIRED' : formatCountdown(remainingSeconds)}
                </span>
                <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                  isSessionExpired
                    ? (isLight ? 'bg-rose-100 text-rose-800' : 'bg-rose-950 text-rose-300')
                    : isExpiringSoon
                    ? (isLight ? 'bg-amber-100 text-amber-800' : 'bg-amber-950 text-amber-300')
                    : (isLight ? 'bg-emerald-100 text-emerald-700' : 'bg-emerald-500/10 text-emerald-400')
                }`}>
                  {isSessionExpired ? '0%' : `${Math.round((remainingSeconds / totalSessionSeconds) * 100)}%`}
                </span>
              </div>
            </div>

            {/* Visual Alert Banner for Session Expiring Within 5 Minutes */}
            {isExpiringSoon && (
              <div className={`p-2 rounded-xl border flex items-start gap-2 text-[11px] ${
                isLight
                  ? 'bg-amber-50 border-amber-300 text-amber-900'
                  : 'bg-amber-500/15 border-amber-500/50 text-amber-200'
              }`}>
                <AlertTriangle className={`w-4 h-4 shrink-0 mt-0.5 ${isLight ? 'text-amber-700' : 'text-amber-400'}`} />
                <div className="leading-tight">
                  <div className={`font-bold ${isLight ? 'text-amber-900' : 'text-amber-400'}`}>Session Expiring Soon</div>
                  <div className={`text-[10px] mt-0.5 tabular-nums ${isLight ? 'text-amber-800' : 'text-amber-200/90'}`}>
                    Less than 5 minutes remaining ({formatCountdown(remainingSeconds)}). Re-authenticate to avoid automatic termination.
                  </div>
                </div>
              </div>
            )}

            {/* Visual Alert Banner for Expired Session */}
            {isSessionExpired && (
              <div className={`p-2 rounded-xl border flex items-start gap-2 text-[11px] ${
                isLight
                  ? 'bg-rose-50 border-rose-300 text-rose-900'
                  : 'bg-rose-500/20 border-rose-500/60 text-rose-300'
              }`}>
                <AlertTriangle className={`w-4 h-4 shrink-0 mt-0.5 ${isLight ? 'text-rose-700' : 'text-rose-400'}`} />
                <div className="leading-tight">
                  <div className={`font-bold ${isLight ? 'text-rose-900' : 'text-rose-400'}`}>Session Terminated</div>
                  <div className={`text-[10px] mt-0.5 ${isLight ? 'text-rose-800' : 'text-rose-200/90'}`}>
                    Cryptographic JWT token expired. Please sign in again.
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Quick Filter Search */}
        <div className="px-5 pt-4 pb-2">
          <div className={`flex items-center gap-2.5 px-3 py-2 rounded-xl border text-xs font-mono transition-all ${
            isLight
              ? 'bg-slate-100 border-slate-200 text-slate-800 focus-within:border-blue-500'
              : 'bg-slate-900/80 border-slate-800 text-slate-200 focus-within:border-blue-500/70'
          }`}>
            <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <input
              type="text"
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              placeholder="Filter workspace by name or role..."
              className="w-full bg-transparent border-none outline-none text-xs placeholder:text-slate-500"
            />
            {filterQuery && (
              <button
                type="button"
                onClick={() => setFilterQuery('')}
                className={`text-xs px-1 ${isLight ? 'text-slate-500 hover:text-slate-900' : 'text-slate-400 hover:text-white'}`}
              >
                ✕
              </button>
            )}
          </div>
        </div>

        {/* Scrollable Navigation Menu Sections with Section-Wise Color Identification */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-7 scrollbar-thin">
          {navSections.map(({ meta, items }) => {
            // Filter by search query if any
            const matchingItems = items.filter(item =>
              !filterQuery.trim() ||
              item.label.toLowerCase().includes(filterQuery.toLowerCase()) ||
              item.subtitle.toLowerCase().includes(filterQuery.toLowerCase()) ||
              item.tier.toLowerCase().includes(filterQuery.toLowerCase())
            );

            if (matchingItems.length === 0) return null;

            return (
              <div key={meta.id} className="space-y-3">
                {/* Clean Category Header with Dedicated Section Color Badge */}
                <div className={`flex items-center justify-between border-b pb-2 ${isLight ? 'border-slate-200' : 'border-slate-800/40'}`}>
                  <div className="flex items-center gap-2">
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold border ${
                      isLight ? meta.tagBadgeLight : meta.tagBadgeDark
                    }`}>
                      {meta.sectionNumber}
                    </span>
                    <span className={`text-xs font-mono uppercase tracking-wider font-bold ${isLight ? 'text-slate-700' : 'text-slate-300'}`}>
                      {meta.title}
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                    {matchingItems.length} {matchingItems.length === 1 ? 'view' : 'views'}
                  </span>
                </div>

                {/* Menu Items with Consistent Section-Wise Styling */}
                <div className="space-y-3">
                  {matchingItems.map((item) => {
                    const Icon = item.icon;
                    const isActive = activeTab === item.id;
                    const isPermitted = item.allowedRoles.includes(currentRole);

                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          onSelectTab(item.id);
                          onClose();
                        }}
                        className={`w-full group flex items-center justify-between p-3.5 sm:p-4 rounded-2xl transition-all duration-200 border text-left cursor-pointer ${
                          isActive
                            ? isLight
                              ? meta.activeItemLight
                              : meta.activeItemDark
                            : isLight
                            ? 'bg-white hover:bg-slate-50 text-slate-800 border-slate-200 hover:border-slate-300 shadow-xs hover:shadow-sm'
                            : 'bg-slate-900/40 hover:bg-slate-800/80 text-slate-200 border-slate-800/80 hover:border-slate-700 shadow-xs hover:shadow-sm'
                        }`}
                      >
                        <div className="flex items-center gap-3.5 min-w-0">
                          {/* Section-Themed Icon Container */}
                          <div className={`p-2.5 rounded-xl transition-transform group-hover:scale-105 shrink-0 border ${
                            isActive
                              ? 'bg-white/20 text-white border-white/30 shadow-xs'
                              : isLight
                              ? meta.iconBoxLight
                              : meta.iconBoxDark
                          }`}>
                            <Icon className="w-5 h-5" />
                          </div>

                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="text-sm font-bold tracking-tight truncate">
                                {item.label}
                              </span>
                              {isActive && (
                                <span className="w-2 h-2 rounded-full bg-white shrink-0"></span>
                              )}
                            </div>
                            <p className={`text-xs mt-0.5 line-clamp-1 ${
                              isActive
                                ? 'text-white/80 font-medium'
                                : 'text-slate-500 dark:text-slate-400'
                            }`}>
                              {item.subtitle}
                            </p>
                          </div>
                        </div>

                        {/* Right Section-Themed Badges */}
                        <div className="flex items-center gap-2.5 shrink-0 ml-3">
                          <div className="flex flex-col items-end gap-1">
                            <span className={`text-[10px] font-mono px-2.5 py-0.5 rounded-md border font-semibold ${
                              isActive
                                ? 'bg-white/20 text-white border-white/30'
                                : isLight
                                ? meta.tagBadgeLight
                                : meta.tagBadgeDark
                            }`}>
                              {item.badge}
                            </span>
                            {!isPermitted && (
                              <span className="text-[9px] font-mono text-slate-400 flex items-center gap-1">
                                <Lock className="w-2.5 h-2.5" />
                                {item.tier}
                              </span>
                            )}
                          </div>
                          <ChevronRight className={`w-4 h-4 transition-transform group-hover:translate-x-1 ${
                            isActive ? 'text-white' : 'text-slate-500 opacity-60 group-hover:opacity-100'
                          }`} />
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}

          {/* Incident Simulation Drills (Admin Only) */}
          {currentRole === 'Admin' && (
            <div className={`space-y-3 pt-3 border-t ${isLight ? 'border-slate-200' : 'border-slate-800/80'}`}>
              <div className={`text-xs font-mono uppercase tracking-wider font-bold flex items-center gap-2 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                <Zap className="w-4 h-4 text-blue-500" />
                <span>Incident Simulation Drills</span>
              </div>

              <div className="grid grid-cols-1 gap-2.5">
                {onRunCredentialStuffing && (
                  <button
                    type="button"
                    onClick={() => {
                      onRunCredentialStuffing();
                      onClose();
                    }}
                    className={`flex items-center justify-between p-3 rounded-xl border text-xs font-medium transition-all ${
                      isLight
                        ? 'bg-slate-50 hover:bg-slate-100 text-slate-800 border-slate-200'
                        : 'bg-slate-900/60 hover:bg-slate-800 text-slate-200 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <AlertTriangle className="w-4 h-4 text-amber-500" />
                      <span className="font-semibold">Credential Spray Attack Wave</span>
                    </div>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      isLight
                        ? 'bg-white text-slate-700 border-slate-300'
                        : 'bg-slate-800 text-slate-300 border-slate-700'
                    }`}>
                      Trigger
                    </span>
                  </button>
                )}

                {onRunLateralMovementDrill && (
                  <button
                    type="button"
                    onClick={() => {
                      onRunLateralMovementDrill();
                      onClose();
                    }}
                    className={`flex items-center justify-between p-3 rounded-xl border text-xs font-medium transition-all ${
                      isLight
                        ? 'bg-slate-50 hover:bg-slate-100 text-slate-800 border-slate-200'
                        : 'bg-slate-900/60 hover:bg-slate-800 text-slate-200 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <Cpu className="w-4 h-4 text-indigo-500" />
                      <span className="font-semibold">Lateral Markov Drift Drill</span>
                    </div>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      isLight
                        ? 'bg-white text-slate-700 border-slate-300'
                        : 'bg-slate-800 text-slate-300 border-slate-700'
                    }`}>
                      Trigger
                    </span>
                  </button>
                )}

                {onToggleEmergencyLockdown && (
                  <button
                    type="button"
                    onClick={() => {
                      onToggleEmergencyLockdown();
                      onClose();
                    }}
                    className={`flex items-center justify-between p-3 rounded-xl border text-xs font-bold transition-all ${
                      isEmergencyLockdownActive
                        ? 'bg-rose-600 hover:bg-rose-500 text-white border-rose-400 shadow-md shadow-rose-600/30'
                        : isLight
                        ? 'bg-rose-50 hover:bg-rose-100 text-rose-800 border-rose-200'
                        : 'bg-rose-950/20 hover:bg-rose-900/40 text-rose-300 border-rose-900/40'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <ShieldAlert className="w-4 h-4 text-rose-500" />
                      <span>{isEmergencyLockdownActive ? 'Emergency Lockdown ACTIVE' : 'Engage Perimeter Lockdown'}</span>
                    </div>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      isEmergencyLockdownActive
                        ? 'bg-white/20 text-white border-white/30'
                        : isLight
                        ? 'bg-rose-100 text-rose-700 border-rose-300'
                        : 'bg-rose-500/20 text-rose-400 border-rose-500/30'
                    }`}>
                      {isEmergencyLockdownActive ? 'ENGAGED' : '25% Limit'}
                    </span>
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Architecture Specifications & Compliance Downloads */}
          <div className={`space-y-3 pt-3 border-t ${isLight ? 'border-slate-200' : 'border-slate-800/80'}`}>
            <div className={`text-xs font-mono uppercase tracking-wider font-bold ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Engineering Blueprints &amp; Export
            </div>

            {/* Admin-Only Cloud Blueprint & Schema Inspection Access */}
            {currentRole === 'Admin' && (
              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenCloudGuide();
                  }}
                  className={`p-3 rounded-xl border text-xs font-mono flex items-center gap-2 transition-all ${
                    isLight
                      ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-200 shadow-xs'
                      : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <Cloud className="w-4 h-4 text-blue-400" />
                  <span className="truncate">Cloud Blueprint</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenDbModal();
                  }}
                  className={`p-3 rounded-xl border text-xs font-mono flex items-center gap-2 transition-all ${
                    isLight
                      ? 'bg-white hover:bg-slate-100 text-slate-700 border-slate-200 shadow-xs'
                      : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <Database className="w-4 h-4 text-slate-400" />
                  <span className="truncate">Schema Matrix</span>
                </button>

                {onOpenRbacModal && (
                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      onOpenRbacModal();
                    }}
                    className={`col-span-2 p-3 rounded-xl border text-xs font-mono flex items-center justify-between transition-all ${
                      isLight
                        ? 'bg-purple-50 hover:bg-purple-100 text-purple-800 border-purple-200 shadow-xs'
                        : 'bg-purple-950/20 hover:bg-purple-900/40 text-purple-300 border-purple-800/40'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-purple-400" />
                      <span className="font-semibold">RBAC Governance &amp; Permissions Matrix</span>
                    </div>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      isLight
                        ? 'bg-purple-100 text-purple-800 border-purple-300'
                        : 'bg-purple-500/20 text-purple-300 border-purple-500/30'
                    }`}>
                      6×21 Matrix
                    </span>
                  </button>
                )}
              </div>
            )}

            {onOpenSecurityReport && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenSecurityReport();
                }}
                className={`w-full p-3 rounded-xl border text-xs font-mono flex items-center justify-between transition-all ${
                  isLight
                    ? 'bg-slate-50 hover:bg-slate-100 text-slate-800 border-slate-200 shadow-xs'
                    : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-800'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <FileDown className="w-4 h-4 text-emerald-400" />
                  <span className="font-medium">Download Compliance Audit Report</span>
                </div>
                <span className="text-[10px] font-mono text-slate-400 font-bold">PDF / JSON</span>
              </button>
            )}
          </div>
        </div>

        {/* Sidebar Footer with Session Sign Out */}
        {currentSession && onLogout && (
          <div className={`p-4 sm:p-5 border-t ${
            isLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800/90 bg-[#060a14]'
          }`}>
            <button
              type="button"
              onClick={() => {
                onClose();
                onLogout();
              }}
              className={`w-full py-3 px-4 rounded-xl text-xs font-mono font-semibold transition-all border flex items-center justify-center gap-2.5 ${
                isLight
                  ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-200 shadow-xs'
                  : 'bg-rose-950/30 hover:bg-rose-900/50 text-rose-300 border-rose-800/50'
              }`}
            >
              <LogOut className="w-4 h-4" />
              <span>Terminate Session (Sign Out)</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
