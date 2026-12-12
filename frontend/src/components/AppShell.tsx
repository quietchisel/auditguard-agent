import {
  BarChart3,
  ClipboardCheck,
  FlaskConical,
  KeyRound,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Shield,
  UserCircle2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet } from "react-router";
import { type BffConnectionState, useClaims } from "../api/queries.ts";
import {
  DEMO_PERSONAS,
  type DemoPersonaId,
  useWorkbench,
} from "../context/WorkbenchContext.tsx";
import { cn } from "../lib/cn.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";
import { PolicyDrawer } from "./PolicyDrawer.tsx";

const NAV_ITEMS = [
  {
    to: "/playground",
    label: "实时审单沙盒",
    shortLabel: "沙盒",
    icon: FlaskConical,
  },
  {
    to: "/reviews",
    label: "分屏复核工作台",
    shortLabel: "复核",
    icon: ClipboardCheck,
  },
  {
    to: "/evals",
    label: "批量与回测大盘",
    shortLabel: "回测",
    icon: BarChart3,
  },
  {
    to: "/audit-trail",
    label: "审计黑匣子",
    shortLabel: "日志",
    icon: ScrollText,
  },
] as const;

const CONNECTION_META: Record<
  BffConnectionState,
  { label: string; dotClass: string; textClass: string }
> = {
  connected: {
    label: "正常",
    dotClass: "bg-emerald-500",
    textClass: "text-emerald-700",
  },
  reconnecting: {
    label: "重连中",
    dotClass: "bg-amber-500",
    textClass: "text-amber-700",
  },
  offline: {
    label: "离线",
    dotClass: "bg-red-500",
    textClass: "text-red-700",
  },
};

const DESKTOP_SIDEBAR_BREAKPOINT_PX = 1024;

function isCompactViewport(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  return window.innerWidth < DESKTOP_SIDEBAR_BREAKPOINT_PX;
}

export function AppShell() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() =>
    isCompactViewport(),
  );
  const prevCompactRef = useRef<boolean>(isCompactViewport());

  useEffect(() => {
    const handleResize = (): void => {
      const nextCompact = isCompactViewport();
      if (nextCompact !== prevCompactRef.current) {
        prevCompactRef.current = nextCompact;
        setSidebarCollapsed(nextCompact);
      }
    };
    window.addEventListener("resize", handleResize);
    return () => {
      window.removeEventListener("resize", handleResize);
    };
  }, []);
  const {
    client,
    personaId,
    setPersonaId,
    viewMode,
    setViewMode,
    activeClauseRef,
    closeClause,
    connectionState,
    systemStatus,
  } = useWorkbench();

  const connMeta = CONNECTION_META[connectionState];
  const pendingClaimsQuery = useClaims(
    { effective_status: "NEEDS_HUMAN_REVIEW", page: 1, page_size: 1 },
    client,
  );
  const pendingReviewCount = pendingClaimsQuery.data?.pending_review_count;
  const liveAvailable = systemStatus?.live_mode_available === true;
  const liveKeyStatusLabel = !systemStatus
    ? "待同步"
    : liveAvailable
      ? "已就绪"
      : "未配置";
  const activeMode = systemStatus?.default_mode ?? "mock";
  const policyVersion = systemStatus?.policy_version;
  const clauseCount = systemStatus?.valid_clause_count;

  return (
    <div className="flex h-screen w-full overflow-hidden bg-[#F8FAFC] text-[#0F172A]">
      {/* Left Collapsible Navigation Sidebar */}
      <aside
        aria-label="主导航"
        className={cn(
          "flex h-full shrink-0 flex-col border-r border-slate-200 bg-white transition-[width] duration-150",
          sidebarCollapsed ? "w-[60px]" : "w-[220px]",
        )}
      >
        <div className="flex h-12 items-center justify-between border-b border-slate-200 px-3">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[#1E3A8A] text-white">
              <Shield
                className="h-4 w-4"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            </div>
            {!sidebarCollapsed ? (
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold tracking-tight text-slate-900">
                  AuditGuard
                </div>
                <div className="font-mono-ag truncate text-[10px] text-slate-500">
                  Workbench{" "}
                  {systemStatus?.version
                    ? sanitizeDisplay(systemStatus.version)
                    : "v0.2"}
                </div>
              </div>
            ) : null}
          </div>
          <button
            type="button"
            onClick={() => setSidebarCollapsed((prev) => !prev)}
            aria-label={sidebarCollapsed ? "展开导航栏" : "折叠导航栏"}
            title={sidebarCollapsed ? "展开导航栏" : "折叠导航栏"}
            className="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded border border-slate-200 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
            ) : (
              <PanelLeftClose className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-2">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                title={item.label}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium transition-colors",
                    sidebarCollapsed && "justify-center px-0",
                    isActive
                      ? "border border-blue-200 bg-blue-50 text-[#1E3A8A]"
                      : "border border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900",
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" strokeWidth={1.75} />
                {!sidebarCollapsed ? (
                  <span className="flex min-w-0 flex-1 items-center justify-between gap-1.5">
                    <span className="truncate">{item.label}</span>
                    {item.to === "/reviews" &&
                    pendingReviewCount !== undefined ? (
                      <span
                        data-testid="sidebar-pending-review-count"
                        className={cn(
                          "font-mono-ag shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
                          pendingReviewCount > 0
                            ? "border border-amber-300 bg-amber-100 text-amber-900"
                            : "border border-slate-200 bg-slate-100 text-slate-600",
                        )}
                      >
                        {pendingReviewCount}
                      </span>
                    ) : null}
                  </span>
                ) : null}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom BFF & Live Key Status */}
        <div className="border-t border-slate-200 bg-[#F8FAFC] p-2.5 text-xs">
          {sidebarCollapsed ? (
            <div className="flex flex-col items-center gap-2">
              <span
                title={`BFF API: ${connMeta.label}`}
                className={cn("h-2.5 w-2.5 rounded-full", connMeta.dotClass)}
              />
              <KeyRound
                className={cn(
                  "h-3.5 w-3.5",
                  liveAvailable ? "text-emerald-600" : "text-slate-400",
                )}
                strokeWidth={1.75}
                aria-label={`Live Key ${liveKeyStatusLabel}`}
              />
            </div>
          ) : (
            <div className="space-y-1.5">
              <div className="text-[11px] font-medium text-slate-500">
                系统连接状态
              </div>
              <div
                data-testid="bff-connection-status"
                data-connection-state={connectionState}
                className="flex items-center justify-between"
              >
                <span className="text-slate-600">BFF API</span>
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5 font-medium",
                    connMeta.textClass,
                  )}
                >
                  <span
                    className={cn("h-2 w-2 rounded-full", connMeta.dotClass)}
                  />
                  <span>{connMeta.label}</span>
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Live Key</span>
                <span
                  data-testid="sidebar-live-key-status"
                  className={cn(
                    "font-medium",
                    systemStatus && liveAvailable
                      ? "text-emerald-700"
                      : "text-slate-500",
                  )}
                >
                  {liveKeyStatusLabel}
                </span>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Right Main Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Global Context Bar */}
        <header className="flex min-h-12 shrink-0 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-slate-200 bg-white px-4 py-1.5">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <div className="flex items-center gap-2 rounded-md border border-slate-200 bg-[#F8FAFC] px-2.5 py-1 text-xs whitespace-nowrap">
              <span className="hidden xl:inline text-slate-500">制度版本</span>
              <span
                data-testid="topbar-policy-version"
                className="font-mono-ag font-semibold text-slate-900"
              >
                {policyVersion ? sanitizeDisplay(policyVersion) : "待同步"}
              </span>
              <span className="text-slate-300">|</span>
              <span
                data-testid="topbar-clause-count"
                className="tabular-nums text-slate-600"
              >
                {clauseCount !== undefined ? `${clauseCount} 条款` : "— 条款"}
              </span>
            </div>

            {/* Read-only Mock / Live Mode Indicator */}
            <div
              role="status"
              aria-label="运行模式状态（只读）"
              data-testid="topbar-mode-indicator"
              className="inline-flex shrink-0 items-center rounded-md border border-slate-200 bg-[#F1F5F9] p-0.5 text-xs whitespace-nowrap select-none"
            >
              <span
                data-testid="topbar-mode-mock"
                data-active={String(activeMode === "mock")}
                title="只读模式状态：当前默认离线确定性仿真引擎"
                className={cn(
                  "rounded px-2 py-0.5 font-medium whitespace-nowrap",
                  activeMode === "mock"
                    ? "bg-white text-[#1E3A8A] shadow-2xs"
                    : "text-slate-500",
                )}
              >
                MOCK 离线
              </span>
              <span
                data-testid="topbar-mode-live"
                data-active={String(activeMode === "live")}
                data-available={String(liveAvailable)}
                aria-disabled={!liveAvailable}
                title={
                  liveAvailable
                    ? `只读模式状态：服务端已配置实时模型 ${sanitizeDisplay(systemStatus?.configured_live_model ?? "")}`
                    : "未检测到服务端 API Key，已启用零消耗确定性仿真引擎"
                }
                className={cn(
                  "rounded px-2 py-0.5 font-medium whitespace-nowrap",
                  !liveAvailable
                    ? "cursor-not-allowed text-slate-400"
                    : activeMode === "live"
                      ? "bg-white text-[#1E3A8A] shadow-2xs"
                      : "text-slate-600",
                )}
              >
                LIVE 实弹
              </span>
            </div>
          </div>

          {/* View Mode Toggle + Demo Identity Switcher + Permanent Unauthenticated Badge */}
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <fieldset
              aria-label="界面视图模式"
              data-testid="view-mode-toggle"
              className="m-0 inline-flex shrink-0 items-center rounded-md border border-slate-200 bg-[#F1F5F9] p-0.5 text-xs whitespace-nowrap"
            >
              <button
                type="button"
                data-testid="view-mode-business"
                aria-pressed={viewMode === "business"}
                onClick={() => setViewMode("business")}
                className={cn(
                  "cursor-pointer rounded px-2 py-0.5 font-medium whitespace-nowrap transition-colors",
                  viewMode === "business"
                    ? "bg-white text-[#1E3A8A] shadow-2xs"
                    : "text-slate-500 hover:text-slate-800",
                )}
              >
                业务视图
              </button>
              <button
                type="button"
                data-testid="view-mode-engineering"
                aria-pressed={viewMode === "engineering"}
                onClick={() => setViewMode("engineering")}
                className={cn(
                  "cursor-pointer rounded px-2 py-0.5 font-medium whitespace-nowrap transition-colors",
                  viewMode === "engineering"
                    ? "bg-white text-[#1E3A8A] shadow-2xs"
                    : "text-slate-500 hover:text-slate-800",
                )}
              >
                工程透视
              </button>
            </fieldset>

            <span
              data-testid="auth-mode-badge"
              className="rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800 whitespace-nowrap"
            >
              演示身份
              <span className="hidden xl:inline"> · 未接入认证</span>
            </span>
            <label className="inline-flex min-w-0 items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs text-slate-700">
              <UserCircle2
                className="h-3.5 w-3.5 shrink-0 text-slate-500"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span className="sr-only">当前演示审批人身份</span>
              <select
                aria-label="当前演示审批人身份"
                value={personaId}
                onChange={(e) => setPersonaId(e.target.value as DemoPersonaId)}
                className="font-mono-ag max-w-[200px] truncate bg-transparent text-xs font-medium text-slate-900 focus:outline-none sm:max-w-[260px]"
              >
                {DEMO_PERSONAS.map((persona) => (
                  <option key={persona.id} value={persona.id}>
                    {persona.label} ({persona.roleDescription})
                  </option>
                ))}
              </select>
            </label>
          </div>
        </header>

        {/* Main Scrollable Viewport */}
        <main className="flex min-h-0 flex-1 flex-col overflow-y-auto p-4">
          <Outlet />
        </main>
      </div>

      {/* Global Policy Clause Plain-Text Drawer */}
      <PolicyDrawer
        policyVersion={policyVersion}
        clauseRef={activeClauseRef}
        onClose={closeClause}
        client={client}
      />
    </div>
  );
}
