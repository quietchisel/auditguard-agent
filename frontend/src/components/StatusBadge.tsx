import {
  AlertTriangle,
  CheckCircle2,
  type LucideIcon,
  ShieldAlert,
  UserCheck,
  XOctagon,
} from "lucide-react";
import { cn } from "../lib/cn.ts";

export type AuditStatusKind =
  | "AUTO_PASS"
  | "NEEDS_HUMAN_REVIEW"
  | "SYSTEM_FALLBACK"
  | "OVERRIDDEN_APPROVED"
  | "OVERRIDDEN_REJECTED";

export interface StatusThemeEntry {
  label: string;
  shortLabel: string;
  icon: LucideIcon;
  containerClass: string;
  iconClass: string;
}

/**
 * Single source of truth for the 5-state semantic status badge theme.
 * Follows: light background + 1px matching border + high-contrast text + geometric icon.
 */
export const statusTheme: Record<AuditStatusKind, StatusThemeEntry> = {
  AUTO_PASS: {
    label: "自动放行 · AUTO_PASS",
    shortLabel: "AUTO_PASS",
    icon: CheckCircle2,
    containerClass: "bg-emerald-50 border-emerald-200 text-emerald-800",
    iconClass: "text-emerald-700",
  },
  NEEDS_HUMAN_REVIEW: {
    label: "待人工复核 · REVIEW",
    shortLabel: "REVIEW",
    icon: AlertTriangle,
    containerClass: "bg-amber-50 border-amber-200 text-amber-800",
    iconClass: "text-amber-700",
  },
  SYSTEM_FALLBACK: {
    label: "安全兜底降级 · FALLBACK",
    shortLabel: "FALLBACK",
    icon: ShieldAlert,
    containerClass: "bg-fuchsia-50 border-fuchsia-200 text-fuchsia-800",
    iconClass: "text-fuchsia-700",
  },
  OVERRIDDEN_APPROVED: {
    label: "人工特批放行 · APPROVED",
    shortLabel: "APPROVED",
    icon: UserCheck,
    containerClass: "bg-indigo-50 border-indigo-200 text-indigo-800",
    iconClass: "text-indigo-700",
  },
  OVERRIDDEN_REJECTED: {
    label: "人工确认退单 · REJECTED",
    shortLabel: "REJECTED",
    icon: XOctagon,
    containerClass: "bg-red-50 border-red-200 text-red-800",
    iconClass: "text-red-700",
  },
};

export interface StatusBadgeProps {
  status: AuditStatusKind;
  compact?: boolean;
  className?: string;
}

export function StatusBadge({
  status,
  compact = false,
  className,
}: StatusBadgeProps) {
  const theme = statusTheme[status];
  const Icon = theme.icon;

  return (
    <span
      data-status={status}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        theme.containerClass,
        className,
      )}
    >
      <Icon
        className={cn("h-3.5 w-3.5 shrink-0", theme.iconClass)}
        strokeWidth={1.75}
        aria-hidden="true"
      />
      <span>{compact ? theme.shortLabel : theme.label}</span>
    </span>
  );
}
