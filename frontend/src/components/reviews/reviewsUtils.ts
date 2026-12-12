import type {
  ClaimDetailResponse,
  ClaimSummaryItem,
  ClaimsQueryParams,
} from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";

export type EffectiveStatusFilterValue =
  | "NEEDS_HUMAN_REVIEW"
  | "OVERRIDDEN_APPROVED"
  | "OVERRIDDEN_REJECTED"
  | "AUTO_PASS"
  | "ALL";

export type RuleIdFilterValue = "RULE_0" | "RULE_A" | "RULE_B" | "RULE_C";

export interface ReviewsUrlState {
  effectiveStatus: EffectiveStatusFilterValue;
  ruleId: RuleIdFilterValue | "";
  hasFallback: "" | "true" | "false";
  q: string;
  page: number;
  claimId: string;
}

const VALID_EFFECTIVE_STATUSES = new Set<EffectiveStatusFilterValue>([
  "NEEDS_HUMAN_REVIEW",
  "OVERRIDDEN_APPROVED",
  "OVERRIDDEN_REJECTED",
  "AUTO_PASS",
  "ALL",
]);

const VALID_RULE_IDS = new Set<RuleIdFilterValue>([
  "RULE_0",
  "RULE_A",
  "RULE_B",
  "RULE_C",
]);

const POSITIVE_INT_RE = /^[1-9]\d*$/;
const PURE_DIGITS_RE = /^\d+$/;
const HAS_LETTER_RE = /\p{L}/u;

function hasControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export const DEFAULT_REVIEWS_PAGE_SIZE = 20;
export const MAX_REVIEWS_PAGE = 1_000_000;
export const MAX_REVIEWS_QUERY_LENGTH = 200;

export function parseReviewsSearchParams(
  searchParams: URLSearchParams,
): ReviewsUrlState {
  const rawStatus = searchParams.get("effective_status");
  const effectiveStatus: EffectiveStatusFilterValue =
    rawStatus &&
    VALID_EFFECTIVE_STATUSES.has(rawStatus as EffectiveStatusFilterValue)
      ? (rawStatus as EffectiveStatusFilterValue)
      : "NEEDS_HUMAN_REVIEW";

  const rawRule = searchParams.get("rule_id");
  const ruleId: RuleIdFilterValue | "" =
    rawRule && VALID_RULE_IDS.has(rawRule as RuleIdFilterValue)
      ? (rawRule as RuleIdFilterValue)
      : "";

  const rawFallback = searchParams.get("has_fallback");
  const hasFallback: "" | "true" | "false" =
    rawFallback === "true" || rawFallback === "false" ? rawFallback : "";

  const rawQ = searchParams.get("q") ?? "";
  const q =
    rawQ.length > MAX_REVIEWS_QUERY_LENGTH
      ? rawQ.slice(0, MAX_REVIEWS_QUERY_LENGTH)
      : rawQ;

  const rawPage = searchParams.get("page") ?? "";
  const parsedPage = POSITIVE_INT_RE.test(rawPage) ? parseInt(rawPage, 10) : 1;
  const page =
    !Number.isSafeInteger(parsedPage) ||
    parsedPage < 1 ||
    parsedPage > MAX_REVIEWS_PAGE
      ? 1
      : parsedPage;

  const claimId = searchParams.get("claimId")?.trim() ?? "";

  return {
    effectiveStatus,
    ruleId,
    hasFallback,
    q,
    page,
    claimId,
  };
}

export function serializeReviewsSearchParams(
  state: ReviewsUrlState,
): URLSearchParams {
  const next = new URLSearchParams();
  next.set("effective_status", state.effectiveStatus);
  if (state.ruleId) {
    next.set("rule_id", state.ruleId);
  }
  if (state.hasFallback) {
    next.set("has_fallback", state.hasFallback);
  }
  if (state.q.trim().length > 0) {
    next.set("q", state.q.trim());
  }
  if (state.page > 1) {
    next.set("page", String(state.page));
  }
  if (state.claimId.trim().length > 0) {
    next.set("claimId", state.claimId.trim());
  }
  return next;
}

export function buildClaimsQueryParams(
  state: ReviewsUrlState,
  pageSize: number = DEFAULT_REVIEWS_PAGE_SIZE,
): ClaimsQueryParams {
  const query: NonNullable<ClaimsQueryParams> = {
    effective_status: state.effectiveStatus,
    page: state.page,
    page_size: pageSize,
  };
  if (state.ruleId) {
    query.rule_id = state.ruleId;
  }
  if (state.hasFallback === "true") {
    query.has_fallback = true;
  } else if (state.hasFallback === "false") {
    query.has_fallback = false;
  }
  const trimmedQ = state.q.trim();
  if (trimmedQ.length > 0) {
    query.q = trimmedQ;
  }
  return query;
}

/**
 * Resolves the submitting employee ID from list summary, raw snapshot, or audit events.
 */
export function resolveClaimEmployeeId(
  detail: ClaimDetailResponse | undefined,
  summaryItem: ClaimSummaryItem | undefined,
): string | null {
  if (summaryItem?.employee_id && summaryItem.employee_id.trim().length > 0) {
    return summaryItem.employee_id.trim();
  }
  const snapshotEmp = detail?.raw_claim_snapshot?.employee_id;
  if (typeof snapshotEmp === "string" && snapshotEmp.trim().length > 0) {
    return snapshotEmp.trim();
  }
  if (detail?.audit_events) {
    for (const evt of detail.audit_events) {
      if (
        typeof evt.employee_id === "string" &&
        evt.employee_id.trim().length > 0
      ) {
        return evt.employee_id.trim();
      }
    }
  }
  return null;
}

/**
 * Case-insensitive Separation of Duties (SoD) self-approval check.
 */
export function isSelfApproval(
  approverId: string,
  claimEmployeeId: string | null | undefined,
): boolean {
  const normalizedApprover = approverId.trim().toLowerCase();
  const normalizedEmployee = (claimEmployeeId ?? "").trim().toLowerCase();
  if (!normalizedApprover || !normalizedEmployee) {
    return false;
  }
  return normalizedApprover === normalizedEmployee;
}

export interface OverrideReasonValidation {
  valid: boolean;
  effectiveLength: number;
  message: string | null;
}

/**
 * Client-side substantive reason validator aligned with backend domain rules:
 * - >= 4 non-whitespace effective characters
 * - no control characters
 * - not pure digits or pure punctuation/symbols
 */
export function validateOverrideReason(
  reason: string,
): OverrideReasonValidation {
  if (hasControlChar(reason)) {
    return {
      valid: false,
      effectiveLength: reason.replace(/\s+/g, "").length,
      message: "审批理由不支持换行符或控制字符，请清理后重试",
    };
  }
  const compact = reason.replace(/\s+/g, "");
  if (compact.length < 4) {
    return {
      valid: false,
      effectiveLength: compact.length,
      message: `至少需要 4 个非空白有效字符（当前 ${compact.length} 个）`,
    };
  }
  if (PURE_DIGITS_RE.test(compact)) {
    return {
      valid: false,
      effectiveLength: compact.length,
      message: "终审理由不能为纯数字，请填写实质审批依据",
    };
  }
  if (!HAS_LETTER_RE.test(compact)) {
    return {
      valid: false,
      effectiveLength: compact.length,
      message: "终审理由不能为纯标点或符号，请填写实质审批依据",
    };
  }
  return {
    valid: true,
    effectiveLength: compact.length,
    message: null,
  };
}

export type OverrideDecisionAction = "APPROVE" | "REJECT";

export const OVERRIDE_REASON_PRESETS: Record<
  OverrideDecisionAction,
  readonly string[]
> = {
  APPROVE: [
    "已核验CFO书面特批邮件",
    "已核验业务合同及实物台账",
    "项目紧急驻场确需超标住宿",
  ],
  REJECT: [
    "单据要素缺失或格式不合规",
    "涉禁报烟酒或休闲娱乐消费",
    "商户业态与报销事由明显背离",
  ],
};

/**
 * Appends a preset reason phrase using Chinese semicolon `；` (never `\n`),
 * ignoring duplicates if already present in the current reason text.
 */
export function appendReasonPreset(
  currentReason: string,
  preset: string,
): { nextReason: string; changed: boolean } {
  const trimmed = currentReason.trim();
  if (trimmed.length === 0) {
    return { nextReason: preset, changed: true };
  }
  if (currentReason.includes(preset)) {
    return { nextReason: currentReason, changed: false };
  }
  const nextReason = trimmed.endsWith("；")
    ? `${trimmed}${preset}`
    : `${trimmed}；${preset}`;
  return { nextReason, changed: true };
}

/**
 * Returns true if the trimmed reason is composed exclusively of one or more
 * preset phrases from `action` joined by `；`. Any custom user text returns false.
 */
export function isPurePresetComposition(
  reason: string,
  action: OverrideDecisionAction,
): boolean {
  const trimmed = reason.trim();
  if (trimmed.length === 0) {
    return false;
  }
  const presetSet = new Set(OVERRIDE_REASON_PRESETS[action]);
  const segments = trimmed.split("；");
  return segments.length > 0 && segments.every((seg) => presetSet.has(seg));
}

function isEditableElement(node: unknown): boolean {
  if (!node || typeof node !== "object") {
    return false;
  }
  const el = node as {
    tagName?: string;
    isContentEditable?: boolean;
    getAttribute?: (name: string) => string | null;
    closest?: (selector: string) => unknown;
  };
  const tag = (el.tagName ?? "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  if (el.isContentEditable === true) {
    return true;
  }
  if (typeof el.getAttribute === "function") {
    const attr = el.getAttribute("contenteditable");
    if (attr !== null && attr !== "false") {
      return true;
    }
  }
  if (
    typeof el.closest === "function" &&
    el.closest('[contenteditable="true"], [contenteditable=""]') !== null
  ) {
    return true;
  }
  return false;
}

/**
 * Focus-safety guard for J/K keyboard shortcuts: ignores all events originating
 * from or focused inside editable elements.
 */
export function isInteractiveKeyboardTarget(
  target: EventTarget | null,
  activeElement: Element | null,
): boolean {
  return isEditableElement(target) || isEditableElement(activeElement);
}

export function formatUtcTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const safe = sanitizeDisplay(value);
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    return safe;
  }
  const dt = new Date(parsed);
  const iso = dt.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}
