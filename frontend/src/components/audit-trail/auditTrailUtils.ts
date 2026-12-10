import type {
  AuditEventItem,
  AuditExportFormat,
  AuditLogsExportParams,
  AuditLogsQueryParams,
} from "../../api/client.ts";

export type AuditEventTypeFilter = "ALL" | "AUDIT_DECISION" | "HUMAN_OVERRIDE";

export interface AuditTrailUrlState {
  eventType: AuditEventTypeFilter;
  claimId: string;
  employeeId: string;
  approverId: string;
  policyRef: string;
  from: string;
  to: string;
  page: number;
}

export const DEFAULT_AUDIT_PAGE_SIZE = 20;
export const MAX_AUDIT_PAGE = 1_000_000;
export const MAX_AUDIT_FILTER_LENGTH = 200;

const VALID_EVENT_TYPES = new Set<AuditEventTypeFilter>([
  "ALL",
  "AUDIT_DECISION",
  "HUMAN_OVERRIDE",
]);
const POSITIVE_INT_RE = /^[1-9]\d*$/;
const DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const DATETIME_MINUTE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;
const DATETIME_SECOND_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/;

/**
 * Strips ASCII control characters (0x00-0x1F, 0x7F), trims whitespace,
 * and clamps length to align with backend filter validation.
 */
export function cleanAuditFilterText(
  raw: string | null | undefined,
  maxLength: number = MAX_AUDIT_FILTER_LENGTH,
): string {
  if (!raw) {
    return "";
  }
  let cleaned = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      cleaned += raw[i];
    }
  }
  const trimmed = cleaned.trim();
  return trimmed.length > maxLength ? trimmed.slice(0, maxLength) : trimmed;
}

/**
 * Normalizes a UTC datetime input (HTML datetime-local, date-only, or ISO string)
 * into an explicit `Z`-suffixed ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:mm:ssZ`).
 * Returns empty string if empty or invalid.
 */
export function normalizeUtcIsoInput(raw: string | null | undefined): string {
  const cleaned = cleanAuditFilterText(raw, 64);
  if (!cleaned) {
    return "";
  }
  let candidate = cleaned;
  if (DATE_ONLY_RE.test(cleaned)) {
    candidate = `${cleaned}T00:00:00Z`;
  } else if (DATETIME_MINUTE_RE.test(cleaned)) {
    candidate = `${cleaned}:00Z`;
  } else if (DATETIME_SECOND_RE.test(cleaned)) {
    candidate = `${cleaned}Z`;
  }
  const parsed = Date.parse(candidate);
  if (Number.isNaN(parsed)) {
    return "";
  }
  return new Date(parsed).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/**
 * Converts a normalized UTC ISO string into `YYYY-MM-DDTHH:mm` for
 * `<input type="datetime-local">` display (strictly in UTC, never local tz).
 */
export function toUtcDatetimeLocalValue(isoUtc: string): string {
  if (!isoUtc) {
    return "";
  }
  const normalized = normalizeUtcIsoInput(isoUtc);
  if (!normalized) {
    return "";
  }
  return normalized.slice(0, 16);
}

export function parseAuditTrailSearchParams(
  searchParams: URLSearchParams,
): AuditTrailUrlState {
  const rawEventType = searchParams.get("event_type");
  const eventType: AuditEventTypeFilter =
    rawEventType && VALID_EVENT_TYPES.has(rawEventType as AuditEventTypeFilter)
      ? (rawEventType as AuditEventTypeFilter)
      : "ALL";

  const claimId = cleanAuditFilterText(searchParams.get("claim_id"));
  const employeeId = cleanAuditFilterText(searchParams.get("employee_id"));
  const approverId = cleanAuditFilterText(searchParams.get("approver_id"));
  const policyRef = cleanAuditFilterText(searchParams.get("policy_ref"));
  const from = normalizeUtcIsoInput(searchParams.get("from"));
  const to = normalizeUtcIsoInput(searchParams.get("to"));

  const rawPage = searchParams.get("page") ?? "";
  const parsedPage = POSITIVE_INT_RE.test(rawPage) ? parseInt(rawPage, 10) : 1;
  const page =
    !Number.isSafeInteger(parsedPage) ||
    parsedPage < 1 ||
    parsedPage > MAX_AUDIT_PAGE
      ? 1
      : parsedPage;

  return {
    eventType,
    claimId,
    employeeId,
    approverId,
    policyRef,
    from,
    to,
    page,
  };
}

export function serializeAuditTrailSearchParams(
  state: AuditTrailUrlState,
): URLSearchParams {
  const next = new URLSearchParams();
  if (state.eventType !== "ALL") {
    next.set("event_type", state.eventType);
  }
  const claimId = cleanAuditFilterText(state.claimId);
  if (claimId) {
    next.set("claim_id", claimId);
  }
  const employeeId = cleanAuditFilterText(state.employeeId);
  if (employeeId) {
    next.set("employee_id", employeeId);
  }
  const approverId = cleanAuditFilterText(state.approverId);
  if (approverId) {
    next.set("approver_id", approverId);
  }
  const policyRef = cleanAuditFilterText(state.policyRef);
  if (policyRef) {
    next.set("policy_ref", policyRef);
  }
  const from = normalizeUtcIsoInput(state.from);
  if (from) {
    next.set("from", from);
  }
  const to = normalizeUtcIsoInput(state.to);
  if (to) {
    next.set("to", to);
  }
  if (state.page > 1) {
    next.set("page", String(state.page));
  }
  return next;
}

export function buildAuditLogsQueryParams(
  state: AuditTrailUrlState,
  pageSize: number = DEFAULT_AUDIT_PAGE_SIZE,
): NonNullable<AuditLogsQueryParams> {
  const query: NonNullable<AuditLogsQueryParams> = {
    page: state.page,
    page_size: pageSize,
  };
  if (state.eventType !== "ALL") {
    query.event_type = state.eventType;
  }
  if (state.claimId) {
    query.claim_id = state.claimId;
  }
  if (state.employeeId) {
    query.employee_id = state.employeeId;
  }
  if (state.approverId) {
    query.approver_id = state.approverId;
  }
  if (state.policyRef) {
    query.policy_ref = state.policyRef;
  }
  if (state.from) {
    query.from = state.from;
  }
  if (state.to) {
    query.to = state.to;
  }
  return query;
}

export function buildAuditLogsExportParams(
  state: AuditTrailUrlState,
  format: AuditExportFormat,
): AuditLogsExportParams {
  const params: AuditLogsExportParams = { format };
  if (state.eventType !== "ALL") {
    params.event_type = state.eventType;
  }
  if (state.claimId) {
    params.claim_id = state.claimId;
  }
  if (state.employeeId) {
    params.employee_id = state.employeeId;
  }
  if (state.approverId) {
    params.approver_id = state.approverId;
  }
  if (state.policyRef) {
    params.policy_ref = state.policyRef;
  }
  if (state.from) {
    params.from = state.from;
  }
  if (state.to) {
    params.to = state.to;
  }
  return params;
}

export function hasActiveAuditFilters(state: AuditTrailUrlState): boolean {
  return (
    state.eventType !== "ALL" ||
    Boolean(state.claimId) ||
    Boolean(state.employeeId) ||
    Boolean(state.approverId) ||
    Boolean(state.policyRef) ||
    Boolean(state.from) ||
    Boolean(state.to)
  );
}

/**
 * Extracts deduplicated policy clause references from an audit event.
 */
export function extractEventPolicyRefs(event: AuditEventItem): string[] {
  const seen = new Set<string>();
  const refs: string[] = [];

  if (event.event_type === "HUMAN_OVERRIDE") {
    for (const ref of event.original_policy_refs ?? []) {
      const trimmed = ref.trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        refs.push(trimmed);
      }
    }
    return refs;
  }

  for (const alert of event.alerts ?? []) {
    const ref = (alert.canonical_clause_id || alert.policy_ref || "").trim();
    if (ref && !seen.has(ref)) {
      seen.add(ref);
      refs.push(ref);
    }
  }
  return refs;
}

/**
 * Sorts claim lifecycle events strictly chronologically (T0 -> T1).
 */
export function sortTimelineEvents(
  items: readonly AuditEventItem[],
): AuditEventItem[] {
  return [...items].sort((a, b) => {
    const ta = Date.parse(a.logged_at);
    const tb = Date.parse(b.logged_at);
    if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) {
      return ta - tb;
    }
    if (a.event_type !== b.event_type) {
      return a.event_type === "AUDIT_DECISION" ? -1 : 1;
    }
    return a.seq - b.seq;
  });
}

/**
 * Triggers a browser file download from a Blob and defers revoking the
 * object URL so the browser downloader can open large Blobs reliably.
 * If an error occurs before clicking, the object URL is revoked immediately.
 */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  let anchor: HTMLAnchorElement | null = null;
  let clicked = false;
  try {
    anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = "noopener noreferrer";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    clicked = true;
    window.setTimeout(() => {
      URL.revokeObjectURL(objectUrl);
    }, 1000);
  } catch (err) {
    if (!clicked) {
      URL.revokeObjectURL(objectUrl);
    }
    throw err;
  } finally {
    if (anchor?.parentNode) {
      anchor.parentNode.removeChild(anchor);
    }
  }
}
