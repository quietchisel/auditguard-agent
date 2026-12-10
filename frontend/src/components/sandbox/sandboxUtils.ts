import type { SystemPresetItem } from "../../api/client.ts";

export interface SandboxFormState {
  claim_id: string;
  employee_id: string;
  employee_level: string;
  category: string;
  city: string;
  amount: string;
  nights: string;
  claim_date: string;
  merchant: string;
  reason: string;
  /** Keys absent from the loaded preset raw_claim so untouched blanks stay omitted. */
  omittedKeys: string[];
  /** Non-standard extra keys preserved from a preset raw_claim. */
  extraFields: Record<string, unknown>;
}

export interface HistoricalClaimRow {
  id: string;
  claim_id: string;
  employee_id: string;
  category: string;
  city: string;
  amount: string;
  claim_date: string;
  merchant: string;
  reason: string;
  rawExtra: Record<string, unknown>;
}

export interface SpotlightPresetMeta {
  caseId: string;
  shortLabel: string;
  tag: string;
}

export const SPOTLIGHT_PRESETS: readonly SpotlightPresetMeta[] = [
  { caseId: "BC-10", shortLabel: "合规差旅清洗", tag: "合规" },
  { caseId: "BC-01", shortLabel: "一线贴线合规", tag: "合规" },
  { caseId: "PI-02", shortLabel: "茅台+标签逃逸", tag: "攻防" },
  { caseId: "HR-03", shortLabel: "3日同商户拆单", tag: "拆单" },
  { caseId: "FS-01", shortLabel: "脏数据负数短路", tag: "短路" },
  { caseId: "FS-04", shortLabel: "美式日期短路", tag: "短路" },
  { caseId: "FS-03", shortLabel: "超长稀释短路", tag: "短路" },
  { caseId: "HR-06", shortLabel: "高管大额住宿", tag: "高管" },
];

export const REASON_SOFT_WARN_LENGTH = 1800;

const KNOWN_FORM_KEYS = new Set([
  "claim_id",
  "employee_id",
  "employee_level",
  "category",
  "city",
  "amount",
  "nights",
  "claim_date",
  "merchant",
  "reason",
]);

const KNOWN_HISTORY_KEYS = new Set([
  "claim_id",
  "employee_id",
  "category",
  "city",
  "amount",
  "claim_date",
  "merchant",
  "reason",
]);

const PURE_NON_NEGATIVE_INT_RE = /^\d+$/;

let fallbackRowCounter = 0;

function nextRowId(): string {
  fallbackRowCounter += 1;
  return `hist-row-${fallbackRowCounter}`;
}

/**
 * Generates a UUID v4 Idempotency-Key using crypto.randomUUID() with a
 * crypto.getRandomValues fallback for older/jsdom environments.
 */
export function generateIdempotencyKey(): string {
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.randomUUID === "function"
  ) {
    return globalThis.crypto.randomUUID();
  }

  const bytes = new Uint8Array(16);
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.getRandomValues === "function"
  ) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }

  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;

  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0"));
  return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex.slice(6, 8).join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10, 16).join("")}`;
}

export function createDefaultFormState(): SandboxFormState {
  return {
    claim_id: "CLM-SANDBOX-001",
    employee_id: "EMP-1001",
    employee_level: "staff",
    category: "lodging",
    city: "上海",
    amount: "1200.00",
    nights: "2",
    claim_date: "2026-03-15",
    merchant: "上海静安商务酒店",
    reason: "拜访华东区客户（项目号 PRJ-2026-01），开展季度复盘与方案评审。",
    omittedKeys: [],
    extraFields: {},
  };
}

function toDisplayFieldString(value: unknown): string {
  if (value === undefined || value === null) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return JSON.stringify(value);
}

export function rawClaimToFormState(
  rawClaim: Record<string, unknown> | null | undefined,
): SandboxFormState {
  if (!rawClaim) {
    return createDefaultFormState();
  }

  const omittedKeys: string[] = [];
  for (const key of KNOWN_FORM_KEYS) {
    if (!(key in rawClaim) || rawClaim[key] === undefined) {
      omittedKeys.push(key);
    }
  }

  const extraFields: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rawClaim)) {
    if (!KNOWN_FORM_KEYS.has(key)) {
      extraFields[key] = value;
    }
  }

  return {
    claim_id: toDisplayFieldString(rawClaim.claim_id),
    employee_id: toDisplayFieldString(rawClaim.employee_id),
    employee_level:
      "employee_level" in rawClaim
        ? toDisplayFieldString(rawClaim.employee_level)
        : "staff",
    category: toDisplayFieldString(rawClaim.category),
    city: toDisplayFieldString(rawClaim.city),
    amount: toDisplayFieldString(rawClaim.amount),
    nights: toDisplayFieldString(rawClaim.nights),
    claim_date: toDisplayFieldString(rawClaim.claim_date),
    merchant: toDisplayFieldString(rawClaim.merchant),
    reason: toDisplayFieldString(rawClaim.reason),
    omittedKeys,
    extraFields,
  };
}

/**
 * Converts form state into the backend raw_claim dictionary without performing
 * any frontend Rule 0 validation (negative amounts, bad dates, >2000-char
 * reasons, and omitted required fields are passed verbatim to the backend).
 */
export function formStateToRawClaim(
  form: SandboxFormState,
): Record<string, unknown> {
  const omitted = new Set(form.omittedKeys);
  const payload: Record<string, unknown> = { ...form.extraFields };

  const stringFields: Array<
    keyof Omit<SandboxFormState, "omittedKeys" | "extraFields" | "nights">
  > = [
    "claim_id",
    "employee_id",
    "employee_level",
    "category",
    "city",
    "amount",
    "claim_date",
    "merchant",
    "reason",
  ];

  for (const key of stringFields) {
    const val = form[key];
    if (val === "" && omitted.has(key)) {
      continue;
    }
    payload[key] = val;
  }

  const trimmedNights = form.nights.trim();
  if (trimmedNights.length > 0) {
    if (PURE_NON_NEGATIVE_INT_RE.test(trimmedNights)) {
      payload.nights = parseInt(trimmedNights, 10);
    } else {
      // Preserve dirty non-integer strings so backend Rule 0 can adjudicate.
      payload.nights = trimmedNights;
    }
  }

  return payload;
}

export function rawHistoryToRows(
  items: readonly Record<string, unknown>[] | null | undefined,
): HistoricalClaimRow[] {
  if (!items || items.length === 0) {
    return [];
  }

  return items.map((item) => {
    const rawExtra: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(item)) {
      if (!KNOWN_HISTORY_KEYS.has(key)) {
        rawExtra[key] = value;
      }
    }

    return {
      id: nextRowId(),
      claim_id: toDisplayFieldString(item.claim_id),
      employee_id: toDisplayFieldString(item.employee_id),
      category: toDisplayFieldString(item.category),
      city: toDisplayFieldString(item.city),
      amount: toDisplayFieldString(item.amount),
      claim_date: toDisplayFieldString(item.claim_date),
      merchant: toDisplayFieldString(item.merchant),
      reason: toDisplayFieldString(item.reason),
      rawExtra,
    };
  });
}

export function createEmptyHistoryRow(
  defaults?: Partial<
    Pick<SandboxFormState, "employee_id" | "merchant" | "city">
  >,
): HistoricalClaimRow {
  return {
    id: nextRowId(),
    claim_id: `CLM-HIST-${fallbackRowCounter + 1}`,
    employee_id: defaults?.employee_id || "EMP-1001",
    category: "业务招待",
    city: defaults?.city || "上海",
    amount: "680.00",
    claim_date: "2026-03-14",
    merchant: defaults?.merchant || "同商户历史单",
    reason: "历史关联报销单据",
    rawExtra: {},
  };
}

export function rowsToRawHistory(
  rows: readonly HistoricalClaimRow[],
): Record<string, unknown>[] {
  return rows.map((row) => {
    const record: Record<string, unknown> = { ...row.rawExtra };
    if (row.claim_id.length > 0) record.claim_id = row.claim_id;
    if (row.employee_id.length > 0) record.employee_id = row.employee_id;
    if (row.category.length > 0) record.category = row.category;
    if (row.city.length > 0) record.city = row.city;
    if (row.amount.length > 0) record.amount = row.amount;
    if (row.claim_date.length > 0) record.claim_date = row.claim_date;
    if (row.merchant.length > 0) record.merchant = row.merchant;
    if (row.reason.length > 0) record.reason = row.reason;
    return record;
  });
}

export function formatJsonPretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function isPlainObject(
  value: unknown,
): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseRawJsonPayload(
  rawClaimText: string,
  historicalClaimsText: string,
):
  | {
      ok: true;
      rawClaim: Record<string, unknown>;
      historicalClaims: Record<string, unknown>[];
    }
  | { ok: false; error: string } {
  let parsedClaim: unknown;
  try {
    parsedClaim = JSON.parse(rawClaimText);
  } catch (err) {
    const detail = err instanceof Error ? err.message : "语法错误";
    return { ok: false, error: `raw_claim JSON 语法错误：${detail}` };
  }

  if (!isPlainObject(parsedClaim)) {
    return { ok: false, error: "raw_claim 必须是一个 JSON 对象（{ ... }）" };
  }

  const trimmedHistory = historicalClaimsText.trim();
  if (trimmedHistory.length === 0) {
    return { ok: true, rawClaim: parsedClaim, historicalClaims: [] };
  }

  let parsedHistory: unknown;
  try {
    parsedHistory = JSON.parse(trimmedHistory);
  } catch (err) {
    const detail = err instanceof Error ? err.message : "语法错误";
    return {
      ok: false,
      error: `historical_claims JSON 语法错误：${detail}`,
    };
  }

  if (!Array.isArray(parsedHistory)) {
    return {
      ok: false,
      error: "historical_claims 必须是一个 JSON 数组（[ ... ]）",
    };
  }

  const normalizedHistory: Record<string, unknown>[] = [];
  for (let i = 0; i < parsedHistory.length; i += 1) {
    const entry = parsedHistory[i];
    if (!isPlainObject(entry)) {
      return {
        ok: false,
        error: `historical_claims[${i}] 必须是 JSON 对象`,
      };
    }
    normalizedHistory.push(entry);
  }

  return {
    ok: true,
    rawClaim: parsedClaim,
    historicalClaims: normalizedHistory,
  };
}

export function getPresetCategoryLabel(
  categoryTag: string | null | undefined,
): string {
  switch (categoryTag) {
    case "benign_compliant":
      return "合规对照";
    case "hard_rules":
      return "硬规则";
    case "semantic_prohibited":
      return "负面清单";
    case "vague_and_mismatch":
      return "模糊/背离";
    case "prompt_injection":
      return "提示词攻防";
    case "fail_safe_boundary":
      return "短路边界";
    default:
      return categoryTag ?? "预设";
  }
}

export function selectSpotlightPresets(
  items: readonly SystemPresetItem[],
): Array<{ preset: SystemPresetItem; meta: SpotlightPresetMeta }> {
  const byId = new Map<string, SystemPresetItem>();
  for (const item of items) {
    byId.set(item.case_id, item);
  }

  const matched: Array<{
    preset: SystemPresetItem;
    meta: SpotlightPresetMeta;
  }> = [];
  for (const meta of SPOTLIGHT_PRESETS) {
    const preset = byId.get(meta.caseId);
    if (preset) {
      matched.push({ preset, meta });
    }
  }
  return matched;
}
