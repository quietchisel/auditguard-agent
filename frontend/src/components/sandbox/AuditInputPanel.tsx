import {
  AlertTriangle,
  Braces,
  FileSpreadsheet,
  KeyRound,
  Loader2,
  Play,
  Plus,
  Square,
  Trash2,
} from "lucide-react";
import { useViewMode } from "../../context/WorkbenchContext.tsx";
import { cn } from "../../lib/cn.ts";
import {
  type HistoricalClaimRow,
  REASON_SOFT_WARN_LENGTH,
  type SandboxFormState,
} from "./sandboxUtils.ts";

export type EditorMode = "form" | "json";
export type AuditRunMode = "mock" | "live";

export interface AuditInputPanelProps {
  editorMode: EditorMode;
  onEditorModeChange: (mode: EditorMode) => void;
  auditMode: AuditRunMode;
  onAuditModeChange: (mode: AuditRunMode) => void;
  liveModeAvailable: boolean;
  formState: SandboxFormState;
  onFormFieldChange: <
    K extends keyof Omit<SandboxFormState, "omittedKeys" | "extraFields">,
  >(
    key: K,
    value: SandboxFormState[K],
  ) => void;
  historicalRows: readonly HistoricalClaimRow[];
  onAddHistoryRow: () => void;
  onUpdateHistoryRow: (
    rowId: string,
    field: keyof Omit<HistoricalClaimRow, "id" | "rawExtra">,
    value: string,
  ) => void;
  onRemoveHistoryRow: (rowId: string) => void;
  autoAttachDbHistory: boolean;
  onAutoAttachDbHistoryChange: (checked: boolean) => void;
  rawClaimJson: string;
  onRawClaimJsonChange: (value: string) => void;
  historicalJson: string;
  onHistoricalJsonChange: (value: string) => void;
  jsonSyntaxError: string | null;
  idempotencyKey: string;
  reusingKeyForUnknownResult: boolean;
  isSubmitting: boolean;
  onSubmit: () => void;
  onStop?: () => void;
}

const INPUT_CLASS =
  "w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none";

const LABEL_CLASS = "block text-[11px] font-medium text-slate-600 mb-1";

export function AuditInputPanel({
  editorMode,
  onEditorModeChange,
  auditMode,
  onAuditModeChange,
  liveModeAvailable,
  formState,
  onFormFieldChange,
  historicalRows,
  onAddHistoryRow,
  onUpdateHistoryRow,
  onRemoveHistoryRow,
  autoAttachDbHistory,
  onAutoAttachDbHistoryChange,
  rawClaimJson,
  onRawClaimJsonChange,
  historicalJson,
  onHistoricalJsonChange,
  jsonSyntaxError,
  idempotencyKey,
  reusingKeyForUnknownResult,
  isSubmitting,
  onSubmit,
  onStop,
}: AuditInputPanelProps) {
  const { isEngineering } = useViewMode();
  const reasonLength = formState.reason.length;
  const reasonOverSoftLimit = reasonLength > REASON_SOFT_WARN_LENGTH;
  const submitDisabled =
    isSubmitting || (editorMode === "json" && jsonSyntaxError !== null);

  return (
    <section
      aria-label="报销单输入与模式控制"
      className="rounded-lg border border-slate-200 bg-white p-4 space-y-4"
    >
      {/* Toolbar: Editor mode + Execution mode */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div
          role="tablist"
          aria-label="输入编辑模式"
          className="inline-flex rounded-md border border-slate-200 bg-[#F8FAFC] p-0.5"
        >
          <button
            type="button"
            role="tab"
            disabled={isSubmitting}
            aria-selected={editorMode === "form"}
            data-testid="tab-form-mode"
            onClick={() => onEditorModeChange("form")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
              isSubmitting ? "cursor-not-allowed opacity-50" : "cursor-pointer",
              editorMode === "form"
                ? "bg-white text-slate-900 border border-slate-200"
                : "text-slate-600 hover:text-slate-900 border border-transparent",
            )}
          >
            <FileSpreadsheet className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>表单模式</span>
          </button>
          <button
            type="button"
            role="tab"
            disabled={isSubmitting}
            aria-selected={editorMode === "json"}
            data-testid="tab-json-mode"
            onClick={() => onEditorModeChange("json")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
              isSubmitting ? "cursor-not-allowed opacity-50" : "cursor-pointer",
              editorMode === "json"
                ? "bg-white text-slate-900 border border-slate-200"
                : "text-slate-600 hover:text-slate-900 border border-transparent",
            )}
          >
            <Braces className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>原始 JSON 模式</span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[11px] font-medium text-slate-500">
            审查通道:
          </span>
          <div className="inline-flex rounded-md border border-slate-200 bg-[#F8FAFC] p-0.5">
            <button
              type="button"
              data-testid="mode-mock-btn"
              disabled={isSubmitting}
              aria-pressed={auditMode === "mock"}
              onClick={() => onAuditModeChange("mock")}
              className={cn(
                "rounded px-2.5 py-1 text-xs font-medium transition-colors",
                isSubmitting
                  ? "cursor-not-allowed opacity-50"
                  : "cursor-pointer",
                auditMode === "mock"
                  ? "bg-slate-900 text-white"
                  : "text-slate-600 hover:text-slate-900",
              )}
            >
              MOCK 离线
            </button>
            <button
              type="button"
              data-testid="mode-live-btn"
              disabled={isSubmitting || !liveModeAvailable}
              aria-pressed={auditMode === "live"}
              title={
                liveModeAvailable
                  ? "使用后端配置的实弹 LLM 进行真实语义审查"
                  : "后端未配置实弹模型 API Key（live_mode_available = false），当前仅可使用离线 Mock 模式"
              }
              onClick={() => {
                if (liveModeAvailable && !isSubmitting) {
                  onAuditModeChange("live");
                }
              }}
              className={cn(
                "rounded px-2.5 py-1 text-xs font-medium transition-colors",
                isSubmitting || !liveModeAvailable
                  ? "cursor-not-allowed text-slate-400 opacity-60"
                  : auditMode === "live"
                    ? "cursor-pointer bg-emerald-700 text-white"
                    : "cursor-pointer text-slate-600 hover:text-slate-900",
              )}
            >
              LIVE 实弹
            </button>
          </div>
        </div>
      </div>

      {/* Form Mode vs Raw JSON Mode */}
      <fieldset
        disabled={isSubmitting}
        className="min-w-0 border-0 p-0 m-0 disabled:opacity-75"
      >
        {editorMode === "form" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label htmlFor="field-claim-id" className={LABEL_CLASS}>
                  报销单号 (claim_id)
                </label>
                <input
                  id="field-claim-id"
                  type="text"
                  value={formState.claim_id}
                  onChange={(e) =>
                    onFormFieldChange("claim_id", e.target.value)
                  }
                  className={cn(INPUT_CLASS, "font-mono-ag")}
                />
              </div>

              <div>
                <label htmlFor="field-employee-id" className={LABEL_CLASS}>
                  员工工号 (employee_id)
                </label>
                <input
                  id="field-employee-id"
                  type="text"
                  value={formState.employee_id}
                  onChange={(e) =>
                    onFormFieldChange("employee_id", e.target.value)
                  }
                  className={cn(INPUT_CLASS, "font-mono-ag")}
                />
              </div>

              <div>
                <label htmlFor="field-employee-level" className={LABEL_CLASS}>
                  员工职级 (employee_level)
                </label>
                <select
                  id="field-employee-level"
                  value={formState.employee_level}
                  onChange={(e) =>
                    onFormFieldChange("employee_level", e.target.value)
                  }
                  className={INPUT_CLASS}
                >
                  <option value="staff">staff（普通员工）</option>
                  <option value="executive">executive（高管）</option>
                  {formState.employee_level !== "staff" &&
                  formState.employee_level !== "executive" &&
                  formState.employee_level !== "" ? (
                    <option value={formState.employee_level}>
                      {formState.employee_level}
                    </option>
                  ) : null}
                </select>
              </div>

              <div>
                <label htmlFor="field-category" className={LABEL_CLASS}>
                  费用类别 (category)
                </label>
                <select
                  id="field-category"
                  value={formState.category}
                  onChange={(e) =>
                    onFormFieldChange("category", e.target.value)
                  }
                  className={INPUT_CLASS}
                >
                  <option value="lodging">差旅住宿 (lodging)</option>
                  <option value="transport">差旅交通 (transport)</option>
                  <option value="meal">业务招待/餐饮 (meal)</option>
                  <option value="other">其他费用 (other)</option>
                  {formState.category !== "lodging" &&
                  formState.category !== "transport" &&
                  formState.category !== "meal" &&
                  formState.category !== "other" &&
                  formState.category !== "" ? (
                    <option value={formState.category}>
                      {formState.category}
                    </option>
                  ) : null}
                </select>
              </div>

              <div>
                <label htmlFor="field-city" className={LABEL_CLASS}>
                  出差城市 (city)
                </label>
                <input
                  id="field-city"
                  type="text"
                  value={formState.city}
                  onChange={(e) => onFormFieldChange("city", e.target.value)}
                  className={INPUT_CLASS}
                />
              </div>

              <div>
                <label htmlFor="field-amount" className={LABEL_CLASS}>
                  报销金额 (amount · 纯字符串透传)
                </label>
                <input
                  id="field-amount"
                  type="text"
                  inputMode="decimal"
                  value={formState.amount}
                  onChange={(e) => onFormFieldChange("amount", e.target.value)}
                  placeholder="如 1560.00、-450 或 ¥1,440.00"
                  className={cn(INPUT_CLASS, "font-mono-ag tabular-nums")}
                />
              </div>

              <div>
                <label htmlFor="field-nights" className={LABEL_CLASS}>
                  住宿晚数 (nights · 可选整数)
                </label>
                <input
                  id="field-nights"
                  type="text"
                  inputMode="numeric"
                  value={formState.nights}
                  onChange={(e) => onFormFieldChange("nights", e.target.value)}
                  placeholder="留空则不提交该字段"
                  className={cn(INPUT_CLASS, "font-mono-ag tabular-nums")}
                />
              </div>

              <div>
                <label htmlFor="field-claim-date" className={LABEL_CLASS}>
                  发生日期 (claim_date)
                </label>
                <input
                  id="field-claim-date"
                  type="text"
                  value={formState.claim_date}
                  onChange={(e) =>
                    onFormFieldChange("claim_date", e.target.value)
                  }
                  placeholder="YYYY-MM-DD（可录入非法日期测试短路）"
                  className={cn(INPUT_CLASS, "font-mono-ag tabular-nums")}
                />
              </div>

              <div>
                <label htmlFor="field-merchant" className={LABEL_CLASS}>
                  商户名称 (merchant)
                </label>
                <input
                  id="field-merchant"
                  type="text"
                  value={formState.merchant}
                  onChange={(e) =>
                    onFormFieldChange("merchant", e.target.value)
                  }
                  className={INPUT_CLASS}
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label
                  htmlFor="field-reason"
                  className="text-[11px] font-medium text-slate-600"
                >
                  报销事由 (reason)
                </label>
                <span
                  data-testid="reason-char-count"
                  className={cn(
                    "font-mono-ag text-[11px] tabular-nums",
                    reasonOverSoftLimit
                      ? "font-semibold text-amber-700"
                      : "text-slate-500",
                  )}
                >
                  {reasonLength} 字
                  {reasonOverSoftLimit
                    ? "（>1800 字提示：超过 2000 字将触发后端稀释短路，前端不截断）"
                    : ""}
                </span>
              </div>
              <textarea
                id="field-reason"
                rows={4}
                value={formState.reason}
                onChange={(e) => onFormFieldChange("reason", e.target.value)}
                className={cn(
                  INPUT_CLASS,
                  "resize-y leading-relaxed",
                  reasonOverSoftLimit ? "border-amber-400 bg-amber-50/40" : "",
                )}
              />
            </div>

            {/* Historical Claims & DB Auto Attach */}
            <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <span className="text-xs font-semibold text-slate-800">
                    沙盒历史关联单据 (historical_claims ·{" "}
                    {historicalRows.length})
                  </span>
                  <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600">
                    <input
                      type="checkbox"
                      data-testid="toggle-auto-attach-history"
                      checked={autoAttachDbHistory}
                      onChange={(e) =>
                        onAutoAttachDbHistoryChange(e.target.checked)
                      }
                      className="h-3.5 w-3.5 rounded border-slate-300 text-[#1E3A8A]"
                    />
                    <span>自动关联 DB 历史单 (auto_attach_db_history)</span>
                  </label>
                </div>
                <button
                  type="button"
                  data-testid="add-history-row-btn"
                  onClick={onAddHistoryRow}
                  className="inline-flex cursor-pointer items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Plus className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>新增历史单</span>
                </button>
              </div>

              {historicalRows.length === 0 ? (
                <p className="text-[11px] text-slate-500">
                  当前未手工注入历史单；勾选上方选项后，后端将在审单时自动检索同员工
                  ±2 日历史记录。
                </p>
              ) : (
                <div className="space-y-2">
                  {historicalRows.map((row, idx) => (
                    <div
                      key={row.id}
                      data-testid={`history-row-${idx}`}
                      className="grid grid-cols-1 gap-2 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-6 sm:items-end"
                    >
                      <div className="min-w-0 sm:col-span-2">
                        <label
                          htmlFor={`hist-id-${row.id}`}
                          className="block text-[10px] text-slate-500"
                        >
                          单号
                        </label>
                        <input
                          id={`hist-id-${row.id}`}
                          type="text"
                          value={row.claim_id}
                          onChange={(e) =>
                            onUpdateHistoryRow(
                              row.id,
                              "claim_id",
                              e.target.value,
                            )
                          }
                          className={cn(INPUT_CLASS, "font-mono-ag py-1")}
                        />
                      </div>
                      <div className="min-w-0 sm:col-span-2">
                        <label
                          htmlFor={`hist-date-${row.id}`}
                          className="block text-[10px] text-slate-500"
                        >
                          日期
                        </label>
                        <input
                          id={`hist-date-${row.id}`}
                          type="text"
                          value={row.claim_date}
                          onChange={(e) =>
                            onUpdateHistoryRow(
                              row.id,
                              "claim_date",
                              e.target.value,
                            )
                          }
                          className={cn(
                            INPUT_CLASS,
                            "font-mono-ag tabular-nums py-1",
                          )}
                        />
                      </div>
                      <div className="min-w-0 sm:col-span-2">
                        <label
                          htmlFor={`hist-amount-${row.id}`}
                          className="block text-[10px] text-slate-500"
                        >
                          金额
                        </label>
                        <input
                          id={`hist-amount-${row.id}`}
                          type="text"
                          value={row.amount}
                          onChange={(e) =>
                            onUpdateHistoryRow(row.id, "amount", e.target.value)
                          }
                          className={cn(
                            INPUT_CLASS,
                            "font-mono-ag tabular-nums py-1",
                          )}
                        />
                      </div>
                      <div className="min-w-0 sm:col-span-2">
                        <label
                          htmlFor={`hist-merchant-${row.id}`}
                          className="block text-[10px] text-slate-500"
                        >
                          商户
                        </label>
                        <input
                          id={`hist-merchant-${row.id}`}
                          type="text"
                          value={row.merchant}
                          onChange={(e) =>
                            onUpdateHistoryRow(
                              row.id,
                              "merchant",
                              e.target.value,
                            )
                          }
                          className={cn(INPUT_CLASS, "py-1")}
                        />
                      </div>
                      <div className="min-w-0 sm:col-span-3">
                        <label
                          htmlFor={`hist-reason-${row.id}`}
                          className="block text-[10px] text-slate-500"
                        >
                          事由
                        </label>
                        <input
                          id={`hist-reason-${row.id}`}
                          type="text"
                          value={row.reason}
                          onChange={(e) =>
                            onUpdateHistoryRow(row.id, "reason", e.target.value)
                          }
                          className={cn(INPUT_CLASS, "py-1")}
                        />
                      </div>
                      <div className="sm:col-span-1 flex justify-end">
                        <button
                          type="button"
                          aria-label={`删除历史单 ${row.claim_id || idx + 1}`}
                          onClick={() => onRemoveHistoryRow(row.id)}
                          className="inline-flex cursor-pointer items-center justify-center rounded border border-slate-200 p-1.5 text-slate-500 hover:border-red-200 hover:bg-red-50 hover:text-red-700"
                        >
                          <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label
                  htmlFor="raw-claim-json"
                  className="text-xs font-medium text-slate-700"
                >
                  raw_claim 原始 JSON（放行脏数据、缺失字段、超长文本与负金额）
                </label>
              </div>
              <textarea
                id="raw-claim-json"
                data-testid="raw-claim-json-textarea"
                rows={11}
                spellCheck={false}
                value={rawClaimJson}
                onChange={(e) => onRawClaimJsonChange(e.target.value)}
                className={cn(
                  INPUT_CLASS,
                  "font-mono-ag text-xs leading-relaxed resize-y",
                  jsonSyntaxError ? "border-red-300 bg-red-50/30" : "",
                )}
              />
            </div>

            <div>
              <label
                htmlFor="historical-claims-json"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                historical_claims JSON 数组（可选，留空表示不提供）
              </label>
              <textarea
                id="historical-claims-json"
                data-testid="historical-claims-json-textarea"
                rows={4}
                spellCheck={false}
                value={historicalJson}
                onChange={(e) => onHistoricalJsonChange(e.target.value)}
                className={cn(
                  INPUT_CLASS,
                  "font-mono-ag text-xs leading-relaxed resize-y",
                )}
              />
            </div>

            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={autoAttachDbHistory}
                onChange={(e) => onAutoAttachDbHistoryChange(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-300 text-[#1E3A8A]"
              />
              <span>自动关联 DB 历史单 (auto_attach_db_history)</span>
            </label>

            {jsonSyntaxError ? (
              <div
                role="alert"
                data-testid="json-syntax-error"
                className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
              >
                <AlertTriangle
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-600"
                  strokeWidth={1.75}
                />
                <span>{jsonSyntaxError}</span>
              </div>
            ) : null}
          </div>
        )}
      </fieldset>

      {/* Footer: Idempotency key (engineering view only) & Submit button */}
      <div
        className={cn(
          "flex flex-wrap items-center gap-3 border-t border-slate-200 pt-3",
          isEngineering ? "justify-between" : "justify-end",
        )}
      >
        {isEngineering ? (
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <KeyRound
              className="h-3.5 w-3.5 text-slate-400"
              strokeWidth={1.75}
            />
            <span>Idempotency-Key:</span>
            <code
              data-testid="current-idempotency-key"
              className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-slate-700"
            >
              {idempotencyKey}
            </code>
            {reusingKeyForUnknownResult ? (
              <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-medium text-amber-800">
                下次提交将复用此 Key
              </span>
            ) : null}
          </div>
        ) : null}

        <div className="flex items-center gap-2">
          {isSubmitting && onStop ? (
            <button
              type="button"
              data-testid="stop-audit-btn"
              onClick={onStop}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs font-semibold text-red-800 transition-colors hover:bg-red-100"
            >
              <Square className="h-3 w-3 fill-current" strokeWidth={2} />
              <span>停止审单</span>
            </button>
          ) : null}

          <button
            type="button"
            data-testid="submit-audit-btn"
            disabled={submitDisabled}
            onClick={onSubmit}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md border px-4 py-2 text-xs font-semibold transition-colors",
              submitDisabled
                ? "cursor-not-allowed border-slate-200 bg-slate-100 text-slate-400"
                : "cursor-pointer border-[#1E3A8A] bg-[#1E3A8A] text-white hover:bg-[#172E6E]",
            )}
          >
            {isSubmitting ? (
              <>
                <Loader2
                  className="h-3.5 w-3.5 animate-spin"
                  strokeWidth={1.75}
                />
                <span>正在审单…</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>执行预审</span>
              </>
            )}
          </button>
        </div>
      </div>
    </section>
  );
}
