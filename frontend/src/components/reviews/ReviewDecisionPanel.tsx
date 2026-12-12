import {
  AlertTriangle,
  CheckCircle2,
  Gavel,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Stamp,
  UserCheck,
  XOctagon,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  type ClaimDetailResponse,
  type ClaimOverrideRequest,
  isApiError,
} from "../../api/client.ts";
import {
  DEMO_PERSONAS,
  type DemoPersonaId,
  useViewMode,
} from "../../context/WorkbenchContext.tsx";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import { PolicyChip } from "../PolicyChip.tsx";
import { generateIdempotencyKey } from "../sandbox/sandboxUtils.ts";
import {
  appendReasonPreset,
  formatUtcTimestamp,
  isPurePresetComposition,
  isSelfApproval,
  OVERRIDE_REASON_PRESETS,
  type OverrideDecisionAction,
  validateOverrideReason,
} from "./reviewsUtils.ts";

export interface ReviewDecisionPanelProps {
  selectedClaimId: string;
  detail: ClaimDetailResponse | undefined;
  claimEmployeeId: string | null;
  personaId: DemoPersonaId;
  validClauseIds: ReadonlySet<string>;
  isSubmitting: boolean;
  onSelectClause: (clauseRef: string) => void;
  onSubmitOverride: (params: {
    claimId: string;
    payload: ClaimOverrideRequest;
    idempotencyKey: string;
    ifMatch: string;
  }) => Promise<void>;
  onSyncLatestDetail: () => Promise<void>;
}

export function ReviewDecisionPanel({
  selectedClaimId,
  detail,
  claimEmployeeId,
  personaId,
  validClauseIds,
  isSubmitting,
  onSelectClause,
  onSubmitOverride,
  onSyncLatestDetail,
}: ReviewDecisionPanelProps) {
  const { isEngineering } = useViewMode();
  const [approverId, setApproverId] = useState<string>(personaId);
  const [decision, setDecision] = useState<OverrideDecisionAction>("APPROVE");
  const [overrideReason, setOverrideReason] = useState<string>("");
  const [idempotencyKey, setIdempotencyKey] = useState<string>(() =>
    generateIdempotencyKey(),
  );
  const [submitError, setSubmitError] = useState<unknown>(null);
  const [conflict409Notice, setConflict409Notice] = useState<string | null>(
    null,
  );
  const [conflict412Notice, setConflict412Notice] = useState<string | null>(
    null,
  );
  const [refresh412Error, setRefresh412Error] = useState<string | null>(null);
  const [isRefreshingEtag, setIsRefreshingEtag] = useState<boolean>(false);
  const activeClaimIdRef = useRef<string>(selectedClaimId);
  const submitSeqRef = useRef<number>(0);

  // Sync approverId when topbar demo persona changes
  useEffect(() => {
    setApproverId(personaId);
    setIdempotencyKey(generateIdempotencyKey());
  }, [personaId]);

  // Reset draft, banners, and idempotency key on claim switch
  useEffect(() => {
    activeClaimIdRef.current = selectedClaimId;
    submitSeqRef.current += 1;
    setDecision("APPROVE");
    setOverrideReason("");
    setSubmitError(null);
    setConflict409Notice(null);
    setConflict412Notice(null);
    setRefresh412Error(null);
    setIsRefreshingEtag(false);
    setIdempotencyKey(generateIdempotencyKey());
  }, [selectedClaimId]);

  const trimmedApprover = approverId.trim();
  const sodBlocked = isSelfApproval(trimmedApprover, claimEmployeeId);
  const reasonCheck = validateOverrideReason(overrideReason);

  const overrideRecord = detail?.override_record ?? null;
  const isFinalized =
    overrideRecord !== null ||
    detail?.effective_status === "OVERRIDDEN_APPROVED" ||
    detail?.effective_status === "OVERRIDDEN_REJECTED";
  const isAutoPass = detail?.effective_status === "AUTO_PASS";
  const isPendingReview =
    detail !== undefined &&
    detail.effective_status === "NEEDS_HUMAN_REVIEW" &&
    !isFinalized;

  const apiError = isApiError(submitError) ? submitError : null;
  const isUnknownOutcomeError =
    apiError !== null &&
    (apiError.kind === "timeout" ||
      apiError.kind === "network" ||
      (apiError.status !== null && apiError.status >= 500));

  const canSubmit =
    isPendingReview &&
    !isSubmitting &&
    !sodBlocked &&
    trimmedApprover.length > 0 &&
    reasonCheck.valid &&
    conflict412Notice === null;

  function handleReasonChange(nextReason: string): void {
    setOverrideReason(nextReason);
    setIdempotencyKey(generateIdempotencyKey());
    setSubmitError(null);
  }

  function handleDecisionChange(nextDecision: OverrideDecisionAction): void {
    if (nextDecision === decision) {
      return;
    }
    const previousDecision = decision;
    setDecision(nextDecision);
    if (isPurePresetComposition(overrideReason, previousDecision)) {
      setOverrideReason("");
    }
    setIdempotencyKey(generateIdempotencyKey());
    setSubmitError(null);
  }

  async function executeSubmit(keyToUse: string): Promise<void> {
    if (!detail || !isPendingReview) {
      return;
    }
    const submittedClaimId = selectedClaimId;
    const seq = submitSeqRef.current + 1;
    submitSeqRef.current = seq;

    setSubmitError(null);
    setConflict409Notice(null);
    setConflict412Notice(null);
    setRefresh412Error(null);

    try {
      await onSubmitOverride({
        claimId: detail.claim_id,
        payload: {
          approver_id: trimmedApprover,
          decision,
          override_reason: overrideReason.trim(),
        },
        idempotencyKey: keyToUse,
        ifMatch: detail.etag,
      });
      if (
        activeClaimIdRef.current !== submittedClaimId ||
        submitSeqRef.current !== seq
      ) {
        return;
      }
      setOverrideReason("");
      setIdempotencyKey(generateIdempotencyKey());
    } catch (err) {
      if (
        activeClaimIdRef.current !== submittedClaimId ||
        submitSeqRef.current !== seq
      ) {
        return;
      }
      if (isApiError(err)) {
        if (err.status === 409 && err.code === "OVERRIDE_ALREADY_EXISTS") {
          setConflict409Notice(
            "该单据已由其他审核员完成终审，已自动同步最新终审记录。",
          );
          setSubmitError(null);
          try {
            await onSyncLatestDetail();
          } catch {
            // Keep 409 notice visible if background refresh fails
          }
          return;
        }
        if (err.status === 412 && err.code === "PRECONDITION_FAILED") {
          setConflict412Notice(
            "当前单据版本 (ETag) 已过期，请拉取最新状态核对后再提交。",
          );
          setRefresh412Error(null);
          setSubmitError(null);
          return;
        }
      }
      setSubmitError(err);
    }
  }

  async function handleRefreshLatestEtag(): Promise<void> {
    const refreshClaimId = selectedClaimId;
    const seq = submitSeqRef.current;
    setIsRefreshingEtag(true);
    setRefresh412Error(null);
    try {
      await onSyncLatestDetail();
      if (
        activeClaimIdRef.current !== refreshClaimId ||
        submitSeqRef.current !== seq
      ) {
        return;
      }
      setConflict412Notice(null);
      setRefresh412Error(null);
      setSubmitError(null);
      setIdempotencyKey(generateIdempotencyKey());
    } catch {
      if (
        activeClaimIdRef.current !== refreshClaimId ||
        submitSeqRef.current !== seq
      ) {
        return;
      }
      setRefresh412Error("刷新最新状态失败，请检查连接后重试");
    } finally {
      if (
        activeClaimIdRef.current === refreshClaimId &&
        submitSeqRef.current === seq
      ) {
        setIsRefreshingEtag(false);
      }
    }
  }

  return (
    <section
      aria-label="SoD 职责分离与人工终审决策区"
      data-testid="review-decision-panel"
      className="min-w-0 rounded-lg border border-slate-200 bg-white p-4 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
        <div className="flex items-center gap-2">
          <Gavel className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
          <h2 className="text-sm font-semibold text-slate-900">
            人工终审与 SoD 防护
          </h2>
        </div>
        <span
          data-testid="decision-auth-mode-badge"
          className="rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-900 whitespace-nowrap"
        >
          演示身份 · 未接入认证
        </span>
      </div>

      {/* Demo Identity Switcher & Input (Decision D5) */}
      <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-1">
          <label
            htmlFor="hitl-approver-id-input"
            className="text-xs font-semibold text-slate-800"
          >
            当前审批人 ID（演示身份）
          </label>
          {claimEmployeeId ? (
            <span className="font-mono-ag text-[11px] text-slate-500">
              本单提报人: {sanitizeDisplay(claimEmployeeId)}
            </span>
          ) : null}
        </div>

        <input
          id="hitl-approver-id-input"
          type="text"
          data-testid="approver-id-input"
          value={approverId}
          onChange={(e) => {
            setApproverId(e.target.value);
            setIdempotencyKey(generateIdempotencyKey());
            setSubmitError(null);
          }}
          placeholder="例如 FIN-AUDITOR-01"
          className="font-mono-ag w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-[#1E3A8A] focus:outline-none"
        />

        <div className="flex flex-wrap gap-1.5">
          {DEMO_PERSONAS.map((persona) => (
            <button
              key={persona.id}
              type="button"
              data-testid={`approver-preset-${persona.id}`}
              onClick={() => {
                setApproverId(persona.id);
                setIdempotencyKey(generateIdempotencyKey());
                setSubmitError(null);
              }}
              className={cn(
                "font-mono-ag cursor-pointer rounded border px-2 py-0.5 text-[10px] font-medium transition-colors",
                trimmedApprover.toLowerCase() === persona.id.toLowerCase()
                  ? "border-[#1E3A8A] bg-blue-50 text-[#1E3A8A]"
                  : "border-slate-200 bg-white text-slate-600 hover:bg-slate-100",
              )}
            >
              {persona.label}
            </button>
          ))}
        </div>
      </div>

      {/* 409 Conflict Recovery Banner */}
      {conflict409Notice ? (
        <div
          role="status"
          data-testid="conflict-409-banner"
          className="flex items-start gap-2 rounded-md border border-indigo-300 bg-indigo-50 p-3 text-xs text-indigo-950"
        >
          <ShieldCheck
            className="mt-0.5 h-4 w-4 shrink-0 text-indigo-700"
            strokeWidth={1.75}
          />
          <div className="space-y-0.5">
            <div className="font-semibold">终审冲突已自动同步 (HTTP 409)</div>
            <p className="text-[11px] text-indigo-900">{conflict409Notice}</p>
          </div>
        </div>
      ) : null}

      {/* 412 Stale ETag Recovery Banner */}
      {conflict412Notice ? (
        <div
          role="alert"
          data-testid="conflict-412-banner"
          className="rounded-md border border-amber-300 bg-amber-50 p-3 space-y-2 text-xs text-amber-950"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle
              className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
              strokeWidth={1.75}
            />
            <div className="space-y-0.5">
              <div className="font-semibold">单据版本已过期 (HTTP 412)</div>
              <p className="text-[11px] text-amber-900">{conflict412Notice}</p>
            </div>
          </div>
          {refresh412Error ? (
            <p
              data-testid="refresh-etag-error"
              className="text-[11px] font-medium text-red-700"
            >
              {refresh412Error}
            </p>
          ) : null}
          <button
            type="button"
            data-testid="refresh-etag-btn"
            disabled={isRefreshingEtag}
            onClick={() => {
              void handleRefreshLatestEtag();
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-medium text-amber-900 hover:bg-amber-100 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", isRefreshingEtag && "animate-spin")}
              strokeWidth={1.75}
            />
            <span>拉取最新状态</span>
          </button>
        </div>
      ) : null}

      {/* No claim selected */}
      {!selectedClaimId || !detail ? (
        <div className="rounded-md border border-dashed border-slate-200 bg-[#F8FAFC] p-5 text-center text-xs text-slate-500">
          选中单据后可在此执行人工特批放行或确认退单。
        </div>
      ) : isFinalized && overrideRecord ? (
        /* Immutable Finalized Override Stamp */
        <div
          data-testid="override-stamp"
          data-decision={overrideRecord.decision}
          className={cn(
            "rounded-lg border-2 p-4 space-y-3",
            overrideRecord.decision === "APPROVE"
              ? "border-indigo-300 bg-indigo-50/40"
              : "border-red-300 bg-red-50/40",
          )}
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-200/80 pb-2.5">
            <div className="flex items-center gap-2">
              <Stamp
                className={cn(
                  "h-4 w-4 shrink-0",
                  overrideRecord.decision === "APPROVE"
                    ? "text-indigo-700"
                    : "text-red-700",
                )}
                strokeWidth={1.75}
              />
              <span className="text-xs font-bold tracking-wide text-slate-900">
                人工终审印章（不可篡改）
              </span>
            </div>
            <span
              data-testid="stamp-decision-badge"
              className={cn(
                "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold",
                overrideRecord.decision === "APPROVE"
                  ? "border-indigo-300 bg-indigo-100 text-indigo-900"
                  : "border-red-300 bg-red-100 text-red-900",
              )}
            >
              {overrideRecord.decision === "APPROVE" ? (
                <>
                  <UserCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>特批放行 · APPROVE</span>
                </>
              ) : (
                <>
                  <XOctagon className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>确认退单 · REJECT</span>
                </>
              )}
            </span>
          </div>

          <dl className="space-y-2 text-xs">
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500">终审审批人</dt>
              <dd
                data-testid="stamp-approver-id"
                className="font-mono-ag font-semibold text-slate-900"
              >
                {sanitizeDisplay(overrideRecord.approver_id)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500">服务端裁决时间</dt>
              <dd
                data-testid="stamp-decided-at"
                className="font-mono-ag text-[11px] text-slate-800 tabular-nums"
              >
                {formatUtcTimestamp(overrideRecord.decided_at)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500">账本落盘时间</dt>
              <dd
                data-testid="stamp-logged-at"
                className="font-mono-ag text-[11px] text-slate-800 tabular-nums"
              >
                {formatUtcTimestamp(overrideRecord.logged_at)}
              </dd>
            </div>
            {overrideRecord.event_id ? (
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500">审计事件 ID</dt>
                <dd className="font-mono-ag text-[11px] text-slate-600">
                  {sanitizeDisplay(overrideRecord.event_id)}
                </dd>
              </div>
            ) : null}
            <div className="space-y-1 pt-1">
              <dt className="text-slate-500">终审理由</dt>
              <dd
                data-testid="stamp-override-reason"
                className="rounded-md border border-slate-200 bg-white p-2.5 text-xs leading-relaxed text-slate-800 break-words [overflow-wrap:anywhere]"
              >
                {sanitizeDisplay(overrideRecord.override_reason)}
              </dd>
            </div>
            <div className="space-y-1 pt-1">
              <dt className="text-slate-500">原触发条款快照</dt>
              <dd
                data-testid="stamp-policy-refs"
                className="flex flex-wrap gap-1"
              >
                {(overrideRecord.original_policy_refs ?? []).length === 0 ? (
                  <span className="text-[11px] text-slate-400">—</span>
                ) : (
                  overrideRecord.original_policy_refs.map((ref) => (
                    <PolicyChip
                      key={ref}
                      clauseRef={ref}
                      validClauseIds={validClauseIds}
                      onSelect={onSelectClause}
                    />
                  ))
                )}
              </dd>
            </div>
          </dl>
        </div>
      ) : isAutoPass ? (
        <div
          data-testid="decision-autopass-notice"
          className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900"
        >
          <CheckCircle2
            className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700"
            strokeWidth={1.75}
          />
          <div>
            <div className="font-semibold">本单已自动合规放行 (AUTO_PASS)</div>
            <p className="mt-0.5 text-[11px] text-emerald-800">
              仅处于待人工复核 (NEEDS_HUMAN_REVIEW)
              状态的单据支持人工特批或退单。
            </p>
          </div>
        </div>
      ) : (
        /* Pending Review Override Form */
        <form
          data-testid="override-form"
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (canSubmit) {
              void executeSubmit(idempotencyKey);
            }
          }}
        >
          {/* Real-time SoD Self-Approval Guard */}
          {sodBlocked ? (
            <div
              role="alert"
              data-testid="sod-block-banner"
              className="flex items-start gap-2 rounded-md border border-red-300 bg-red-50 p-3 text-xs text-red-950"
            >
              <ShieldAlert
                className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
                strokeWidth={1.75}
              />
              <div className="space-y-0.5">
                <div className="font-semibold">
                  SoD 职责分离拦截：严禁提报员工自审自批
                </div>
                <p className="text-[11px] text-red-900">
                  当前审批人{" "}
                  <span className="font-mono-ag font-semibold">
                    {sanitizeDisplay(trimmedApprover)}
                  </span>{" "}
                  与本单提报人{" "}
                  <span className="font-mono-ag font-semibold">
                    {sanitizeDisplay(claimEmployeeId ?? "")}
                  </span>{" "}
                  相同，已禁用提交按钮。请切换其他审批人身份后继续。
                </p>
              </div>
            </div>
          ) : null}

          {/* Decision Radio Buttons */}
          <fieldset className="space-y-1.5">
            <legend className="text-xs font-semibold text-slate-800">
              人工终审结论
            </legend>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                data-testid="decision-approve-btn"
                aria-pressed={decision === "APPROVE"}
                onClick={() => handleDecisionChange("APPROVE")}
                className={cn(
                  "flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-3 py-2 text-xs font-semibold transition-colors",
                  decision === "APPROVE"
                    ? "border-indigo-600 bg-indigo-50 text-indigo-900"
                    : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50",
                )}
              >
                <UserCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>特批放行</span>
              </button>
              <button
                type="button"
                data-testid="decision-reject-btn"
                aria-pressed={decision === "REJECT"}
                onClick={() => handleDecisionChange("REJECT")}
                className={cn(
                  "flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-3 py-2 text-xs font-semibold transition-colors",
                  decision === "REJECT"
                    ? "border-red-600 bg-red-50 text-red-900"
                    : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50",
                )}
              >
                <XOctagon className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>确认退单</span>
              </button>
            </div>
          </fieldset>

          {/* Override Reason Input */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <label
                htmlFor="hitl-override-reason"
                className="font-semibold text-slate-800"
              >
                终审理由（必填）
              </label>
              <span
                data-testid="override-reason-length"
                className="font-mono-ag text-[10px] text-slate-500 tabular-nums"
              >
                有效字符 {reasonCheck.effectiveLength}
              </span>
            </div>
            <div
              data-testid="reason-presets-group"
              className="flex flex-wrap gap-1.5"
            >
              {OVERRIDE_REASON_PRESETS[decision].map((preset, index) => {
                const isIncluded = overrideReason.includes(preset);
                return (
                  <button
                    key={preset}
                    type="button"
                    data-testid={`reason-preset-${index}`}
                    onClick={() => {
                      const { nextReason, changed } = appendReasonPreset(
                        overrideReason,
                        preset,
                      );
                      if (changed) {
                        handleReasonChange(nextReason);
                      }
                    }}
                    className={cn(
                      "cursor-pointer rounded-full border px-2 py-0.5 text-[11px] transition-colors",
                      isIncluded
                        ? decision === "APPROVE"
                          ? "border-indigo-300 bg-indigo-50 text-indigo-800"
                          : "border-red-300 bg-red-50 text-red-800"
                        : "border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 hover:bg-slate-100 hover:text-slate-900",
                    )}
                  >
                    + {preset}
                  </button>
                );
              })}
            </div>
            <textarea
              id="hitl-override-reason"
              data-testid="override-reason-input"
              rows={4}
              value={overrideReason}
              onChange={(e) => handleReasonChange(e.target.value)}
              placeholder="请填写实质审批依据（至少 4 个非空白有效字符，不能为纯数字或纯标点）…"
              className="w-full rounded-md border border-slate-300 bg-white p-2.5 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
            />
            {overrideReason.length > 0 &&
            !reasonCheck.valid &&
            reasonCheck.message ? (
              <p
                data-testid="override-reason-hint"
                className="text-[11px] text-amber-700"
              >
                {reasonCheck.message}
              </p>
            ) : (
              <p className="text-[11px] text-slate-500">
                需至少 4
                个非空白有效字符，不能为纯数字或纯标点，且审批理由不支持换行符或控制字符。
              </p>
            )}
          </div>

          {/* Unknown Outcome Retry Banner (preserves Idempotency-Key) */}
          {isUnknownOutcomeError && apiError ? (
            <div
              role="alert"
              data-testid="override-unknown-outcome-banner"
              className="rounded-md border border-amber-300 bg-amber-50 p-3 space-y-2 text-xs text-amber-950"
            >
              <div className="font-semibold">
                请求超时或网络异常，结果未知——重试将复用同一幂等键，不会重复入账
              </div>
              <p className="text-[11px] text-amber-900">
                {sanitizeDisplay(apiError.message)}
              </p>
              <button
                type="button"
                data-testid="retry-override-same-key-btn"
                disabled={isSubmitting}
                onClick={() => {
                  void executeSubmit(idempotencyKey);
                }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-medium text-amber-900 hover:bg-amber-100"
              >
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>复用幂等键重试</span>
              </button>
            </div>
          ) : null}

          {/* Other structured errors (403 SELF_APPROVAL_FORBIDDEN fallback, 404, 422, etc.) */}
          {submitError !== null && !isUnknownOutcomeError ? (
            <ErrorBanner error={submitError} />
          ) : null}

          {/* Submit Button */}
          <button
            type="submit"
            data-testid="submit-override-btn"
            disabled={!canSubmit}
            className={cn(
              "flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-semibold text-white transition-colors disabled:cursor-not-allowed disabled:opacity-50",
              decision === "APPROVE"
                ? "bg-[#1E3A8A] hover:bg-blue-900"
                : "bg-red-700 hover:bg-red-800",
            )}
          >
            <Gavel className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>
              {isSubmitting
                ? "正在写入不可篡改审计账本…"
                : decision === "APPROVE"
                  ? "提交人工特批放行"
                  : "提交人工确认退单"}
            </span>
          </button>

          {isEngineering ? (
            <div
              data-testid="decision-tech-meta"
              className="font-mono-ag flex items-center justify-between text-[10px] text-slate-400"
            >
              <span className="truncate">
                If-Match: {sanitizeDisplay(detail.etag)}
              </span>
              <span className="shrink-0 ml-2">
                Idem: {idempotencyKey.slice(0, 8)}
              </span>
            </div>
          ) : null}
        </form>
      )}
    </section>
  );
}
