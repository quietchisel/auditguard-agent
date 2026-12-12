import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo } from "react";
import { useSearchParams } from "react-router";
import type { ClaimOverrideRequest } from "../api/client.ts";
import {
  useClaimDetail,
  useClaims,
  useOverrideClaimMutation,
} from "../api/queries.ts";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { ReviewDecisionPanel } from "../components/reviews/ReviewDecisionPanel.tsx";
import { ReviewEvidencePanel } from "../components/reviews/ReviewEvidencePanel.tsx";
import { ReviewQueuePanel } from "../components/reviews/ReviewQueuePanel.tsx";
import {
  buildClaimsQueryParams,
  isInteractiveKeyboardTarget,
  parseReviewsSearchParams,
  type ReviewsUrlState,
  resolveClaimEmployeeId,
  serializeReviewsSearchParams,
} from "../components/reviews/reviewsUtils.ts";
import { useViewMode, useWorkbench } from "../context/WorkbenchContext.tsx";

function ReviewsWorkbenchContent() {
  const { client, personaId, validClauseIds, openClause } = useWorkbench();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const urlState = useMemo(
    () => parseReviewsSearchParams(searchParams),
    [searchParams],
  );

  const updateUrlState = useCallback(
    (patch: Partial<ReviewsUrlState>, replace: boolean = false) => {
      setSearchParams(
        (prev) => {
          const current = parseReviewsSearchParams(prev);
          const merged: ReviewsUrlState = { ...current, ...patch };
          return serializeReviewsSearchParams(merged);
        },
        { replace },
      );
    },
    [setSearchParams],
  );

  const claimsQueryParams = useMemo(
    () => buildClaimsQueryParams(urlState),
    [urlState],
  );
  const claimsQuery = useClaims(claimsQueryParams, client);
  const items = claimsQuery.data?.items ?? [];

  // Auto-select first item on current page ONLY when URL has no claimId
  useEffect(() => {
    if (!urlState.claimId && items.length > 0 && items[0]) {
      updateUrlState({ claimId: items[0].claim_id }, true);
    }
  }, [urlState.claimId, items, updateUrlState]);

  // Focus-safe J/K keyboard navigation across current page items
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      if (event.ctrlKey || event.metaKey || event.altKey) {
        return;
      }
      if (
        event.key !== "j" &&
        event.key !== "J" &&
        event.key !== "k" &&
        event.key !== "K"
      ) {
        return;
      }
      if (isInteractiveKeyboardTarget(event.target, document.activeElement)) {
        return;
      }
      if (items.length === 0) {
        return;
      }

      const currentIndex = items.findIndex(
        (item) => item.claim_id === urlState.claimId,
      );
      let nextIndex = 0;
      if (event.key === "j" || event.key === "J") {
        nextIndex =
          currentIndex < 0 ? 0 : Math.min(items.length - 1, currentIndex + 1);
      } else {
        nextIndex = currentIndex < 0 ? 0 : Math.max(0, currentIndex - 1);
      }
      const nextItem = items[nextIndex];
      if (nextItem && nextItem.claim_id !== urlState.claimId) {
        event.preventDefault();
        updateUrlState({ claimId: nextItem.claim_id });
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [items, urlState.claimId, updateUrlState]);

  const selectedSummaryItem = useMemo(
    () => items.find((item) => item.claim_id === urlState.claimId),
    [items, urlState.claimId],
  );

  const detailQuery = useClaimDetail(urlState.claimId || undefined, client);
  const overrideMutation = useOverrideClaimMutation(client);

  const claimEmployeeId = useMemo(
    () => resolveClaimEmployeeId(detailQuery.data, selectedSummaryItem),
    [detailQuery.data, selectedSummaryItem],
  );

  const handleSelectClaim = useCallback(
    (claimId: string) => {
      updateUrlState({ claimId });
    },
    [updateUrlState],
  );

  const handleUpdateFilters = useCallback(
    (patch: Partial<Omit<ReviewsUrlState, "claimId">>) => {
      updateUrlState(patch);
    },
    [updateUrlState],
  );

  const handleSubmitOverride = useCallback(
    async (params: {
      claimId: string;
      payload: ClaimOverrideRequest;
      idempotencyKey: string;
      ifMatch: string;
    }) => {
      await overrideMutation.mutateAsync(params);
    },
    [overrideMutation],
  );

  const handleSyncLatestDetail = useCallback(async () => {
    await detailQuery.refetch({ throwOnError: true });
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["claims"] }),
      queryClient.invalidateQueries({ queryKey: ["auditLogs"] }),
    ]);
  }, [detailQuery, queryClient]);

  return (
    <div
      data-testid="hitl-workbench-grid"
      className="grid grid-cols-1 gap-4 md:grid-cols-12 md:items-start xl:min-h-0 xl:flex-1 xl:items-stretch xl:overflow-hidden"
    >
      {/* Left Column: Queue & Filters */}
      <div className="min-w-0 md:col-span-4 md:row-span-2 xl:col-span-3 xl:row-span-1 xl:min-h-0 xl:overflow-y-auto">
        <ErrorBoundary panelTitle="复核队列">
          <ReviewQueuePanel
            urlState={urlState}
            data={claimsQuery.data}
            isPending={claimsQuery.isPending}
            isFetching={claimsQuery.isFetching}
            error={claimsQuery.error}
            validClauseIds={validClauseIds}
            onSelectClause={openClause}
            onSelectClaim={handleSelectClaim}
            onUpdateFilters={handleUpdateFilters}
            onRefresh={() => {
              void claimsQuery.refetch();
            }}
          />
        </ErrorBoundary>
      </div>

      {/* Middle Column: AI Audit Evidence Chain & SplitWindowChart */}
      <div className="min-w-0 md:col-span-8 xl:col-span-5 xl:min-h-0 xl:overflow-y-auto">
        <ErrorBoundary panelTitle="AI 审单证据链">
          <ReviewEvidencePanel
            selectedClaimId={urlState.claimId}
            summaryItem={selectedSummaryItem}
            detail={detailQuery.data}
            isPending={detailQuery.isPending}
            error={detailQuery.error}
            validClauseIds={validClauseIds}
            onSelectClause={openClause}
            onRetry={() => {
              void detailQuery.refetch();
            }}
          />
        </ErrorBoundary>
      </div>

      {/* Right Column: SoD Guard, Override Form / Stamp, 409/412 Recovery */}
      <div className="min-w-0 md:col-span-8 xl:col-span-4 xl:min-h-0 xl:overflow-y-auto">
        <ErrorBoundary panelTitle="人工终审决策区">
          <ReviewDecisionPanel
            selectedClaimId={urlState.claimId}
            detail={detailQuery.data}
            claimEmployeeId={claimEmployeeId}
            personaId={personaId}
            validClauseIds={validClauseIds}
            isSubmitting={
              overrideMutation.isPending &&
              overrideMutation.variables?.claimId === urlState.claimId
            }
            onSelectClause={openClause}
            onSubmitOverride={handleSubmitOverride}
            onSyncLatestDetail={handleSyncLatestDetail}
          />
        </ErrorBoundary>
      </div>
    </div>
  );
}

export function ReviewsPage() {
  const { isEngineering } = useViewMode();

  return (
    <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-4 xl:h-full xl:min-h-0 xl:overflow-hidden">
      <div className="shrink-0">
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          {isEngineering
            ? "分屏复核工作台 (HITL Review Workbench)"
            : "分屏复核工作台"}
        </h1>
        <p className="text-xs text-slate-500">
          {isEngineering
            ? "三栏对照审查 AI 证据链、制度条款与 3 日拆单窗口，严格执行 SoD 职责分离、强 ETag 乐观锁与幂等终审留痕。"
            : "针对 AI 拦截单据核验制度条款并做出终审裁决。"}
        </p>
      </div>

      <ReviewsWorkbenchContent />
    </div>
  );
}
