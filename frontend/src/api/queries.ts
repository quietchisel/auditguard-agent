import {
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  type AuditGuardApiClient,
  type AuditLogListResponse,
  type AuditLogsQueryParams,
  apiClient,
  type ClaimAuditRequest,
  type ClaimAuditResponse,
  type ClaimDetailResponse,
  type ClaimListResponse,
  type ClaimOverrideRequest,
  type ClaimOverrideResponse,
  type ClaimsQueryParams,
  type EvalReportDocument,
  type EvalReportListResponse,
  type EvalRunCreateRequest,
  type EvalRunDetailResponse,
  type EvalRunListResponse,
  type EvalRunResumeRequest,
  type EvalRunsQueryParams,
  type PolicyClauseResponse,
  type PolicyResponse,
  type SystemPresetsResponse,
  type SystemStatusResponse,
  shouldRetryApiError,
} from "./client.ts";

export const SYSTEM_STATUS_POLL_INTERVAL_MS = 15_000;
export const MAX_BACKOFF_DELAY_MS = 30_000;

export type BffConnectionState = "connected" | "reconnecting" | "offline";

export const queryKeys = {
  systemStatus: () => ["system", "status"] as const,
  systemPresets: () => ["system", "presets"] as const,
  policy: (version: string) => ["policies", version] as const,
  policyClause: (version: string, clauseRef: string) =>
    ["policies", version, "clauses", clauseRef] as const,
  claimsPrefix: ["claims"] as const,
  claims: (params?: ClaimsQueryParams) => ["claims", params ?? {}] as const,
  claimDetail: (claimId: string) => ["claimDetail", claimId] as const,
  auditLogs: (params?: AuditLogsQueryParams) =>
    ["auditLogs", params ?? {}] as const,
  claimAuditTimeline: (claimId: string) =>
    ["auditLogs", "timeline", claimId] as const,
  evalReports: () => ["evals", "reports"] as const,
  evalReport: (reportId: string) => ["evals", "reports", reportId] as const,
  evalRuns: (params?: EvalRunsQueryParams) =>
    ["evals", "runs", params ?? {}] as const,
  evalRun: (jobId: string) => ["evals", "runs", jobId] as const,
};

/**
 * Exponential backoff for health probe retries: 1s, 2s, 4s, 8s, 16s capped at 30s.
 */
export function computeHealthRetryDelay(attemptIndex: number): number {
  const delay = 1000 * 2 ** Math.max(0, attemptIndex);
  return Math.min(delay, MAX_BACKOFF_DELAY_MS);
}

/**
 * Standard retry gate: never retries 4xx or retryable===false backend errors.
 */
export function defaultQueryRetry(
  failureCount: number,
  error: unknown,
): boolean {
  if (!shouldRetryApiError(error)) {
    return false;
  }
  return failureCount < 2;
}

/**
 * Maps TanStack Query state for /api/v1/system/status into 3-state BFF health.
 */
export function deriveBffConnectionState(state: {
  status: "pending" | "error" | "success";
  fetchStatus: "fetching" | "paused" | "idle";
  failureCount: number;
}): BffConnectionState {
  if (state.status === "success" && state.failureCount === 0) {
    return "connected";
  }
  if (
    state.fetchStatus === "fetching" &&
    (state.status === "error" || state.failureCount > 0)
  ) {
    return "reconnecting";
  }
  if (state.status === "pending") {
    return "reconnecting";
  }
  return "offline";
}

export function useSystemStatus(
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<SystemStatusResponse> & {
  connectionState: BffConnectionState;
} {
  const query = useQuery({
    queryKey: queryKeys.systemStatus(),
    queryFn: ({ signal }) => client.getSystemStatus(signal),
    refetchInterval: SYSTEM_STATUS_POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
    retry: (failureCount, error) => {
      if (!shouldRetryApiError(error)) {
        return false;
      }
      return failureCount < 4;
    },
    retryDelay: computeHealthRetryDelay,
  });

  const connectionState = deriveBffConnectionState({
    status: query.status,
    fetchStatus: query.fetchStatus,
    failureCount: query.failureCount,
  });

  return {
    ...query,
    connectionState,
  };
}

export function usePolicy(
  version: string | undefined,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<PolicyResponse> {
  return useQuery({
    queryKey: queryKeys.policy(version ?? ""),
    queryFn: ({ signal }) => client.getPolicy(version ?? "", signal),
    enabled: Boolean(version),
    staleTime: Number.POSITIVE_INFINITY,
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function usePolicyClause(
  version: string | undefined,
  clauseRef: string | undefined,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<PolicyClauseResponse> {
  return useQuery({
    queryKey: queryKeys.policyClause(version ?? "", clauseRef ?? ""),
    queryFn: ({ signal }) =>
      client.getPolicyClause(version ?? "", clauseRef ?? "", signal),
    enabled: Boolean(version && clauseRef),
    staleTime: Number.POSITIVE_INFINITY,
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useSystemPresets(
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<SystemPresetsResponse> {
  return useQuery({
    queryKey: queryKeys.systemPresets(),
    queryFn: ({ signal }) => client.getSystemPresets(signal),
    staleTime: 60_000,
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useClaims(
  params?: ClaimsQueryParams,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<ClaimListResponse> {
  return useQuery({
    queryKey: queryKeys.claims(params),
    queryFn: ({ signal }) => client.getClaims(params, signal),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useClaimDetail(
  claimId: string | undefined,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<ClaimDetailResponse> {
  return useQuery({
    queryKey: queryKeys.claimDetail(claimId ?? ""),
    queryFn: ({ signal }) => client.getClaim(claimId ?? "", signal),
    enabled: Boolean(claimId),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export interface OverrideClaimVariables {
  claimId: string;
  payload: ClaimOverrideRequest;
  idempotencyKey: string;
  ifMatch: string;
  signal?: AbortSignal;
}

export function useOverrideClaimMutation(
  client: AuditGuardApiClient = apiClient,
): UseMutationResult<ClaimOverrideResponse, Error, OverrideClaimVariables> {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({
      claimId,
      payload,
      idempotencyKey,
      ifMatch,
      signal,
    }: OverrideClaimVariables) =>
      client.overrideClaim(claimId, payload, {
        idempotencyKey,
        ifMatch,
        signal,
      }),
    retry: false,
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({ queryKey: ["claims"] });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.claimDetail(variables.claimId),
      });
      void queryClient.invalidateQueries({ queryKey: ["auditLogs"] });
    },
  });
}

export interface AuditClaimVariables {
  body: ClaimAuditRequest;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export function useAuditClaim(
  client: AuditGuardApiClient = apiClient,
): UseMutationResult<ClaimAuditResponse, Error, AuditClaimVariables> {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ body, idempotencyKey, signal }: AuditClaimVariables) =>
      client.auditClaim(body, { idempotencyKey, signal }),
    retry: false,
    onSuccess: (data) => {
      if (data.queued_for_review) {
        void queryClient.invalidateQueries({ queryKey: ["claims"] });
      }
    },
  });
}

export function useAuditLogs(
  params?: AuditLogsQueryParams,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<AuditLogListResponse> {
  return useQuery({
    queryKey: queryKeys.auditLogs(params),
    queryFn: ({ signal }) => client.getAuditLogs(params, signal),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useClaimAuditTimeline(
  claimId: string | undefined,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<AuditLogListResponse> {
  const normalizedClaimId = claimId?.trim() ?? "";
  return useQuery({
    queryKey: queryKeys.claimAuditTimeline(normalizedClaimId),
    queryFn: ({ signal }) =>
      client.getAuditLogs(
        {
          claim_id: normalizedClaimId,
          page: 1,
          page_size: 100,
        },
        signal,
      ),
    enabled: normalizedClaimId.length > 0,
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useEvalReports(
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<EvalReportListResponse> {
  return useQuery({
    queryKey: queryKeys.evalReports(),
    queryFn: ({ signal }) => client.getEvalReports(signal),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useEvalReport(
  reportId: string | undefined,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<EvalReportDocument> {
  return useQuery({
    queryKey: queryKeys.evalReport(reportId ?? ""),
    queryFn: ({ signal }) => client.getEvalReport(reportId ?? "", signal),
    enabled: Boolean(reportId),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useEvalRuns(
  params?: EvalRunsQueryParams,
  client: AuditGuardApiClient = apiClient,
): UseQueryResult<EvalRunListResponse> {
  return useQuery({
    queryKey: queryKeys.evalRuns(params),
    queryFn: ({ signal }) => client.getEvalRuns(params, signal),
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useEvalRun(
  jobId: string | undefined,
  client: AuditGuardApiClient = apiClient,
  options?: { enabled?: boolean; refetchInterval?: number | false },
): UseQueryResult<EvalRunDetailResponse> {
  return useQuery({
    queryKey: queryKeys.evalRun(jobId ?? ""),
    queryFn: ({ signal }) => client.getEvalRun(jobId ?? "", signal),
    enabled: options?.enabled ?? Boolean(jobId),
    refetchInterval: options?.refetchInterval ?? false,
    refetchIntervalInBackground: false,
    retry: (failureCount, error) => defaultQueryRetry(failureCount, error),
  });
}

export function useStartEvalRun(
  client: AuditGuardApiClient = apiClient,
): UseMutationResult<EvalRunDetailResponse, Error, EvalRunCreateRequest> {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (payload: EvalRunCreateRequest) => client.startEvalRun(payload),
    retry: false,
    onSuccess: (data) => {
      queryClient.setQueryData(queryKeys.evalRun(data.job_id), data);
      void queryClient.invalidateQueries({ queryKey: ["evals", "runs"] });
    },
  });
}

export function useCancelEvalRun(
  client: AuditGuardApiClient = apiClient,
): UseMutationResult<EvalRunDetailResponse, Error, string> {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (jobId: string) => client.cancelEvalRun(jobId),
    retry: false,
    onSuccess: (data) => {
      queryClient.setQueryData(queryKeys.evalRun(data.job_id), data);
      void queryClient.invalidateQueries({ queryKey: ["evals", "runs"] });
      void queryClient.invalidateQueries({ queryKey: ["evals", "reports"] });
    },
  });
}

export interface ResumeEvalRunVariables {
  jobId: string;
  payload?: EvalRunResumeRequest;
}

export function useResumeEvalRun(
  client: AuditGuardApiClient = apiClient,
): UseMutationResult<EvalRunDetailResponse, Error, ResumeEvalRunVariables> {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ jobId, payload }: ResumeEvalRunVariables) =>
      client.resumeEvalRun(jobId, payload),
    retry: false,
    onSuccess: (data) => {
      queryClient.setQueryData(queryKeys.evalRun(data.job_id), data);
      void queryClient.invalidateQueries({ queryKey: ["evals", "runs"] });
      void queryClient.invalidateQueries({ queryKey: ["evals", "reports"] });
    },
  });
}
