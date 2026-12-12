import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useMemo,
  useState,
} from "react";
import {
  type AuditGuardApiClient,
  apiClient,
  type PolicyResponse,
  type SystemStatusResponse,
} from "../api/client.ts";
import {
  type BffConnectionState,
  usePolicy,
  useSystemStatus,
} from "../api/queries.ts";

export type ViewMode = "business" | "engineering";

export const VIEW_MODE_STORAGE_KEY = "auditguard.view_mode";

function readStoredViewMode(): ViewMode {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return "business";
    }
    const raw = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY);
    if (raw === "business" || raw === "engineering") {
      return raw;
    }
  } catch {
    // Ignore storage access errors (private browsing, sandboxed iframe, etc.)
  }
  return "business";
}

function writeStoredViewMode(mode: ViewMode): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, mode);
    }
  } catch {
    // Ignore storage quota or access errors
  }
}

export type DemoPersonaId = "FIN-AUDITOR-01" | "FIN-DIRECTOR-01" | "EMP-201";

export interface DemoPersonaOption {
  id: DemoPersonaId;
  label: string;
  roleDescription: string;
}

export const DEMO_PERSONAS: readonly DemoPersonaOption[] = [
  {
    id: "FIN-AUDITOR-01",
    label: "FIN-AUDITOR-01",
    roleDescription: "财务合规专员",
  },
  {
    id: "FIN-DIRECTOR-01",
    label: "FIN-DIRECTOR-01",
    roleDescription: "财务总监",
  },
  {
    id: "EMP-201",
    label: "EMP-201",
    roleDescription: "模拟提报员工 (SoD 演示)",
  },
];

export interface WorkbenchContextValue {
  client: AuditGuardApiClient;
  personaId: DemoPersonaId;
  setPersonaId: (id: DemoPersonaId) => void;
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  activeClauseRef: string | null;
  openClause: (clauseRef: string) => void;
  closeClause: () => void;
  connectionState: BffConnectionState;
  systemStatus: SystemStatusResponse | undefined;
  systemStatusLoading: boolean;
  systemStatusError: unknown;
  refetchSystemStatus: () => void;
  policy: PolicyResponse | undefined;
  policyLoading: boolean;
  policyError: unknown;
  refetchPolicy: () => void;
  validClauseIds: ReadonlySet<string>;
}

const WorkbenchContext = createContext<WorkbenchContextValue | null>(null);

export interface WorkbenchProviderProps {
  client?: AuditGuardApiClient;
  children: ReactNode;
}

export function WorkbenchProvider({
  client = apiClient,
  children,
}: WorkbenchProviderProps) {
  const [personaId, setPersonaId] = useState<DemoPersonaId>("FIN-AUDITOR-01");
  const [viewMode, setViewModeState] = useState<ViewMode>(() =>
    readStoredViewMode(),
  );
  const [activeClauseRef, setActiveClauseRef] = useState<string | null>(null);

  const setViewMode = useCallback((mode: ViewMode) => {
    const next: ViewMode = mode === "engineering" ? "engineering" : "business";
    setViewModeState(next);
    writeStoredViewMode(next);
  }, []);

  const statusQuery = useSystemStatus(client);
  const policyVersion = statusQuery.data?.policy_version;
  const policyQuery = usePolicy(policyVersion, client);

  const validClauseIds = useMemo(() => {
    const ids = policyQuery.data?.valid_clause_ids ?? [];
    return new Set<string>(ids);
  }, [policyQuery.data?.valid_clause_ids]);

  const openClause = useCallback(
    (clauseRef: string) => {
      if (!validClauseIds.has(clauseRef)) {
        return;
      }
      setActiveClauseRef(clauseRef);
    },
    [validClauseIds],
  );

  const closeClause = useCallback(() => {
    setActiveClauseRef(null);
  }, []);

  const refetchSystemStatus = useCallback(() => {
    void statusQuery.refetch();
  }, [statusQuery]);

  const refetchPolicy = useCallback(() => {
    void policyQuery.refetch();
  }, [policyQuery]);

  const value = useMemo<WorkbenchContextValue>(
    () => ({
      client,
      personaId,
      setPersonaId,
      viewMode,
      setViewMode,
      activeClauseRef,
      openClause,
      closeClause,
      connectionState: statusQuery.connectionState,
      systemStatus: statusQuery.data,
      systemStatusLoading: statusQuery.isPending,
      systemStatusError: statusQuery.error,
      refetchSystemStatus,
      policy: policyQuery.data,
      policyLoading:
        policyQuery.isPending && policyQuery.fetchStatus === "fetching",
      policyError: policyQuery.error,
      refetchPolicy,
      validClauseIds,
    }),
    [
      client,
      personaId,
      viewMode,
      setViewMode,
      activeClauseRef,
      openClause,
      closeClause,
      statusQuery.connectionState,
      statusQuery.data,
      statusQuery.isPending,
      statusQuery.error,
      refetchSystemStatus,
      policyQuery.data,
      policyQuery.isPending,
      policyQuery.fetchStatus,
      policyQuery.error,
      refetchPolicy,
      validClauseIds,
    ],
  );

  return (
    <WorkbenchContext.Provider value={value}>
      {children}
    </WorkbenchContext.Provider>
  );
}

export function useWorkbench(): WorkbenchContextValue {
  const ctx = useContext(WorkbenchContext);
  if (!ctx) {
    throw new Error("useWorkbench must be used within WorkbenchProvider");
  }
  return ctx;
}

const FALLBACK_SET_VIEW_MODE = (_mode: ViewMode): void => {};

export function useViewMode(): {
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  isEngineering: boolean;
} {
  const ctx = useContext(WorkbenchContext);
  if (!ctx) {
    return {
      viewMode: "business",
      setViewMode: FALLBACK_SET_VIEW_MODE,
      isEngineering: false,
    };
  }
  return {
    viewMode: ctx.viewMode,
    setViewMode: ctx.setViewMode,
    isEngineering: ctx.viewMode === "engineering",
  };
}
