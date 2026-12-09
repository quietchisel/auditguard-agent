import { useCallback, useMemo, useState } from "react";
import {
  type ClaimAuditRequest,
  isApiError,
  type SystemPresetItem,
} from "../../api/client.ts";
import { useAuditClaim, useSystemPresets } from "../../api/queries.ts";
import { useWorkbench } from "../../context/WorkbenchContext.tsx";
import {
  AuditInputPanel,
  type AuditRunMode,
  type EditorMode,
} from "./AuditInputPanel.tsx";
import { AuditResultPanel } from "./AuditResultPanel.tsx";
import { PresetsBar } from "./PresetsBar.tsx";
import {
  createDefaultFormState,
  createEmptyHistoryRow,
  formatJsonPretty,
  formStateToRawClaim,
  generateIdempotencyKey,
  type HistoricalClaimRow,
  parseRawJsonPayload,
  rawClaimToFormState,
  rawHistoryToRows,
  rowsToRawHistory,
  type SandboxFormState,
} from "./sandboxUtils.ts";

export function AuditSandboxSection() {
  const { client, systemStatus, validClauseIds, openClause } = useWorkbench();
  const presetsQuery = useSystemPresets(client);
  const auditMutation = useAuditClaim(client);

  const liveModeAvailable = systemStatus?.live_mode_available === true;

  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [editorMode, setEditorMode] = useState<EditorMode>("form");
  const [auditMode, setAuditMode] = useState<AuditRunMode>("mock");
  const [autoAttachDbHistory, setAutoAttachDbHistory] = useState<boolean>(true);

  const [formState, setFormState] = useState<SandboxFormState>(() =>
    createDefaultFormState(),
  );
  const [historicalRows, setHistoricalRows] = useState<HistoricalClaimRow[]>(
    [],
  );

  const [rawClaimJson, setRawClaimJson] = useState<string>(() =>
    formatJsonPretty(formStateToRawClaim(createDefaultFormState())),
  );
  const [historicalJson, setHistoricalJson] = useState<string>("");

  const [idempotencyKey, setIdempotencyKey] = useState<string>(() =>
    generateIdempotencyKey(),
  );
  const [reusingKeyForUnknownResult, setReusingKeyForUnknownResult] =
    useState<boolean>(false);

  const effectiveAuditMode: AuditRunMode = liveModeAvailable
    ? auditMode
    : "mock";

  const rotateIdempotencyKey = useCallback(() => {
    setIdempotencyKey(generateIdempotencyKey());
    setReusingKeyForUnknownResult(false);
  }, []);

  const parsedJsonResult = useMemo(() => {
    if (editorMode !== "json") {
      return null;
    }
    return parseRawJsonPayload(rawClaimJson, historicalJson);
  }, [editorMode, rawClaimJson, historicalJson]);

  const jsonSyntaxError =
    parsedJsonResult && !parsedJsonResult.ok ? parsedJsonResult.error : null;

  const handleSelectPreset = useCallback(
    (preset: SystemPresetItem) => {
      const nextForm = rawClaimToFormState(preset.raw_claim);
      const nextHistory = rawHistoryToRows(preset.historical_claims);

      setActivePresetId(preset.case_id);
      setFormState(nextForm);
      setHistoricalRows(nextHistory);
      setRawClaimJson(formatJsonPretty(preset.raw_claim ?? {}));
      setHistoricalJson(
        preset.historical_claims.length > 0
          ? formatJsonPretty(preset.historical_claims)
          : "",
      );
      rotateIdempotencyKey();
      auditMutation.reset();
    },
    [rotateIdempotencyKey, auditMutation],
  );

  const handleEditorModeChange = useCallback(
    (nextMode: EditorMode) => {
      if (nextMode === editorMode) {
        return;
      }
      if (nextMode === "json") {
        setRawClaimJson(formatJsonPretty(formStateToRawClaim(formState)));
        setHistoricalJson(
          historicalRows.length > 0
            ? formatJsonPretty(rowsToRawHistory(historicalRows))
            : "",
        );
      } else {
        const parsed = parseRawJsonPayload(rawClaimJson, historicalJson);
        if (!parsed.ok) {
          // P2-2: 非法 JSON 阻止切换，保留草稿
          return;
        }
        setFormState(rawClaimToFormState(parsed.rawClaim));
        setHistoricalRows(rawHistoryToRows(parsed.historicalClaims));
        rotateIdempotencyKey();
      }
      setEditorMode(nextMode);
    },
    [
      editorMode,
      formState,
      historicalRows,
      rawClaimJson,
      historicalJson,
      rotateIdempotencyKey,
    ],
  );

  const handleAuditModeChange = useCallback(
    (nextMode: AuditRunMode) => {
      setAuditMode(nextMode);
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleFormFieldChange = useCallback(
    <K extends keyof Omit<SandboxFormState, "omittedKeys" | "extraFields">>(
      key: K,
      value: SandboxFormState[K],
    ) => {
      setFormState((prev) => ({
        ...prev,
        [key]: value,
        omittedKeys: prev.omittedKeys.filter((item) => item !== key),
      }));
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleAddHistoryRow = useCallback(() => {
    setHistoricalRows((prev) => [
      ...prev,
      createEmptyHistoryRow({
        employee_id: formState.employee_id,
        merchant: formState.merchant,
        city: formState.city,
      }),
    ]);
    rotateIdempotencyKey();
  }, [
    formState.employee_id,
    formState.merchant,
    formState.city,
    rotateIdempotencyKey,
  ]);

  const handleUpdateHistoryRow = useCallback(
    (
      rowId: string,
      field: keyof Omit<HistoricalClaimRow, "id" | "rawExtra">,
      value: string,
    ) => {
      setHistoricalRows((prev) =>
        prev.map((row) =>
          row.id === rowId ? { ...row, [field]: value } : row,
        ),
      );
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleRemoveHistoryRow = useCallback(
    (rowId: string) => {
      setHistoricalRows((prev) => prev.filter((row) => row.id !== rowId));
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleAutoAttachDbHistoryChange = useCallback(
    (checked: boolean) => {
      setAutoAttachDbHistory(checked);
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleRawClaimJsonChange = useCallback(
    (value: string) => {
      setRawClaimJson(value);
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleHistoricalJsonChange = useCallback(
    (value: string) => {
      setHistoricalJson(value);
      rotateIdempotencyKey();
    },
    [rotateIdempotencyKey],
  );

  const handleSubmit = useCallback(() => {
    if (auditMutation.isPending) {
      return;
    }

    let rawClaimPayload: Record<string, unknown>;
    let historicalPayload: Record<string, unknown>[];

    if (editorMode === "json") {
      const parsed = parseRawJsonPayload(rawClaimJson, historicalJson);
      if (!parsed.ok) {
        return;
      }
      rawClaimPayload = parsed.rawClaim;
      historicalPayload = parsed.historicalClaims;
    } else {
      rawClaimPayload = formStateToRawClaim(formState);
      historicalPayload = rowsToRawHistory(historicalRows);
    }

    const requestBody: ClaimAuditRequest = {
      raw_claim: rawClaimPayload,
      mode: effectiveAuditMode,
      auto_attach_db_history: autoAttachDbHistory,
      ...(historicalPayload.length > 0
        ? { historical_claims: historicalPayload }
        : {}),
    };

    auditMutation.mutate(
      {
        body: requestBody,
        idempotencyKey,
      },
      {
        onSuccess: () => {
          setReusingKeyForUnknownResult(false);
        },
        onError: (err) => {
          if (
            isApiError(err) &&
            (err.kind === "timeout" || err.kind === "network")
          ) {
            setReusingKeyForUnknownResult(true);
          } else {
            setReusingKeyForUnknownResult(false);
          }
        },
      },
    );
  }, [
    auditMutation,
    editorMode,
    rawClaimJson,
    historicalJson,
    formState,
    historicalRows,
    effectiveAuditMode,
    autoAttachDbHistory,
    idempotencyKey,
  ]);

  return (
    <div className="space-y-4">
      <PresetsBar
        presets={presetsQuery.data?.items ?? []}
        isLoading={presetsQuery.isPending}
        error={presetsQuery.error}
        onRetry={() => {
          void presetsQuery.refetch();
        }}
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-start">
        <div className="lg:col-span-7">
          <AuditInputPanel
            editorMode={editorMode}
            onEditorModeChange={handleEditorModeChange}
            auditMode={effectiveAuditMode}
            onAuditModeChange={handleAuditModeChange}
            liveModeAvailable={liveModeAvailable}
            formState={formState}
            onFormFieldChange={handleFormFieldChange}
            historicalRows={historicalRows}
            onAddHistoryRow={handleAddHistoryRow}
            onUpdateHistoryRow={handleUpdateHistoryRow}
            onRemoveHistoryRow={handleRemoveHistoryRow}
            autoAttachDbHistory={autoAttachDbHistory}
            onAutoAttachDbHistoryChange={handleAutoAttachDbHistoryChange}
            rawClaimJson={rawClaimJson}
            onRawClaimJsonChange={handleRawClaimJsonChange}
            historicalJson={historicalJson}
            onHistoricalJsonChange={handleHistoricalJsonChange}
            jsonSyntaxError={jsonSyntaxError}
            idempotencyKey={idempotencyKey}
            reusingKeyForUnknownResult={reusingKeyForUnknownResult}
            isSubmitting={auditMutation.isPending}
            onSubmit={handleSubmit}
          />
        </div>

        <div className="lg:col-span-5">
          <AuditResultPanel
            result={auditMutation.data ?? null}
            error={auditMutation.error}
            isSubmitting={auditMutation.isPending}
            idempotencyKey={idempotencyKey}
            validClauseIds={validClauseIds}
            onSelectClause={openClause}
            onRetrySameKey={handleSubmit}
          />
        </div>
      </div>
    </div>
  );
}
