import { Layers, Sparkles } from "lucide-react";
import type { SystemPresetItem } from "../../api/client.ts";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import {
  getPresetCategoryLabel,
  selectSpotlightPresets,
} from "./sandboxUtils.ts";

export interface PresetsBarProps {
  presets: readonly SystemPresetItem[];
  isLoading: boolean;
  error: unknown;
  onRetry: () => void;
  activePresetId: string | null;
  onSelectPreset: (preset: SystemPresetItem) => void;
  disabled?: boolean;
}

export function PresetsBar({
  presets,
  isLoading,
  error,
  onRetry,
  activePresetId,
  onSelectPreset,
  disabled = false,
}: PresetsBarProps) {
  const spotlight = selectSpotlightPresets(presets);
  const activePreset =
    presets.find((item) => item.case_id === activePresetId) ?? null;

  return (
    <section
      aria-label="同源典型预设胶囊栏"
      data-testid="presets-bar"
      className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
          <h2 className="text-sm font-semibold text-slate-900">
            同源典型预设一键装填
          </h2>
          {!isLoading && !error ? (
            <span className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] text-slate-600 tabular-nums">
              {presets.length} 条评测同源样本
            </span>
          ) : null}
        </div>

        {presets.length > 0 ? (
          <div className="flex items-center gap-2">
            <Layers
              className="h-3.5 w-3.5 text-slate-400"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <label htmlFor="sandbox-all-presets-select" className="sr-only">
              全部预设场景选择
            </label>
            <select
              id="sandbox-all-presets-select"
              data-testid="all-presets-select"
              disabled={disabled}
              value={activePresetId ?? ""}
              onChange={(e) => {
                const chosen = presets.find(
                  (item) => item.case_id === e.target.value,
                );
                if (chosen) {
                  onSelectPreset(chosen);
                }
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-700 focus:border-[#1E3A8A] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
            >
              <option value="" disabled>
                从全部 {presets.length} 条样本中选择…
              </option>
              {presets.map((item) => (
                <option key={item.case_id} value={item.case_id}>
                  {item.case_id} · {getPresetCategoryLabel(item.category_tag)}
                  {item.description
                    ? ` — ${sanitizeDisplay(item.description).slice(0, 28)}`
                    : ""}
                </option>
              ))}
            </select>
          </div>
        ) : null}
      </div>

      {error ? (
        <ErrorBanner error={error} onRetry={onRetry} />
      ) : isLoading ? (
        <div
          data-testid="presets-loading"
          className="flex flex-wrap gap-2"
          aria-busy="true"
        >
          {["p1", "p2", "p3", "p4", "p5", "p6"].map((key) => (
            <div
              key={key}
              className="h-7 w-28 rounded-md border border-slate-200 bg-slate-50"
            />
          ))}
        </div>
      ) : presets.length === 0 ? (
        <div className="rounded-md border border-slate-200 bg-[#F8FAFC] px-3 py-2 text-xs text-slate-500">
          暂未拉取到预置场景，可在下方表单或原始 JSON 模式直接录入待审单据。
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            {(spotlight.length > 0
              ? spotlight
              : presets.slice(0, 8).map((preset) => ({
                  preset,
                  meta: {
                    caseId: preset.case_id,
                    shortLabel: sanitizeDisplay(
                      preset.description ?? preset.case_id,
                    ).slice(0, 12),
                    tag: getPresetCategoryLabel(preset.category_tag),
                  },
                }))
            ).map(({ preset, meta }) => {
              const isActive = activePresetId === preset.case_id;
              return (
                <button
                  key={preset.case_id}
                  type="button"
                  disabled={disabled}
                  data-preset-id={preset.case_id}
                  aria-pressed={isActive}
                  onClick={() => onSelectPreset(preset)}
                  title={sanitizeDisplay(preset.description ?? preset.case_id)}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors",
                    disabled
                      ? "cursor-not-allowed opacity-50"
                      : "cursor-pointer",
                    isActive
                      ? "border-[#1E3A8A] bg-[#1E3A8A] text-white"
                      : "border-slate-200 bg-[#F8FAFC] text-slate-700 hover:border-slate-300 hover:bg-slate-100",
                  )}
                >
                  <span
                    className={cn(
                      "font-mono-ag text-[11px] font-semibold",
                      isActive ? "text-blue-100" : "text-[#1E3A8A]",
                    )}
                  >
                    {preset.case_id}
                  </span>
                  <span>{meta.shortLabel}</span>
                  <span
                    className={cn(
                      "rounded px-1 py-0.2 text-[10px]",
                      isActive
                        ? "bg-white/15 text-white"
                        : "bg-slate-200/80 text-slate-600",
                    )}
                  >
                    {meta.tag}
                  </span>
                </button>
              );
            })}
          </div>

          {activePreset ? (
            <div
              data-testid="active-preset-summary"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-[#F8FAFC] px-3 py-2 text-xs text-slate-700"
            >
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="font-mono-ag font-semibold text-[#1E3A8A]">
                  已装填 {sanitizeDisplay(activePreset.case_id)}
                </span>
                <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px] text-slate-600">
                  {getPresetCategoryLabel(activePreset.category_tag)}
                </span>
                {activePreset.description ? (
                  <span className="text-slate-600 break-words">
                    {sanitizeDisplay(activePreset.description)}
                  </span>
                ) : null}
              </div>
              {activePreset.historical_claims.length > 0 ? (
                <span className="font-mono-ag shrink-0 rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800 tabular-nums">
                  附带 {activePreset.historical_claims.length} 笔历史单
                </span>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
