import {
  AlertTriangle,
  CheckCircle2,
  Circle,
  FastForward,
  Loader2,
  Zap,
} from "lucide-react";
import type { PipelineStepStatus, PipelineStepView } from "../../api/sse.ts";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";

export interface AuditPipelineStepsProps {
  steps: readonly PipelineStepView[];
  isStreaming: boolean;
}

export function formatStepLatency(latencyMs: number | null): string | null {
  if (latencyMs === null || latencyMs === undefined) {
    return null;
  }
  if (latencyMs <= 0) {
    return "<1 ms";
  }
  const totalMs = Math.round(latencyMs);
  if (totalMs >= 1000) {
    const totalCentiseconds = Math.round(totalMs / 10);
    const seconds = Math.floor(totalCentiseconds / 100);
    const centiseconds = totalCentiseconds % 100;
    return `${latencyMs} ms (${seconds}.${String(centiseconds).padStart(2, "0")}s)`;
  }
  return `${latencyMs} ms`;
}

function getStatusBadgeMeta(status: PipelineStepStatus): {
  label: string;
  badgeClass: string;
  cardClass: string;
} {
  switch (status) {
    case "RUNNING":
      return {
        label: "运行中",
        badgeClass: "border-blue-300 bg-blue-50 text-blue-800",
        cardClass: "border-blue-300 bg-blue-50/40",
      };
    case "PASSED":
      return {
        label: "通过",
        badgeClass: "border-emerald-300 bg-emerald-50 text-emerald-800",
        cardClass: "border-emerald-200 bg-white",
      };
    case "ALERT":
      return {
        label: "命中告警",
        badgeClass: "border-amber-300 bg-amber-50 text-amber-900",
        cardClass: "border-amber-300 bg-amber-50/30",
      };
    case "SHORT_CIRCUITED":
      return {
        label: "短路跳过",
        badgeClass: "border-teal-300 bg-teal-50 text-teal-800",
        cardClass: "border-dashed border-teal-300 bg-teal-50/20",
      };
    case "PENDING":
      return {
        label: "待运行",
        badgeClass: "border-slate-200 bg-slate-50 text-slate-500",
        cardClass: "border-slate-200 bg-[#F8FAFC]",
      };
  }
}

function StepStatusIcon({ status }: { status: PipelineStepStatus }) {
  switch (status) {
    case "RUNNING":
      return (
        <span className="relative flex h-5 w-5 items-center justify-center">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-blue-400 opacity-30" />
          <Loader2
            className="h-4 w-4 animate-spin text-blue-700"
            strokeWidth={2}
            aria-hidden="true"
          />
        </span>
      );
    case "PASSED":
      return (
        <CheckCircle2
          className="h-4 w-4 text-emerald-600"
          strokeWidth={2}
          aria-hidden="true"
        />
      );
    case "ALERT":
      return (
        <AlertTriangle
          className="h-4 w-4 text-amber-600"
          strokeWidth={2}
          aria-hidden="true"
        />
      );
    case "SHORT_CIRCUITED":
      return (
        <FastForward
          className="h-4 w-4 text-teal-600"
          strokeWidth={2}
          aria-hidden="true"
        />
      );
    case "PENDING":
      return (
        <Circle
          className="h-4 w-4 text-slate-300"
          strokeWidth={1.75}
          aria-hidden="true"
        />
      );
  }
}

export function AuditPipelineSteps({
  steps,
  isStreaming,
}: AuditPipelineStepsProps) {
  const step1 = steps.find((s) => s.step_code === "RULE_0");
  const step2 = steps.find((s) => s.step_code === "DETERMINISTIC_RULES");
  const step3 = steps.find((s) => s.step_code === "RULE_C_LLM");

  const isRule0ZeroTokenBypass =
    step1?.status === "ALERT" &&
    step2?.status === "SHORT_CIRCUITED" &&
    step3?.status === "SHORT_CIRCUITED" &&
    step3?.llm_called !== true;

  const isDeterministicOnlyLlmBypass =
    !isRule0ZeroTokenBypass &&
    step3?.status === "SHORT_CIRCUITED" &&
    step3?.llm_called !== true;

  return (
    <section
      data-testid="audit-pipeline-steps"
      aria-label="四步有界审核流水线"
      aria-busy={isStreaming}
      className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-slate-800">
            四步有界审核流水线
          </span>
          {isStreaming ? (
            <span
              data-testid="pipeline-streaming-indicator"
              className="inline-flex items-center gap-1 rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[11px] font-medium text-blue-800"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-blue-600" />
              <span>SSE 实时推演中</span>
            </span>
          ) : null}
        </div>

        {isRule0ZeroTokenBypass ? (
          <span
            data-testid="zero-token-bypass-badge"
            className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono-ag text-[11px] font-semibold text-emerald-800"
          >
            <Zap className="h-3 w-3 text-emerald-700" strokeWidth={2} />
            <span>零 Token 拦截 · 跳过规则与 LLM</span>
          </span>
        ) : null}

        {isDeterministicOnlyLlmBypass ? (
          <span
            data-testid="deterministic-bypass-badge"
            className="inline-flex items-center gap-1 rounded-md border border-teal-300 bg-teal-50 px-2 py-0.5 font-mono-ag text-[11px] font-semibold text-teal-800"
          >
            <Zap className="h-3 w-3 text-teal-700" strokeWidth={2} />
            <span>确定性规则命中 · 跳过 LLM (0 Token)</span>
          </span>
        ) : null}
      </div>

      {/* Zero-Token Short-Circuit Bypass SVG Track (Step 1 -> Step 4) */}
      {isRule0ZeroTokenBypass ? (
        <div
          data-testid="zero-token-bypass-track"
          className="rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-emerald-900 mb-1">
            <span>Step 1 (RULE_0) 短路直连 → Step 4 (AUDIT_LOG_FSYNC)</span>
            <span className="font-mono-ag text-[10px] text-emerald-700">
              BYPASS: Step 2 &amp; Step 3 Skipped
            </span>
          </div>
          <svg
            viewBox="0 0 400 32"
            className="h-7 w-full"
            role="img"
            aria-label="Rule 0 零 Token 短路旁路线：从 Step 1 直连 Step 4，跳过确定性规则与 LLM"
          >
            <line
              x1="28"
              y1="22"
              x2="372"
              y2="22"
              stroke="#CBD5E1"
              strokeWidth="2"
              strokeDasharray="4 4"
            />
            <path
              d="M 28 22 C 90 2, 310 2, 372 22"
              fill="none"
              stroke="#059669"
              strokeWidth="2.5"
              strokeLinecap="round"
            />
            <circle cx="28" cy="22" r="5" fill="#D97706" />
            <circle cx="143" cy="22" r="4" fill="#E2E8F0" stroke="#94A3B8" />
            <circle cx="257" cy="22" r="4" fill="#E2E8F0" stroke="#94A3B8" />
            <circle cx="372" cy="22" r="5" fill="#059669" />
          </svg>
        </div>
      ) : null}

      {/* 4 Steps List */}
      <ol className="space-y-2">
        {steps.map((step) => {
          const meta = getStatusBadgeMeta(step.status);
          const latencyText = formatStepLatency(step.latency_ms);
          const isBypassedNode =
            isRule0ZeroTokenBypass &&
            (step.step_code === "DETERMINISTIC_RULES" ||
              step.step_code === "RULE_C_LLM");

          return (
            <li
              key={step.step_code}
              data-testid={`pipeline-step-${step.step_code}`}
              data-step-status={step.status}
              className={cn(
                "rounded-md border px-2.5 py-2 transition-colors",
                meta.cardClass,
                isBypassedNode ? "opacity-75" : "",
              )}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <StepStatusIcon status={step.status} />
                  <span className="font-mono-ag text-[11px] font-semibold text-slate-500">
                    {step.step_index}.
                  </span>
                  <span className="font-mono-ag text-[11px] font-semibold text-slate-900">
                    {step.step_code}
                  </span>
                  <span className="text-xs text-slate-700">{step.title}</span>
                </div>

                <div className="flex items-center gap-2">
                  {latencyText !== null ? (
                    <span
                      data-testid={`pipeline-latency-${step.step_code}`}
                      className="font-mono-ag text-[11px] text-slate-600 tabular-nums"
                    >
                      {latencyText}
                    </span>
                  ) : null}
                  <span
                    className={cn(
                      "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold",
                      meta.badgeClass,
                    )}
                  >
                    {meta.label}
                  </span>
                </div>
              </div>

              {step.summary ? (
                <p
                  data-testid={`pipeline-summary-${step.step_code}`}
                  className="mt-1 pl-6 text-[11px] leading-relaxed text-slate-600 break-words [overflow-wrap:anywhere]"
                >
                  {sanitizeDisplay(step.summary)}
                </p>
              ) : null}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
