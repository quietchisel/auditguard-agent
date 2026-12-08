import { AlertOctagon, Check, Copy, RefreshCw, WifiOff } from "lucide-react";
import { useState } from "react";
import { isApiError } from "../api/client.ts";
import { cn } from "../lib/cn.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

export interface ErrorBannerProps {
  error: unknown;
  onRetry?: () => void;
  className?: string;
}

function CopyableMetaChip({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable in restricted environments; fail silently.
    }
  };

  return (
    <button
      type="button"
      onClick={() => {
        void handleCopy();
      }}
      title={`点击复制 ${label}`}
      className="font-mono-ag inline-flex cursor-pointer items-center gap-1 rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px] text-slate-700 hover:bg-slate-50"
    >
      <span className="text-slate-400">{label}:</span>
      <span>{sanitizeDisplay(value)}</span>
      {copied ? (
        <Check className="h-3 w-3 text-emerald-600" strokeWidth={1.75} />
      ) : (
        <Copy className="h-3 w-3 text-slate-400" strokeWidth={1.75} />
      )}
    </button>
  );
}

/**
 * Displays ApiError with strict separation between BFF offline/timeout disconnects
 * and structured backend business errors, with one-click copy for code & request_id.
 */
export function ErrorBanner({ error, onRetry, className }: ErrorBannerProps) {
  const apiErr = isApiError(error) ? error : null;
  const isOffline = apiErr ? apiErr.isConnectionFailure : false;

  const title = isOffline
    ? "BFF 服务离线或连接超时"
    : apiErr
      ? `后端业务错误${apiErr.status !== null ? ` (HTTP ${apiErr.status})` : ""}`
      : "组件加载异常";

  const message = apiErr
    ? sanitizeDisplay(apiErr.message)
    : error instanceof Error
      ? sanitizeDisplay(error.message)
      : "发生未知错误，请稍后重试。";

  return (
    <div
      role="alert"
      data-error-kind={isOffline ? "offline" : "business"}
      className={cn(
        "rounded-md border p-3 text-xs",
        isOffline
          ? "border-amber-200 bg-amber-50 text-amber-900"
          : "border-red-200 bg-red-50 text-red-900",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2 min-w-0">
          {isOffline ? (
            <WifiOff
              className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
              strokeWidth={1.75}
              aria-hidden="true"
            />
          ) : (
            <AlertOctagon
              className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
              strokeWidth={1.75}
              aria-hidden="true"
            />
          )}
          <div className="space-y-1.5 min-w-0">
            <div className="font-semibold">{title}</div>
            <p className="break-words text-slate-700 [overflow-wrap:anywhere]">
              {message}
            </p>
            {apiErr ? (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <CopyableMetaChip label="code" value={apiErr.code} />
                {apiErr.requestId ? (
                  <CopyableMetaChip
                    label="request_id"
                    value={apiErr.requestId}
                  />
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>重试</span>
          </button>
        ) : null}
      </div>
    </div>
  );
}
