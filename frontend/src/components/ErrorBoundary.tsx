import { AlertTriangle, RotateCcw } from "lucide-react";
import { Component, type ErrorInfo, type ReactNode } from "react";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

export interface ErrorBoundaryProps {
  panelTitle: string;
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

/**
 * Panel-level error boundary so a single panel crash never white-screens the workbench.
 */
export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  public constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: "",
    };
  }

  public static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error.message || "渲染期间发生未预期错误",
    };
  }

  public override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error is contained within this panel boundary.
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: "" });
  };

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <section
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50/70 p-4"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <div className="space-y-1 min-w-0">
                <h3 className="text-sm font-semibold text-red-900">
                  「{sanitizeDisplay(this.props.panelTitle)}」面板加载失败
                </h3>
                <p className="text-xs text-red-800 break-words [overflow-wrap:anywhere]">
                  {sanitizeDisplay(this.state.errorMessage)}
                </p>
                <p className="text-[11px] text-slate-600">
                  其余工作台面板仍可正常使用。
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={this.handleReset}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>恢复面板</span>
            </button>
          </div>
        </section>
      );
    }

    return this.props.children;
  }
}
