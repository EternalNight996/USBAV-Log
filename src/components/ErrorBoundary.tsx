import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
}

interface State {
  message: string | null;
  stack: string;
}

/**
 * 前端错误边界：
 * 之前出过一次「弹窗关闭后整窗黑屏」，排查发现是 React 整棵树被卸载（未捕获异常），
 * 而界面没有任何提示。这里兜住所有渲染异常，显示可读错误并提供重载/修复按钮。
 */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { message: null, stack: "" };

  static getDerivedStateFromError(err: unknown): State {
    const e = err as Error;
    return { message: e?.message ?? String(err), stack: e?.stack ?? "" };
  }

  componentDidCatch(err: unknown, info: ErrorInfo) {
    const e = err as Error;
    const detail = {
      message: e?.message ?? String(err),
      stack: e?.stack ?? "",
      componentStack: info.componentStack ?? "",
      at: new Date().toISOString(),
    };
    try {
      localStorage.setItem("usbav.lastError", JSON.stringify(detail));
    } catch {
      /* 忽略 */
    }
    console.error("界面异常：", detail);
  }

  componentDidMount() {
    // 非渲染阶段的异常（事件处理、Promise）也显示出来，避免"黑屏无提示"
    const onError = (ev: ErrorEvent) => {
      this.setState({ message: ev.message, stack: String(ev.error ?? "") });
    };
    const onRejection = (ev: PromiseRejectionEvent) => {
      const r = ev.reason as Error;
      this.setState({ message: `未处理的异步错误：${r?.message ?? String(ev.reason)}`, stack: r?.stack ?? "" });
    };
    window.addEventListener("error", onError);
    window.addEventListener("unhandledrejection", onRejection);
    this.cleanup = () => {
      window.removeEventListener("error", onError);
      window.removeEventListener("unhandledrejection", onRejection);
    };
  }

  componentWillUnmount() {
    this.cleanup?.();
  }

  private cleanup?: () => void;

  render() {
    if (!this.state.message) return this.props.children;

    return (
      <div className="crash-panel">
        <h2>界面出现异常</h2>
        <p className="crash-tip">
          已捕获错误，界面不会再变成黑屏。可以把下面的信息发给维护人员；也可以先重新加载界面继续使用。
        </p>
        <pre className="crash-detail">{this.state.message}</pre>
        {this.state.stack && <pre className="crash-detail crash-stack">{this.state.stack.slice(0, 1200)}</pre>}
        <div className="crash-actions">
          <button className="primary" type="button" onClick={() => window.location.reload()}>
            重新加载界面
          </button>
          <button
            className="ghost"
            type="button"
            onClick={() => {
              this.setState({ message: null, stack: "" });
            }}
          >
            尝试继续
          </button>
          <button
            className="ghost"
            type="button"
            onClick={() => {
              localStorage.removeItem("usbav.lastError");
              window.location.reload();
            }}
          >
            清除记录并重载
          </button>
        </div>
      </div>
    );
  }
}
