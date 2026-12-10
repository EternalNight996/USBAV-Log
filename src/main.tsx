import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import ErrorBoundary from "./components/ErrorBoundary";

// 记录启动期的最后错误，便于现场只看界面就能知道原因
window.addEventListener("error", (e) => {
  try {
    localStorage.setItem(
      "usbav.lastError",
      JSON.stringify({ message: e.message, at: new Date().toISOString() }),
    );
  } catch {
    /* 忽略 */
  }
});

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
