import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./api";
import type { Overview, ScanLive, ScanProgress, ScanSummary, UserView } from "./types";
import markUrl from "./assets/logo-mark.svg";
import ScanModal from "./components/ScanModal";
import Devices from "./pages/Devices";
import Stations from "./pages/Stations";
import Diagnostics from "./pages/Diagnostics";
import History from "./pages/History";
import Users from "./pages/Users";
import Quarantine from "./pages/Quarantine";
import Login from "./pages/Login";
import "./App.css";

type Tab = "devices" | "history" | "quarantine" | "stations" | "diag" | "users";

/** 扫描结果归一化：后端历史数据/旧版本字段可能是字符串，统一成前端需要的形状，
 *  避免 .join/.length 抛异常导致整窗黑屏。 */
function normalizeSummary(raw: unknown): ScanSummary {
  const s = (raw ?? {}) as Record<string, unknown>;
  const toArray = (v: unknown): string[] =>
    Array.isArray(v)
      ? v.map((x) => String(x))
      : String(v ?? "")
          .split(/[,\n]/)
          .map((x) => x.trim())
          .filter(Boolean);
  return {
    event_id: Number(s.event_id ?? 0),
    usb_no: String(s.usb_no ?? ""),
    verdict: String(s.verdict ?? "pending"),
    total_files: Number(s.total_files ?? s.files_total ?? 0),
    total_bytes: Number(s.total_bytes ?? s.bytes_total ?? 0),
    threats: Array.isArray(s.threats)
      ? (s.threats as ScanSummary["threats"])
      : Array.isArray(s.items)
        ? (s.items as ScanSummary["threats"])
        : [],
    engines: toArray(s.engines),
    engine_errors: toArray(s.engine_errors ?? s.error),
    suppressed: Number(s.suppressed ?? 0),
    elapsed_ms: Number(s.elapsed_ms ?? 0),
  };
}

interface Toast {
  id: number;
  kind: "in" | "out" | "err";
  title: string;
  detail: string;
}

export default function App() {
  const [tab, setTab] = useState<Tab>("devices");
  const [user, setUser] = useState<UserView | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [quitAsk, setQuitAsk] = useState(false);
  const [quitPin, setQuitPin] = useState("");
  const [quitErr, setQuitErr] = useState<string | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pulse, setPulse] = useState(0);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [scanSummary, setScanSummary] = useState<ScanSummary | null>(null);
  const [scanError, setScanError] = useState<{ event_id: number; message: string } | null>(null);
  const [threatAck, setThreatAck] = useState<number | null>(null);
  const seq = useRef(0);

  // 扫描占位进度：点击重扫 / 插盘瞬间就让用户看到"正在工作"
  const showScanPlaceholder = useCallback((eventId: number) => {
    setScanSummary(null);
    setScanProgress((p) =>
      p && p.event_id === eventId
        ? p
        : ({
            event_id: eventId,
            percent: 2,
            phase: "preparing",
            done_files: 0,
            total_files: 0,
            current: "正在准备扫描…",
          } as ScanProgress),
    );
  }, []);
  const shownJob = useRef<number | null>(null);
  const scanPollInit = useRef(false);

  // 服务模式：轮询 scan_jobs 进度，驱动扫描弹窗（无事件通道）
  // 去重键用 job_id：同一支 U 盘重新扫描会产生新 job，必须继续显示进度
  useEffect(() => {
    if (!user) return;
    let alive = true;
    const timer = window.setInterval(async () => {
      try {
        const live: ScanLive | null = await api.scanLive();
        if (!alive || !live) return;

        // 登录后首次轮询：把"登录前已完成"的任务记为已看过，避免一登录弹旧结果
        if (!scanPollInit.current) {
          scanPollInit.current = true;
          if (live.status !== "scanning") {
            shownJob.current = live.job_id;
          }
        }

        if (live.status === "scanning") {
          setScanProgress({
            event_id: live.event_id,
            percent: live.percent,
            phase: "scanning",
            done_files: live.files_done,
            total_files: live.files_total,
            current: live.current,
          } as ScanProgress);
        } else if (
          live.status === "failed" ||
          live.status === "timeout" ||
          live.status === "interrupted" ||
          live.status === "error"
        ) {
          setScanProgress(null);
          setScanError({
            event_id: live.event_id,
            message: live.error || live.current || "扫描已结束（可能是超时、卡住被清理或手动取消）",
          });
        } else if (live.status === "done" && live.job_id !== shownJob.current) {
          shownJob.current = live.job_id;
          setScanProgress(null);
          void api
            .latestScan(live.event_id)
            .then((s) => {
              if (!s) return;
              const sum = normalizeSummary(s);
              setScanSummary(sum);
              if (sum.threats.length > 0) {
                setThreatAck(sum.event_id);
              }
            })
            .catch(() => {});
        }
      } catch {
        // 离线或未登录时忽略
      }
    }, 1200);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [user]);
  const refreshOverview = useCallback(async () => {
    try {
      setOverview(await api.overview());
    } catch (e) {
      console.error("读取概览失败", e);
    }
  }, []);

  const pushToast = useCallback((kind: Toast["kind"], title: string, detail: string) => {
    seq.current += 1;
    const id = seq.current;
    setToasts((prev) => [...prev, { id, kind, title, detail }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 6000);
  }, []);

  useEffect(() => {
    void api
      .whoami()
      .then((u) => setUser(u))
      .catch(() => {})
      .finally(() => setAuthReady(true));
  }, []);

  useEffect(() => {
    void refreshOverview();
    // 前端启动可能晚于扫描完成：回补最近一次结果
    void api
      .lastScan()
      .then((s) => {
        if (s) setScanSummary(s);
      })
      .catch(() => {});
    const timer = window.setInterval(() => void refreshOverview(), 5000);
    return () => window.clearInterval(timer);
  }, [refreshOverview]);

  useEffect(() => {
    const handles: Array<Promise<() => void>> = [
      listen<{
        drive: string;
        usb_no: string;
        event_no: string;
        station_name: string;
        is_new_device: boolean;
        event_id: number;
      }>("usb-inserted", (e) => {
        const p = e.payload;
        pushToast(
          "in",
          `${p.drive} 已接入 · ${p.usb_no}`,
          `${p.station_name} · ${p.event_no}${p.is_new_device ? " · 新设备建档" : ""}`,
        );
        void refreshOverview();
        setPulse((v) => v + 1);
        // 插盘瞬间先给一个占位进度，客户立刻能看到"正在扫描"
        if (p.event_id) showScanPlaceholder(p.event_id);
      }),
      listen<{ drive: string }>("usb-removed", (e) => {
        pushToast("out", `${e.payload?.drive ?? ""} 已移除`, "接入流水已更新卸盘时间");
        void refreshOverview();
        setPulse((v) => v + 1);
      }),
      listen<{ drive: string; message: string }>("usb-error", (e) => {
        pushToast("err", `${e.payload?.drive ?? ""} 建档失败`, e.payload?.message ?? "");
      }),
      listen<ScanProgress>("scan:progress", (e) => {
        setScanSummary(null);
        setScanError(null);
        setScanProgress(e.payload);
      }),
      listen<ScanSummary>("scan:finished", (e) => {
        const sum = normalizeSummary(e.payload);
        setScanProgress(null);
        setScanSummary(sum);
        if (sum.threats.length > 0) {
          setThreatAck(sum.event_id);
          void api.focusMain().catch(() => {});
          pushToast("err", `发现 ${sum.threats.length} 项威胁`, `${sum.usb_no} · 请确认处理`);
        }
        // 扫描结束后窗口内容变化大，补一次强制重绘，规避画面停更
        window.setTimeout(() => void api.forceRepaint().catch(() => {}), 600);
        setPulse((v) => v + 1);
        void refreshOverview();
        if (e.payload.verdict === "threat") {
          pushToast(
            "err",
            `${e.payload.usb_no} 发现 ${e.payload.threats.length} 项威胁`,
            "已在接入流水中标记为「发现威胁」，请勿使用",
          );
        } else {
          pushToast("in", `${e.payload.usb_no} 扫描完成`, "未发现威胁");
        }
      }),
      listen("app:quit-requested", () => {
        setQuitErr(null);
        setQuitPin("");
        setQuitAsk(true);
      }),
      listen<{ event_id: number; message: string }>("scan:error", (e) => {
        setScanProgress(null);
        setScanError(e.payload);
      }),
    ];
    return () => {
      for (const h of handles) void h.then((un) => un());
    };
  }, [pushToast, refreshOverview]);

  if (!authReady) {
    return <div className="login-wrap"><div className="login-card">正在加载…</div></div>;
  }

  if (!user) {
    return <Login onLogin={(u) => setUser(u)} />;
  }

  const isAdmin = user.role === "admin";
  const canAudit = user.role === "auditor" || isAdmin;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <img className="logo" src={markUrl} alt="USBAV-Log" />
          <div>
            <h1>
              USBAV-Log <span className="author">by 梦神</span>
            </h1>
            <p>U盘安全归档与追溯系统</p>
          </div>
        </div>

        <div className="stats">
          <Stat label="本机工站" value={overview ? `${overview.station_name} (${overview.station_code})` : "—"} />
          <Stat label="在线设备" value={overview ? String(overview.active_count) : "—"} accent />
          <Stat label="今日接入" value={overview ? String(overview.today_events) : "—"} />
          <Stat label="设备档案" value={overview ? String(overview.device_count) : "—"} />
          <Stat label="流水总数" value={overview ? String(overview.event_count) : "—"} />
          <div className="user-chip">
            <span className="user-name">{user.display_name || user.username}</span>
            <span className={`badge ${isAdmin ? "danger" : canAudit ? "warn" : "ok"}`}>
              {isAdmin ? "管理员" : canAudit ? "审核员" : "操作员"}
            </span>
            <button
              className="ghost"
              type="button"
              onClick={async () => {
                await api.logout();
                setUser(null);
              }}
            >
              退出
            </button>
          </div>
        </div>
      </header>

      <nav className="tabs">
        <TabButton active={tab === "devices"} onClick={() => setTab("devices")}>
          设备流水
        </TabButton>
        <TabButton active={tab === "history"} onClick={() => setTab("history")}>
          历史查询
        </TabButton>
        {canAudit && (
          <TabButton active={tab === "quarantine"} onClick={() => setTab("quarantine")}>
            隔离区
          </TabButton>
        )}
        <TabButton active={tab === "stations"} onClick={() => setTab("stations")}>
          工站管理
        </TabButton>
        <TabButton active={tab === "diag"} onClick={() => setTab("diag")}>
          环境自检
        </TabButton>
        {isAdmin && (
          <TabButton active={tab === "users"} onClick={() => setTab("users")}>
            账号
          </TabButton>
        )}
        <div className="spacer" />
        <span className="engine-tag">杀毒引擎：{overview?.engine ?? "—"}</span>
      </nav>

      <main className="content">
        {tab === "devices" && <Devices pulse={pulse} role={user.role} onScanRequested={showScanPlaceholder} />}
        {tab === "history" && <History pulse={pulse} role={user.role} />}
        {tab === "quarantine" && canAudit && <Quarantine role={user.role} />}
        {tab === "stations" && <Stations onChanged={refreshOverview} />}
        {tab === "diag" && <Diagnostics overview={overview} />}
        {tab === "users" && isAdmin && <Users />}
      </main>

      <ScanModal
        progress={scanProgress}
        summary={scanSummary}
        error={scanError}
        role={user.role}
        requireAck={scanSummary ? threatAck === scanSummary.event_id : false}
        onAck={() => setThreatAck(null)}
        onClose={() => {
          setScanProgress(null);
          setScanSummary(null);
          setScanError(null);
          setThreatAck(null);
        }}
        onAction={() => {
          setScanProgress(null);
          setScanSummary(null);
          setScanError(null);
          setPulse((v) => v + 1);
          void refreshOverview();
        }}
        onRescan={() => {
          const id = scanSummary?.event_id ?? scanProgress?.event_id ?? scanError?.event_id;
          if (id != null) {
            void api.startScan(id);
          }
        }}
      />

      {quitAsk && (
        <div className="modal-mask">
          <div className="modal-card">
            <h3>退出需要管理员 PIN</h3>
            <p className="hint">为防止恶意关闭，退出程序必须由管理员确认。</p>
            <input
              type="password"
              autoFocus
              placeholder="管理员 PIN"
              value={quitPin}
              onChange={(e) => setQuitPin(e.target.value)}
              onKeyDown={async (e) => {
                if (e.key !== "Enter") return;
                try {
                  await api.confirmQuit(quitPin);
                } catch (err) {
                  setQuitErr(String(err));
                }
              }}
            />
            {quitErr && <div className="alert">{quitErr}</div>}
            <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
              <button className="ghost" type="button" onClick={() => setQuitAsk(false)}>
                取消
              </button>
              <button
                className="primary"
                type="button"
                onClick={async () => {
                  try {
                    await api.confirmQuit(quitPin);
                  } catch (err) {
                    setQuitErr(String(err));
                  }
                }}
              >
                确认退出
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="toasts">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <strong>{t.title}</strong>
            <span>{t.detail}</span>
          </div>
        ))}
      </div>
    </div>
  );

  // F5：修复画面（不等于刷新页面）；排查黑屏时可直接按
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "F5") {
        ev.preventDefault();
        void api.forceRepaint().catch(() => {});
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

function Stat({ label, value, accent }: { label: string; value: string; accent?: boolean }) {
  return (
    <div className={`stat${accent ? " accent" : ""}`}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
    </div>
  );

  // F5：修复画面（不等于刷新页面）；排查黑屏时可直接按
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "F5") {
        ev.preventDefault();
        void api.forceRepaint().catch(() => {});
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button className={`tab${active ? " active" : ""}`} onClick={onClick} type="button">
      {children}
    </button>
  );

  // F5：修复画面（不等于刷新页面）；排查黑屏时可直接按
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "F5") {
        ev.preventDefault();
        void api.forceRepaint().catch(() => {});
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
