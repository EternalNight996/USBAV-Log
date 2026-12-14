import { useCallback, useEffect, useState } from "react";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { api, fmtTime, VERDICT_LABEL } from "../api";
import type { ActiveRow, DeepScanStatus, RenameResult } from "../types";

/**
 * 主界面只服务于「当前插着的 U 盘」：
 * 操作（命名/扫描/放行/证据包）只对在线设备开放；历史流水与档案去「历史查询」看。
 */
export default function Devices({
  pulse,
  role,
  onScanRequested,
}: {
  pulse: number;
  role: string;
  onScanRequested?: (eventId: number) => void;
}) {
  const [deep, setDeep] = useState<DeepScanStatus | null>(null);
  const [active, setActive] = useState<ActiveRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [renameResults, setRenameResults] = useState<RenameResult[] | null>(null);
  const [exportInfo, setExportInfo] = useState<{ text: string; path: string } | null>(null);

  const canAudit = role === "auditor" || role === "admin";

  const [mode, setMode] = useState<"gui" | "service">("gui");

  const load = useCallback(async () => {
    try {
      setActive(await api.active());
      setMode(((await api.runtimeMode()) as "gui" | "service") ?? "gui");
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, pulse]);

  // 在线列表实时刷新：1 秒一次（拔盘后尽快消失）。
  // 只读、开销很小：一次 SQL + GetLogicalDrives 校验。
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [load]);

  useEffect(() => {
    if (role !== "admin") return;
    let alive = true;
    const timer = window.setInterval(async () => {
      try {
        const s = await api.deepScanStatus();
        if (!alive) return;
        setDeep(s);
        if (s && !s.running && s.done) {
          // 完成后刷新一次在线状态
          void load();
        }
      } catch {
        /* 忽略 */
      }
    }, 700);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [role, load]);

  async function rename(a: ActiveRow) {
    setBusy(`name-${a.event_id}`);
    try {
      if (mode === "service") {
        const label = await api.submitCommand("rename", a.event_id);
        setExportInfo({ text: `已把 ${a.drive} 命名为 ${label}`, path: "" });
      } else {
        const label = await api.renameVolume(a.event_id);
        setExportInfo({ text: `已把 ${a.drive} 命名为 ${label}`, path: "" });
      }
      await load();
    } catch (e) {
      setExportInfo({ text: `命名失败：${e}`, path: "" });
    } finally {
      setBusy(null);
    }
  }

  async function evidence(a: ActiveRow) {
    setBusy(`ev-${a.event_id}`);
    try {
      const r = await api.exportEvidence(a.event_id);
      setExportInfo({
        text: `证据包已生成（${r.threats} 项威胁，SHA256 ${r.sha256.slice(0, 12)}…）`,
        path: r.path,
      });
    } catch (e) {
      setExportInfo({ text: `证据包生成失败：${e}`, path: "" });
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="page">
      <div className="panel">
        <div className="panel-head">
          <h2>当前在线 U 盘</h2>
          <span className="hint">
            轮询 1.5s · 在线 {active.length} 个 · {mode === "service" ? "服务端监控" : "本地监控"} · 历史流水请到「历史查询」
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              className="ghost"
              type="button"
              title="把所有当前插着的 U 盘卷标改成「工站-编号」"
              onClick={async () => {
                try {
                  if (mode === "service") {
                    const raw = await api.submitCommand("rename_all");
                    setExportInfo({ text: `一键命名（服务执行）：${raw}`, path: "" });
                  } else {
                    setRenameResults(await api.renameAll());
                  }
                  await load();
                } catch (e) {
                  setExportInfo({ text: `批量命名失败：${e}`, path: "" });
                }
              }}
            >
              一键命名全部
            </button>
            <button className="ghost" type="button" onClick={() => void load()}>
              刷新
            </button>
          </div>
        </div>

        {error && <div className="alert">读取在线设备失败：{error}</div>}

        {renameResults && (
          <div className="export-banner">
            <span>
              批量命名：成功 {renameResults.filter((r) => r.ok).length} / 共 {renameResults.length}
            </span>
            {renameResults.some((r) => !r.ok) && (
              <span className="hint">
                {renameResults
                  .filter((r) => !r.ok)
                  .map((r) => `${r.drive} ${r.error}`)
                  .join("；")}
              </span>
            )}
            <button className="ghost" type="button" onClick={() => setRenameResults(null)}>
              关闭
            </button>
          </div>
        )}

        {exportInfo && (
          <div className="export-banner">
            <span>{exportInfo.text}</span>
            {exportInfo.path && (
              <>
                <code title={exportInfo.path}>{exportInfo.path}</code>
                <button
                  className="ghost"
                  type="button"
                  onClick={() => void revealItemInDir(exportInfo.path)}
                >
                  定位文件
                </button>
              </>
            )}
            <button className="ghost" type="button" onClick={() => setExportInfo(null)}>
              关闭
            </button>
          </div>
        )}

        <div className="online-grid">
          {active.map((a) => (
            <div
              className={`online-card ${
                a.max_severity >= 3
                  ? "has-threat"
                  : a.max_severity === 2
                    ? "has-watch"
                    : a.max_severity === 1
                      ? "has-note"
                      : a.verdict === "clean"
                        ? "is-clean"
                        : ""
              }`}
              key={a.event_id}
            >
              <div className="online-head">
                <div className="online-title">
                  <span className="online-label">
                    {a.volume_label || "（未命名）"}
                  </span>
                  <span className="online-drive">{a.drive}</span>
                  {a.simulated && <span className="badge warn">模拟</span>}
                </div>
                <span
                  className={`badge ${
                    a.max_severity >= 3
                      ? "threat"
                      : a.max_severity === 2
                        ? "warn"
                        : a.threats > 0
                          ? "info"
                          : a.verdict === "clean"
                            ? "ok"
                            : "warn"
                  }`}
                >
                  {a.max_severity >= 3
                    ? "发现威胁"
                    : a.max_severity === 2
                      ? "发现可疑"
                      : a.threats > 0
                        ? "发现提示"
                        : VERDICT_LABEL[a.verdict] ?? a.verdict}
                </span>
              </div>

              <div className="online-meta">
                <div className="meta-item">
                  <span className="meta-k">设备编号</span>
                  <span className="meta-v mono">{a.usb_no}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-k">工站</span>
                  <span className="meta-v">
                    {a.station_name}（{a.station_code}）
                  </span>
                </div>
                <div className="meta-item">
                  <span className="meta-k">文件系统</span>
                  <span className="meta-v">{a.fs_type}</span>
                </div>
                <div className={`meta-item ${a.threats > 0 ? "danger-text" : ""}`}>
                  <span className="meta-k">接入时间</span>
                  <span className="meta-v">{fmtTime(a.mounted_at)}</span>
                </div>
                <div className="meta-item meta-wide">
                  <span className="meta-k">引擎</span>
                  <span className="meta-v" title={a.engines}>
                    {a.engines
                      ? a.engines.split(",").map((s) => s.split(":")[0]).join(" + ")
                      : "未扫描"}
                  </span>
                </div>
              </div>

              {a.threats > 0 && (
                <div
                  className={`threat-line ${
                    a.max_severity >= 3 ? "" : a.max_severity === 2 ? "watch" : "note"
                  }`}
                >
                  <span className="threat-dot" />
                  {a.max_severity >= 3
                    ? `发现 ${a.threats} 项高危威胁，请立即处理`
                    : a.max_severity === 2
                      ? `发现 ${a.threats} 项可疑文件，建议确认`
                      : `发现 ${a.threats} 项低风险提示`}
                </div>
              )}
              <div className="online-actions">
                <button
                  className="ghost"
                  type="button"
                  disabled={busy === `name-${a.event_id}`}
                  onClick={() => void rename(a)}
                >
                  命名
                </button>
                <button
                  className="ghost"
                  type="button"
                  onClick={async () => {
                    onScanRequested?.(a.event_id);
                    try {
                      if (mode === "service") {
                        await api.submitCommand("start_scan", a.event_id);
                      } else {
                        await api.startScan(a.event_id);
                      }
                    } catch (e) {
                      setExportInfo({ text: `扫描启动失败：${e}`, path: "" });
                    }
                  }}
                >
                  重新扫描
                </button>
                {canAudit && (a.verdict === "threat" || a.verdict === "blocked") && (
                  <button
                    className="ghost"
                    type="button"
                    onClick={async () => {
                      try {
                        await api.releaseEvent(a.event_id, "人工放行");
                        await load();
                      } catch (e) {
                        setExportInfo({ text: `放行失败：${e}`, path: "" });
                      }
                    }}
                  >
                    放行
                  </button>
                )}
                {canAudit && (
                  <button
                    className="ghost"
                    type="button"
                    disabled={busy === `ev-${a.event_id}`}
                    onClick={() => void evidence(a)}
                  >
                    {busy === `ev-${a.event_id}` ? "生成中…" : "证据包"}
                  </button>
                )}
                {role === "admin" && a.threats > 0 && (
                  <button
                    className="danger-btn"
                    type="button"
                    title="调用 Microsoft Defender 清除本盘威胁（会删除文件，需确认）"
                    onClick={async () => {
                      if (!window.confirm(`将调用 Defender 清除本盘威胁（会删除文件，不可撤销）。\n盘符：${a.drive}\n继续？`)) return;
                      setBusy(`clean-${a.event_id}`);
                      try {
                        const msg = await api.defenderClean(a.event_id);
                        setExportInfo({ text: msg, path: "" });
                        await load();
                      } catch (e) {
                        setExportInfo({ text: `杀毒失败：${e}`, path: "" });
                      } finally {
                        setBusy(null);
                      }
                    }}
                  >
                    {busy === `clean-${a.event_id}` ? "杀毒中…" : "杀毒"}
                  </button>
                )}
                {role === "admin" && (
                  deep && deep.running && deep.event_id === a.event_id ? (
                    <button
                      className="danger-btn"
                      type="button"
                      onClick={async () => {
                        try {
                          await api.deepScanStop();
                        } catch (e) {
                          setExportInfo({ text: `停止失败：${e}`, path: "" });
                        }
                      }}
                    >
                      立即停止
                    </button>
                  ) : (
                    <button
                      className="ghost"
                      type="button"
                      title="用 Microsoft Defender 对该盘做一次深度扫描（只检测、不处置；可随时停止）"
                      onClick={async () => {
                        if (!window.confirm("将调用 Defender 对该盘做深度扫描（只检测、不处置），可能耗时数分钟。继续？")) return;
                        try {
                          await api.defenderDeepScan(a.event_id);
                        } catch (e) {
                          setExportInfo({ text: `深扫启动失败：${e}`, path: "" });
                        }
                      }}
                    >
                      Defender 深扫
                    </button>
                  )
                )}              </div>

              {role === "admin" && deep && deep.event_id === a.event_id && (deep.running || deep.done) && (
                <div className="deep-progress">
                  <div className="deep-head">
                    <span>{deep.running ? "Defender 深扫进行中…" : deep.cancelled ? "已停止" : deep.message}</span>
                    <span className="hint">已用 {Math.round(deep.elapsed_ms / 1000)}s{deep.hits > 0 ? ` · 命中 ${deep.hits}` : ""}</span>
                  </div>
                  <div className="progress-track indeterminate">
                    <div className="progress-fill" />
                  </div>
                  {deep.tail && <pre className="deep-tail">{deep.tail}</pre>}
                  {!deep.running && deep.done && (
                    <button className="ghost" type="button" onClick={() => setDeep(null)}>
                      收起
                    </button>
                  )}
                </div>
              )}
            </div>
          ))}

          {active.length === 0 && (
            <div className="empty" style={{ padding: 40 }}>
              当前没有插入的 U 盘 · 插入后会自动扫描并出现在这里
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
