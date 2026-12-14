import { useEffect, useState } from "react";
import { api, fmtBytes } from "../api";
import { maxSev, rank } from "../sev";
import type { ScanProgress, ScanSummary } from "../types";

interface Props {
  progress: ScanProgress | null;
  summary: ScanSummary | null;
  error: { event_id: number; message: string } | null;
  onClose: () => void;
  onRescan: () => void;
  onAction: () => void;
  role: string;
  /** 发现高危时：必须由用户点确认才能关闭 */
  requireAck?: boolean;
  onAck?: () => void;
}

const PHASE_LABEL: Record<string, string> = {
  enumerating: "清点文件",
  scanning: "扫描中",
  done: "扫描完成",
};

export default function ScanModal({ progress, summary, error, onClose, onRescan, onAction, role, requireAck, onAck }: Props) {
  const canAudit = role === "auditor" || role === "admin";

  const done = !!summary;
  const verdict = summary?.verdict ?? "pending";
  const threats = Array.isArray(summary?.threats) ? summary!.threats : [];
  const percent = done ? 100 : Math.max(0, Math.min(100, progress?.percent ?? 0));
  const elapsed = done ? summary?.elapsed_ms ?? 0 : progress?.elapsed_ms ?? 0;

  // 真实进度只每 1.2 秒更新一次，看起来会"卡住"。这里做平滑推进：
  // 显示值 = max(真实进度, 本地缓动值)，缓动值每 140ms 涨一点，封顶 96%，完成时才到 100%。
  const [eased, setEased] = useState(0);
  const [minSev, setMinSev] = useState(0);
  useEffect(() => {
    if (done) {
      setEased(100);
      return;
    }
    setEased((p: number) => Math.max(p, percent));
    const timer = window.setInterval(() => {
      setEased((p: number) => {
        const target = Math.min(96, Math.max(percent, p + 1.4));
        return target > p ? target : p;
      });
    }, 140);
    return () => window.clearInterval(timer);
  }, [done, percent]);

  if (!progress && !summary && !error) return null;

  const shownPercent = done ? 100 : Math.max(percent, Math.min(96, eased));
  const topSev = maxSev(threats);
  const topRank = rank(topSev ?? undefined);
  const visibleThreats = threats.filter((t) => rank(t.severity) >= minSev);
  const highCount = threats.filter((t) => rank(t.severity) >= 3).length;
  const midCount = threats.filter((t) => rank(t.severity) === 2).length;

  return (
    <div className="modal-mask">
      <div className={`modal scan ${done ? verdict : "running"}`}>
        <div className="modal-head">
          <h2>
            {error
              ? "扫描出错"
              : done
                ? verdict === "clean"
                  ? "扫描完成 · 未发现威胁"
                  : topRank >= 3
                    ? `扫描完成 · 发现 ${threats.length} 项威胁`
                    : topRank === 2
                      ? `扫描完成 · 发现 ${threats.length} 项可疑文件`
                      : `扫描完成 · ${threats.length} 项低风险提示`
                : "正在扫描 U 盘"}
          </h2>
          <span className="modal-sub">
            {summary?.usb_no ?? (progress ? `#${progress.event_id}` : "")}
            {done && summary ? ` · ${summary.total_files} 个文件 · ${fmtBytes(summary.total_bytes)}` : ""}
          </span>
        </div>

        {error ? (
          <div className="modal-body">
            <div className="scan-error">{error.message}</div>
          </div>
        ) : (
          <>
            <div className="modal-body">
              {done && threats.length > 0 && requireAck && (
                <div className={`threat-confirm ${topRank >= 3 ? "" : topRank === 2 ? "watch" : "note"}`}>
                  <strong>{topRank >= 3 ? "需要你确认" : topRank === 2 ? "建议确认" : "低风险提示"}</strong>
                  <span>
                    {topRank >= 3
                      ? `该 U 盘发现 ${highCount} 项高危威胁（病毒 / 木马 / 高危文件），请确认是否继续使用；未确认前不会放行，也不会自动删除任何文件。`
                      : topRank === 2
                        ? `该 U 盘发现 ${midCount} 项可疑文件（如根目录安装包、双扩展名），通常是残留安装包而非病毒；请确认是否放行。`
                        : `该 U 盘仅有 ${threats.length} 项低风险提示（如快捷方式），可选择忽略。`}
                  </span>
                </div>
              )}
              <div className="progress-row">
                <div className={`progress-track ${!done && (!progress || progress.total_files === 0) ? "indeterminate" : ""}`}>
                  <div
                    className={`progress-fill ${done ? (verdict === "clean" ? "ok" : "bad") : ""}`}
                    style={{ width: `${shownPercent}%` }}
                  />
                </div>
                <span className="progress-num">{shownPercent.toFixed(0)}%</span>
              </div>

              <div className="scan-meta">
                <span>阶段：{done ? "完成" : PHASE_LABEL[progress?.phase ?? ""] ?? "扫描中"}</span>
                <span>
                  文件：{progress ? `${progress.done_files}/${progress.total_files}` : "—"}
                </span>
                <span>发现：{done ? threats.length : progress?.threats ?? 0} 项</span>
                <span>耗时：{(elapsed / 1000).toFixed(1)}s</span>
              </div>

              <div className="scan-current" title={progress?.current ?? ""}>
                {done
                  ? verdict === "clean"
                    ? "未发现可疑文件"
                    : "以下文件被判定为威胁，请勿使用该 U 盘"
                  : progress?.current || "准备中…"}
              </div>

              {done && threats.length > 0 && (
                <div className="threat-filter">
                  <span>筛选：</span>
                  <select value={minSev} onChange={(e) => setMinSev(Number(e.target.value))}>
                    <option value={0}>全部（{threats.length}）</option>
                    <option value={2}>中危以上（{highCount + midCount}）</option>
                    <option value={3}>仅高危（{highCount}）</option>
                  </select>
                  {threats.length - visibleThreats.length > 0 && (
                    <span className="hint">已隐藏 {threats.length - visibleThreats.length} 条低风险</span>
                  )}
                </div>
              )}

              {done && threats.length > 0 && (
                <table className="threat-table">
                  <thead>
                    <tr>
                      <th>级别</th>
                      <th>文件</th>
                      <th>判定</th>
                      <th>引擎</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleThreats.map((t, i) => (
                      <tr key={`${t.path}-${i}`}>
                        <td>
                          <span className={`badge ${severityClass(t.severity)}`}>{t.severity}</span>
                        </td>
                        <td className="mono">{t.path}</td>
                        <td>
                          {t.name}
                          {t.note && <div className="threat-note">{t.note}</div>}
                        </td>
                        <td className="mono">{t.engine}</td>
                        <td>
                          {canAudit && (
                            <button
                              className="ghost"
                              type="button"
                              title="把文件移入隔离区（可恢复），并重扫验证"
                              onClick={async () => {
                                if (
                                  !window.confirm(
                                    `将把文件移入隔离区并删除原文件（可恢复）：\n${t.path}\n\n确定执行？`,
                                  )
                                )
                                  return;
                                try {
                                  await api.quarantineThreat(t.id);
                                  onRescan();
                                } catch (e) {
                                  console.error(e);
                                }
                              }}
                            >
                              隔离
                            </button>
                          )}{" "}
                          <button
                            className="ghost"
                            type="button"
                            title="同名文件以后不再告警，并立即重扫验证"
                            onClick={async () => {
                              try {
                                await api.addException(t.id, "name");
                                onRescan();
                              } catch (e) {
                                console.error(e);
                              }
                            }}
                          >
                            例外
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              {done && summary && summary.engines.length > 0 && (
                <div className="scan-engines">引擎：{summary.engines.join(" · ")}</div>
              )}
              {done && summary && summary.engine_errors.length > 0 && (
                <div className="scan-engines warn">未参与：{summary.engine_errors.join(" · ")}</div>
              )}
              {done && summary && summary.suppressed > 0 && (
                <div className="scan-engines">已按例外白名单忽略 {summary.suppressed} 项</div>
              )}
            </div>

            <div className="modal-foot">
              {done || error ? (
                <>
                  {done && threats.length > 0 && requireAck && (
                    <button className="ghost" type="button" onClick={() => onAck?.()}>
                      我已知悉，保留现状
                    </button>
                  )}
                  {done && role === "admin" && summary && (Array.isArray(summary.engines) ? summary.engines.join(",") : String(summary.engines ?? "")).includes("defender") && (
                    <button
                      className="ghost"
                      type="button"
                      title="由 Microsoft Defender 自己隔离/删除命中项（耗时可能较长）"
                      onClick={async () => {
                        if (!window.confirm("将调用 Defender 对本盘执行清除（-Remove），可能耗时数分钟，确定？")) return;
                        try {
                          const msg = await api.defenderClean(summary!.event_id);
                          window.alert(msg);
                          onRescan();
                        } catch (e) {
                          window.alert(String(e));
                        }
                      }}
                    >
                      交给 Defender 清除
                    </button>
                  )}
                  {done && threats.length > 0 && (
                    <button
                      className="primary"
                      type="button"
                      title="把所有威胁文件移入隔离区（可还原）"
                      onClick={async () => {
                        if (!window.confirm(`将把 ${threats.length} 个威胁文件移入隔离区并删除原文件（可在隔离区还原）。确定？`)) return;
                        let ok = 0;
                        for (const t of threats) {
                          try {
                            await api.quarantineThreat(t.id);
                            ok++;
                          } catch {
                            /* 单个失败继续 */
                          }
                        }
                        window.alert(`已隔离 ${ok} / ${threats.length} 个文件`);
                        onRescan();
                      }}
                    >
                      隔离全部
                    </button>
                  )}
                  {done && role === "admin" && threats.length > 0 && (
                    <button
                      className="danger-btn"
                      type="button"
                      title="直接删除威胁文件（不可恢复）"
                      onClick={async () => {
                        if (!window.confirm(`将直接删除 ${threats.length} 个威胁文件，不可恢复！\n\n建议优先使用「隔离全部」。确定删除？`)) return;
                        try {
                          const msg = await api.deleteThreats(summary!.event_id);
                          window.alert(msg);
                          onRescan();
                        } catch (e) {
                          window.alert(String(e));
                        }
                      }}
                    >
                      删除全部
                    </button>
                  )}
                  {done && threats.length > 0 && (
                    <button
                      className="danger-btn"
                      type="button"
                      title="确认该 U 盘可信，允许使用（高风险操作，会写审计）"
                      onClick={async () => {
                        if (!window.confirm(`放行高风险设备？\n该盘仍有 ${threats.length} 项威胁未处理。\n\n放行后仍可在历史查询里追溯。确定放行？`)) return;
                        try {
                          await api.releaseEvent(summary!.event_id, "扫描结果人工放行");
                          onAction();
                        } catch (e) {
                          console.error(e);
                        }
                      }}
                    >
                      放行本次（高风险）
                    </button>
                  )}
                  <button className="ghost" type="button" onClick={onRescan}>
                    重新扫描
                  </button>
                  <button className="primary" type="button" onClick={onClose}>
                    关闭
                  </button>
                </>
              ) : (
                <>
                  <span className="hint">扫描进行中，请勿拔出 U 盘…</span>
                  <button
                    className="ghost"
                    type="button"
                    title="扫描卡住时用；会结束本次扫描（已检出结果保留）"
                    onClick={async () => {
                      if (!window.confirm("结束本次扫描？已检出的结果会保留。")) return;
                      try {
                        if (progress) await api.cancelScan(progress.event_id);
                      } catch (e) {
                        console.error(e);
                      }
                      onClose();
                    }}
                  >
                    结束扫描
                  </button>
                </>
              )}
            </div>
          </>
        )}

        {error && (
          <div className="modal-foot">
            <button className="ghost" type="button" onClick={onRescan}>
              重新扫描
            </button>
            <button className="primary" type="button" onClick={onClose}>
              关闭
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function severityClass(sev: string): string {
  switch (sev) {
    case "critical":
    case "high":
      return "err";
    case "medium":
      return "warn";
    default:
      return "";
  }
}
