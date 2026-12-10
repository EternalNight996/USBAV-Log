import { useCallback, useEffect, useState } from "react";
import { api, fmtBytes, fmtTime } from "../api";
import type { QuarantineInfo, QuarantineRow } from "../types";

export default function Quarantine({ role }: { role: string }) {
  const isAdmin = role === "admin";
  const [rows, setRows] = useState<QuarantineRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<QuarantineInfo | null>(null);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setRows(await api.listQuarantine());
      setInfo(await api.quarantineInfo());
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function restore(r: QuarantineRow) {
    setBusy(r.id);
    try {
      await api.restoreQuarantine(r.id, "误报恢复");
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  }

  async function purge(r: QuarantineRow) {
    if (!window.confirm(`彻底删除隔离文件，不可恢复：\n${r.orig_path}\n\n确定？`)) return;
    setBusy(r.id);
    try {
      await api.purgeQuarantine(r.id);
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  }

  const active = rows.filter((r) => r.action === "quarantined");

  return (
    <section className="page">
      <div className="panel">
        <div className="panel-head">
          <h2>隔离区</h2>
          <span className="hint">
            在库 {active.length} 个文件 · {fmtBytes(info?.used_bytes ?? 0)} · 保留 {info?.retention_days ?? 90} 天 · 上限 {fmtBytes(info?.max_bytes ?? 0)}
            {info?.retention_days ? "（超期或超额会自动销毁最早的隔离文件）" : ""}
          </span>
          <button className="ghost" type="button" onClick={() => void load()}>
            刷新
          </button>
        </div>

        {error && <div className="alert">{error}</div>}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>隔离时间</th>
                <th>U盘编号</th>
                <th>原路径</th>
                <th>大小</th>
                <th>SHA256</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{fmtTime(r.at)}</td>
                  <td className="mono">{r.usb_no || "—"}</td>
                  <td className="mono">{r.orig_path}</td>
                  <td>{fmtBytes(r.size)}</td>
                  <td className="mono" title={r.sha256}>
                    {r.sha256.slice(0, 12)}…
                  </td>
                  <td>
                    <span
                      className={`badge ${r.action === "quarantined" ? "warn" : r.action === "restored" ? "ok" : "danger"}`}
                    >
                      {r.action === "quarantined" ? (r.encrypted ? "隔离中 · 已加密" : "隔离中") : r.action === "restored" ? "已恢复" : "已销毁"}
                    </span>
                  </td>
                  <td>
                    {r.action === "quarantined" ? (
                      <>
                        {isAdmin ? (
                          <button
                            className="ghost"
                            type="button"
                            disabled={busy === r.id}
                            onClick={() => void restore(r)}
                          >
                            还原
                          </button>
                        ) : (
                          <button
                            className="ghost"
                            type="button"
                            disabled={busy === r.id}
                            title="恢复需要管理员审批"
                            onClick={async () => {
                              setBusy(r.id);
                              try {
                                await api.requestRestore(r.id, "误报，申请恢复");
                                window.alert("已提交还原申请，等待管理员审批");
                              } catch (e) {
                                setError(String(e));
                              } finally {
                                setBusy(null);
                              }
                            }}
                          >
                            申请还原
                          </button>
                        )}{" "}
                        {isAdmin && (
                          <button
                            className="ghost"
                            type="button"
                            disabled={busy === r.id}
                            onClick={() => void purge(r)}
                          >
                            彻底删除
                          </button>
                        )}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    隔离区为空
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
