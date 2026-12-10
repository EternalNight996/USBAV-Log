import { useCallback, useEffect, useState } from "react";
import { api, fmtBytes, fmtTime, VERDICT_LABEL, REASON_CN } from "../api";
import type { ApprovalRow, AuditRow, DeviceRow, EventRow } from "../types";

interface Props {
  pulse: number;
  role: string;
}

/** 关键词高亮：不区分大小写，只高亮第一处，避免整段花 */
function hl(text: string, kw: string) {
  const k = kw.trim();
  if (!k || !text) return text;
  const i = text.toLowerCase().indexOf(k.toLowerCase());
  if (i < 0) return text;
  return (
    <>
      {text.slice(0, i)}
      <mark className="hl">{text.slice(i, i + k.length)}</mark>
      {text.slice(i + k.length)}
    </>
  );
}

export default function History({ pulse, role }: Props) {
  const canAudit = role === "auditor" || role === "admin";
  const isAdmin = role === "admin";
  const [approvals, setApprovals] = useState<ApprovalRow[] | null>(null);
  const [keyword, setKeyword] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [verdict, setVerdict] = useState("");
  const [station, setStation] = useState("");
  const [rows, setRows] = useState<EventRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [audit, setAudit] = useState<AuditRow[] | null>(null);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [exportMsg, setExportMsg] = useState<string | null>(null);

  const search = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await api.queryHistory({
        keyword: keyword.trim() || undefined,
        // 日期选择是本地时区，转成 UTC 再查（否则东八区会整体偏移 8 小时，表现为"查不到"）
        from: from ? new Date(`${from}T00:00:00`).toISOString() : undefined,
        to: to ? new Date(`${to}T23:59:59.999`).toISOString() : undefined,
        verdict: verdict || undefined,
        station: station.trim().toUpperCase() || undefined,
        limit: 500,
      });
      setRows(data);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, [keyword, from, to, verdict, station]);

  useEffect(() => {
    void api.devices(300).then(setDevices).catch(() => {});
  }, [pulse]);

  async function exportEvidence(id: number) {
    try {
      const r = await api.exportEvidence(id);
      setExportMsg(`证据包已生成：${r.path}（SHA256 ${r.sha256.slice(0, 12)}…）`);
    } catch (e) {
      setExportMsg(String(e));
    }
  }

  useEffect(() => {
    void search();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pulse]);

  async function loadApprovals() {
    try {
      setApprovals(await api.listApprovals());
    } catch (e) {
      setError(String(e));
    }
  }

  async function decide(id: number, approve: boolean) {
    try {
      await api.decideApproval(id, approve);
      await loadApprovals();
      await search();
    } catch (e) {
      setError(String(e));
    }
  }

  async function requestDelete(id: number) {
    const note = window.prompt("删除原因（会进入审批流程，管理员批准后仅做软删除）", "记录过期");
    if (note === null) return;
    try {
      await api.requestDelete(id, note);
      await loadApprovals();
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }

  async function toggleAudit() {
    if (audit) {
      setAudit(null);
      return;
    }
    try {
      setAudit(await api.listAudit(200));
    } catch (e) {
      setError(String(e));
    }
  }

  return (
    <section className="page">
      <div className="panel">
        <div className="panel-head">
          <h2>历史查询</h2>
          <span className="hint">按卷标 / 编号 / 盘符 / 主机 / 时间 / 结论筛选，最多 500 条</span>
        </div>

        <div className="filters">
          <label>
            关键词
            <input
              value={keyword}
              placeholder="卷标、编号、盘符、主机名、账号"
              onChange={(e) => setKeyword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void search()}
            />
          </label>
          <label>
            开始日期
            <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
          </label>
          <label>
            结束日期
            <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
          </label>
          <label>
            结论
            <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
              <option value="">全部</option>
              <option value="threat">发现威胁</option>
              <option value="clean">安全</option>
              <option value="released">已放行</option>
              <option value="pending">扫描中</option>
              <option value="blocked">禁止使用</option>
            </select>
          </label>
          <label>
            工站
            <input
              value={station}
              placeholder="MOD / ICS / GEN…"
              onChange={(e) => setStation(e.target.value)}
            />
          </label>
          <button className="primary" type="button" onClick={() => void search()} disabled={busy}>
            {busy ? "查询中…" : "查询"}
          </button>
          <button className="ghost" type="button" onClick={() => void toggleAudit()}>
            {audit ? "隐藏审计日志" : "查看审计日志"}
          </button>
        </div>

        {error && <div className="alert">查询失败：{error}</div>}

        <div className="hint" style={{ padding: "0 14px 10px" }}>
          命中 {rows.length} 条
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>接入时间</th>
                <th>流水号</th>
                <th>U盘编号</th>
                <th>工站</th>
                <th>卷标 / 盘符</th>
                <th>拔出</th>
                <th>主机 / 账号</th>
                <th>结论</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{fmtTime(r.mounted_at)}</td>
                  <td className="mono">{hl(r.event_no, keyword)}</td>
                  <td className="mono">
                    {hl(r.usb_no, keyword)}
                    {r.simulated && (
                      <span className="badge warn" style={{ marginLeft: 6 }}>
                        模拟
                      </span>
                    )}
                  </td>
                  <td>
                    {hl(r.station_name, keyword)} ({hl(r.station_code, keyword)})
                  </td>
                  <td className="mono">
                    {r.volume_label ? (
                      <>
                        {hl(r.volume_label, keyword)} ({hl(r.drive_letter, keyword)})
                      </>
                    ) : (
                      hl(r.drive_letter, keyword)
                    )}
                  </td>
                  <td>
                    {fmtTime(r.unmounted_at)}
                    {r.unmount_reason && (
                      <div className="threat-note">{REASON_CN[r.unmount_reason] ?? r.unmount_reason}</div>
                    )}
                  </td>
                  <td>
                    {r.hostname}
                    <div className="threat-note">{r.win_account}</div>
                  </td>
                  <td>
                    <span className={`badge ${r.verdict === "threat" ? "danger" : r.verdict === "clean" ? "ok" : "warn"}`}>
                      {VERDICT_LABEL[r.verdict] ?? r.verdict}
                    </span>
                  </td>
                  <td>
                    {canAudit && (
                      <>
                        <button className="ghost" type="button" onClick={() => void exportEvidence(r.id)}>
                          证据包
                        </button>{" "}
                      </>
                    )}
                    <button className="ghost" type="button" onClick={() => void requestDelete(r.id)}>
                      申请删除
                    </button>
                  </td>
                </tr>
              ))}
              {rows.length === 0 && !busy && (
                <tr>
                  <td colSpan={9} className="empty">
                    没有符合条件的记录
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <h2>设备档案</h2>
          <span className="hint">共 {devices.length} 支 · 按最后接入时间排序</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>U盘编号</th>
                <th>厂商 / 型号</th>
                <th>磁盘序列号</th>
                <th>容量</th>
                <th>首次发现</th>
                <th>最后接入</th>
                <th>次数</th>
                <th>最近结论</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.id}>
                  <td className="mono">{d.usb_no}</td>
                  <td>
                    {d.vendor} / {d.model}
                  </td>
                  <td className="mono">{d.disk_serial}</td>
                  <td>{fmtBytes(d.capacity_bytes)}</td>
                  <td>{fmtTime(d.first_seen_at)}</td>
                  <td>{fmtTime(d.last_seen_at)}</td>
                  <td>{d.visit_count}</td>
                  <td>
                    <span className={`badge ${d.last_verdict === "threat" ? "danger" : "ok"}`}>
                      {VERDICT_LABEL[d.last_verdict ?? ""] ?? d.last_verdict ?? "—"}
                    </span>
                  </td>
                </tr>
              ))}
              {devices.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">
                    尚无设备档案
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {exportMsg && (
        <div className="export-banner">
          <span className="mono">{exportMsg}</span>
          <button className="ghost" type="button" onClick={() => setExportMsg(null)}>
            关闭
          </button>
        </div>
      )}

      {canAudit && (
        <div className="panel">
          <div className="panel-head">
            <h2>删除审批</h2>
            <span className="hint">
              {isAdmin ? "管理员批准后仅做软删除，记录仍保留可审计" : "仅管理员可批准"}
            </span>
            <button className="ghost" type="button" onClick={() => void loadApprovals()}>
              刷新
            </button>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>申请时间</th>
                  <th>流水号</th>
                  <th>U盘编号</th>
                  <th>申请人</th>
                  <th>原因</th>
                  <th>状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {(approvals ?? []).map((a) => (
                  <tr key={a.id}>
                    <td>{fmtTime(a.requested_at)}</td>
                    <td className="mono">{a.kind === "restore_quarantine" ? "恢复文件" : a.event_no}</td>
                    <td className="mono">{a.kind === "restore_quarantine" ? a.target_desc : a.usb_no}</td>
                    <td>{a.requested_by}</td>
                    <td className="threat-note">{a.note || "—"}</td>
                    <td>
                      <span className={`badge ${a.status === "approved" ? "ok" : a.status === "rejected" ? "danger" : "warn"}`}>
                        {a.status === "pending" ? "待审批" : a.status === "approved" ? "已批准" : "已拒绝"}
                      </span>
                    </td>
                    <td>
                      {isAdmin && a.status === "pending" ? (
                        <>
                          <button className="ghost" type="button" onClick={() => void decide(a.id, true)}>
                            批准
                          </button>{" "}
                          <button className="ghost" type="button" onClick={() => void decide(a.id, false)}>
                            拒绝
                          </button>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {(approvals ?? []).length === 0 && (
                  <tr>
                    <td colSpan={7} className="empty">
                      暂无审批申请
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {audit && (
        <div className="panel">
          <div className="panel-head">
            <h2>审计日志</h2>
            <span className="hint">最近 {audit.length} 条 · 哈希链落库</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>操作者</th>
                  <th>动作</th>
                  <th>对象</th>
                  <th>说明</th>
                </tr>
              </thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td>{fmtTime(a.at)}</td>
                    <td>{a.actor}</td>
                    <td className="mono">{a.action}</td>
                    <td className="mono">{a.target}</td>
                    <td className="threat-note">{a.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
