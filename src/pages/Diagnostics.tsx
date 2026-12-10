import { useCallback, useEffect, useState } from "react";
import { api, fmtBytes } from "../api";
import type { EngineInfo, Overview, VolumeProbe } from "../types";

export default function Diagnostics({ overview }: { overview: Overview | null }) {
  const [rows, setRows] = useState<VolumeProbe[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [engines, setEngines] = useState<EngineInfo[]>([]);
  const [hashCount, setHashCount] = useState(0);
  const [hashPath, setHashPath] = useState("");
  const [hashMsg, setHashMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setRows(await api.probeVolumes());
      setError(null);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    void api.engineStatus().then(setEngines).catch(() => {});
    void api.hashlistCount().then(setHashCount).catch(() => {});
  }, [load]);

  return (
    <>
      <section className="panel">
        <div className="panel-head">
          <h2>私有特征库</h2>
          <span className="hint">自建哈希黑名单，与官方离线库并存</span>
        </div>
        <div className="modal-body" style={{ display: "grid", gap: 10 }}>
          <div className="hint">
            当前私有库：<strong>{hashCount}</strong> 条（文件格式：每行 <code>sha256</code> 或
            <code>sha256,名称,级别</code>，忽略空行与 # 注释）
          </div>
          <label className="field-row">
            <span>文件路径</span>
            <input
              value={hashPath}
              placeholder="例如 D:\signatures\private.txt"
              onChange={(e) => setHashPath(e.target.value)}
            />
          </label>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button
              className="primary"
              type="button"
              disabled={!hashPath.trim()}
              onClick={async () => {
                try {
                  const r = await api.importHashlist(hashPath.trim(), "私有库导入");
                  setHashMsg(`导入完成：新增 ${r.added} 条，跳过 ${r.skipped}，无效 ${r.invalid}`);
                  setHashCount(await api.hashlistCount());
                } catch (e) {
                  setHashMsg(`导入失败：${e}`);
                }
              }}
            >
              导入
            </button>
            <button
              className="danger-btn"
              type="button"
              onClick={async () => {
                if (!window.confirm("清空私有特征库？官方离线库不受影响。")) return;
                try {
                  const n = await api.clearHashlist();
                  setHashMsg(`已清空 ${n} 条私有特征`);
                  setHashCount(0);
                } catch (e) {
                  setHashMsg(`清空失败：${e}`);
                }
              }}
            >
              清空私有库
            </button>
          </div>
          {hashMsg && <div className="hint">{hashMsg}</div>}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>杀毒引擎</h2>
          <span className="hint">真实可用性检测（不是硬编码文案）</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>引擎</th>
                <th>状态</th>
                <th>说明</th>
              </tr>
            </thead>
            <tbody>
              {engines.map((e) => (
                <tr key={e.id}>
                  <td>{e.label}</td>
                  <td>
                    <span className={`badge ${e.available ? "ok" : "warn"}`}>
                      {e.available ? "可用" : "未就绪"}
                    </span>
                  </td>
                  <td className="threat-note">{e.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>本机信息</h2>
          <span className="hint">M0 阶段：仅建档编号，尚未接入杀毒引擎</span>
        </div>
        <div className="panel-body">
          <table>
            <tbody>
              <tr>
                <td style={{ width: 180, color: "#8b98a5" }}>主机名</td>
                <td className="mono">{overview?.hostname || "—"}</td>
              </tr>
              <tr>
                <td style={{ color: "#8b98a5" }}>本机工站</td>
                <td className="mono">
                  {overview ? `${overview.station_code} · ${overview.station_name}` : "—"}
                </td>
              </tr>
              <tr>
                <td style={{ color: "#8b98a5" }}>数据库</td>
                <td className="mono">{overview?.db_path || "—"}</td>
              </tr>
              <tr>
                <td style={{ color: "#8b98a5" }}>引擎状态</td>
                <td>{overview?.engine || "—"}</td>
              </tr>
              <tr>
                <td style={{ color: "#8b98a5" }}>版本</td>
                <td className="mono">v{overview?.version || "—"}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>卷探测（验证设备识别链路）</h2>
          <span className="hint">
            可移动磁盘才会触发建档；插入 U 盘后点刷新查看序列号与指纹
          </span>
        </div>
        <div className="toolbar">
          <button className="primary" type="button" onClick={() => void load()} disabled={loading}>
            {loading ? "探测中…" : "刷新探测"}
          </button>
          {error && <span className="hint">探测失败：{error}</span>}
        </div>
        <div className="panel-body">
          {rows.length === 0 ? (
            <div className="empty">未探测到任何卷。</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>盘符</th>
                  <th>类型</th>
                  <th>卷标</th>
                  <th>文件系统</th>
                  <th>容量</th>
                  <th>可用</th>
                  <th>厂商</th>
                  <th>型号</th>
                  <th>磁盘序列号</th>
                  <th>总线</th>
                  <th>指纹</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.drive}>
                    <td className="mono">{r.drive}</td>
                    <td>
                      {r.drive_type_name}
                      {r.is_usb && (
                        <span className="badge info" style={{ marginLeft: 6 }}>
                          USB
                        </span>
                      )}
                    </td>
                    <td>{r.volume_label || "—"}</td>
                    <td>{r.fs_type || "—"}</td>
                    <td>{fmtBytes(r.total_bytes)}</td>
                    <td>{fmtBytes(r.free_bytes)}</td>
                    <td>{r.vendor || "—"}</td>
                    <td>{r.product || "—"}</td>
                    <td className="mono">{r.disk_serial || "—"}</td>
                    <td className="mono">0x{r.bus_type.toString(16)}</td>
                    <td className="mono">{r.fingerprint}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>M0 说明</h2>
        </div>
        <div className="note">
          · 当前实现：1.5s 轮询可移动卷 → 读取磁盘序列号/VID 型号/容量 → 计算指纹 →
          首次出现分配编号 <code>USBAV-&lt;工站&gt;-&lt;日期&gt;-&lt;流水&gt;</code> → 写入
          <code>devices</code> 与 <code>insert_events</code>。
          <br />
          · 拔出时自动回填 <code>unmounted_at</code>。
          <br />
          · 下一步（M1）：接入 Defender / ClamAV 引擎、两阶段进度弹窗、威胁落库。
        </div>
      </section>
    </>
  );
}
