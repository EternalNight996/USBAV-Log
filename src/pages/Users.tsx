import { useCallback, useEffect, useState } from "react";
import { api, fmtTime } from "../api";
import type { UserRow } from "../types";

const ROLE_CN: Record<string, string> = {
  operator: "操作员",
  auditor: "审核员",
  admin: "管理员",
};

export default function Users() {
  const [rows, setRows] = useState<UserRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState("operator");
  const [pin, setPin] = useState("");

  const load = useCallback(async () => {
    try {
      setRows(await api.listUsers());
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function add() {
    setError(null);
    try {
      await api.createUser(username.trim(), displayName.trim(), role, pin);
      setUsername("");
      setDisplayName("");
      setPin("");
      await load();
    } catch (e) {
      setError(String(e));
    }
  }

  async function toggle(u: UserRow) {
    try {
      await api.setUserEnabled(u.username, !u.enabled);
      await load();
    } catch (e) {
      setError(String(e));
    }
  }

  async function reset(u: UserRow) {
    const next = window.prompt(`为 ${u.username} 设置新 PIN（至少 6 位）`);
    if (!next) return;
    try {
      await api.resetPin(u.username, next);
      await load();
    } catch (e) {
      setError(String(e));
    }
  }

  return (
    <section className="page">
      <div className="panel">
        <div className="panel-head">
          <h2>账号与角色</h2>
          <span className="hint">操作员：插盘/命名 · 审核员：放行/例外/导出 · 管理员：账号与审批</span>
        </div>

        <div className="filters">
          <label>
            账号
            <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="如 line01" />
          </label>
          <label>
            姓名
            <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="张三" />
          </label>
          <label>
            角色
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="operator">操作员</option>
              <option value="auditor">审核员</option>
              <option value="admin">管理员</option>
            </select>
          </label>
          <label>
            初始 PIN
            <input value={pin} onChange={(e) => setPin(e.target.value)} placeholder="≥6 位" />
          </label>
          <button className="primary" type="button" onClick={() => void add()}>
            新增账号
          </button>
        </div>

        {error && <div className="alert">{error}</div>}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>账号</th>
                <th>姓名</th>
                <th>角色</th>
                <th>状态</th>
                <th>最近登录</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.id}>
                  <td className="mono">{u.username}</td>
                  <td>{u.display_name || "—"}</td>
                  <td>
                    <span className={`badge ${u.role === "admin" ? "danger" : u.role === "auditor" ? "warn" : "ok"}`}>
                      {ROLE_CN[u.role] ?? u.role}
                    </span>
                  </td>
                  <td>{u.enabled ? "启用" : "停用"}</td>
                  <td>{fmtTime(u.last_login_at)}</td>
                  <td>
                    <button className="ghost" type="button" onClick={() => void toggle(u)}>
                      {u.enabled ? "停用" : "启用"}
                    </button>{" "}
                    <button className="ghost" type="button" onClick={() => void reset(u)}>
                      重置 PIN
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
