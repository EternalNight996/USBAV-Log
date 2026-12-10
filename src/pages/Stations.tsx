import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import type { StationRow } from "../types";

interface FormState {
  code: string;
  nameZh: string;
  nameEn: string;
  sort: number;
  note: string;
  enabled: boolean;
}

const EMPTY: FormState = {
  code: "",
  nameZh: "",
  nameEn: "",
  sort: 0,
  note: "",
  enabled: true,
};

export default function Stations({ onChanged }: { onChanged: () => void }) {
  const [rows, setRows] = useState<StationRow[]>([]);
  const [current, setCurrent] = useState<string>("");
  const [form, setForm] = useState<FormState>(EMPTY);
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [list, overview] = await Promise.all([api.stations(), api.overview()]);
      setRows(list);
      setCurrent(overview.station_code);
    } catch (e) {
      setMessage(`读取失败：${e}`);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function bind(code: string) {
    try {
      await api.setStation(code);
      setCurrent(code);
      setMessage(`本机已绑定工站 ${code}，此后新接入的 U 盘按该工站发号`);
      onChanged();
    } catch (e) {
      setMessage(`绑定失败：${e}`);
    }
  }

  async function submit() {
    try {
      await api.saveStation(form);
      setMessage(`工站 ${form.code.toUpperCase()} 已保存`);
      setForm(EMPTY);
      await load();
      onChanged();
    } catch (e) {
      setMessage(`保存失败：${e}`);
    }
  }

  function edit(row: StationRow) {
    setForm({
      code: row.code,
      nameZh: row.name_zh,
      nameEn: row.name_en,
      sort: row.sort,
      note: row.note,
      enabled: row.enabled,
    });
  }

  return (
    <>
      <section className="panel">
        <div className="panel-head">
          <h2>工站列表</h2>
          <span className="hint">U 盘编号格式：USBAV-&lt;工站缩写&gt;-&lt;日期&gt;-&lt;流水&gt;</span>
        </div>
        <div className="panel-body">
          <table>
            <thead>
              <tr>
                <th>缩写</th>
                <th>中文名</th>
                <th>英文名</th>
                <th>排序</th>
                <th>档案数</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.code}>
                  <td className="mono">
                    {r.code}
                    {r.code === current && (
                      <span className="badge info" style={{ marginLeft: 6 }}>
                        本机
                      </span>
                    )}
                  </td>
                  <td>{r.name_zh}</td>
                  <td>{r.name_en || "—"}</td>
                  <td>{r.sort}</td>
                  <td>{r.device_count}</td>
                  <td>
                    <span className={`badge ${r.enabled ? "ok" : "warn"}`}>
                      {r.enabled ? "启用" : "停用"}
                    </span>
                  </td>
                  <td>
                    <button className="ghost" type="button" onClick={() => edit(r)}>
                      编辑
                    </button>{" "}
                    <button
                      className="ghost"
                      type="button"
                      disabled={r.code === current || !r.enabled}
                      onClick={() => void bind(r.code)}
                    >
                      设为当前工站
                    </button>{" "}
                    <button
                      className="danger-btn"
                      type="button"
                      onClick={async () => {
                        if (!window.confirm(`删除工站 ${r.code}（${r.name_zh}）？\n已产生记录的工站不能删除，只能停用。`)) return;
                        try {
                          await api.deleteStation(r.code);
                          await load();
                          onChanged();
                          setMessage(`工站 ${r.code} 已删除`);
                        } catch (e) {
                          setMessage(`删除失败：${e}`);
                        }
                      }}
                    >
                      删除
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>{form.code ? `编辑工站 ${form.code}` : "新增工站"}</h2>
          <span className="hint">缩写 2–4 位大写字母/数字，生成编号后不可改</span>
        </div>
        <div className="form-grid">
          <label className="field">
            缩写
            <input
              type="text"
              value={form.code}
              maxLength={4}
              placeholder="如 SMT"
              onChange={(e) => setForm({ ...form, code: e.target.value.toUpperCase() })}
            />
          </label>
          <label className="field">
            中文名
            <input
              type="text"
              value={form.nameZh}
              placeholder="如 表面贴装"
              onChange={(e) => setForm({ ...form, nameZh: e.target.value })}
            />
          </label>
          <label className="field">
            英文名
            <input
              type="text"
              value={form.nameEn}
              placeholder="如 Surface Mount"
              onChange={(e) => setForm({ ...form, nameEn: e.target.value })}
            />
          </label>
          <label className="field">
            排序
            <input
              type="number"
              value={form.sort}
              onChange={(e) => setForm({ ...form, sort: Number(e.target.value) || 0 })}
            />
          </label>
          <label className="field">
            状态
            <select
              value={form.enabled ? "1" : "0"}
              onChange={(e) => setForm({ ...form, enabled: e.target.value === "1" })}
            >
              <option value="1">启用</option>
              <option value="0">停用</option>
            </select>
          </label>
          <label className="field" style={{ gridColumn: "1 / -1" }}>
            备注
            <input
              type="text"
              value={form.note}
              onChange={(e) => setForm({ ...form, note: e.target.value })}
            />
          </label>
        </div>
        <div className="toolbar">
          <button className="primary" type="button" onClick={() => void submit()}>
            保存工站
          </button>
          <button className="ghost" type="button" onClick={() => setForm(EMPTY)}>
            清空
          </button>
          {message && <span className="hint">{message}</span>}
        </div>
      </section>
    </>
  );
}
