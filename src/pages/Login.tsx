import { useState } from "react";
import { api } from "../api";
import markUrl from "../assets/logo-mark.svg";
import type { UserView } from "../types";

interface Props {
  onLogin: (u: UserView) => void;
}

export default function Login({ onLogin }: Props) {
  const [username, setUsername] = useState("admin");
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (!username.trim() || !pin.trim()) {
      setError("请输入账号与 PIN");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onLogin(await api.login(username.trim(), pin));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <img src={markUrl} alt="" className="login-logo" />
        <h1>USBAV-Log</h1>
        <p className="login-sub">U 盘安全归档与追溯系统</p>

        <label>
          账号
          <input
            value={username}
            autoFocus
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void submit()}
          />
        </label>
        <label>
          PIN
          <input
            type="password"
            value={pin}
            placeholder="6 位以上"
            onChange={(e) => setPin(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void submit()}
          />
        </label>

        {error && <div className="alert">{error}</div>}

        <button className="primary login-btn" type="button" onClick={() => void submit()} disabled={busy}>
          {busy ? "登录中…" : "登录"}
        </button>

        <p className="login-hint">
          首次使用：admin / 123456（安装时可用 USBAV_ADMIN_PIN 指定）
        </p>
      </div>
    </div>
  );
}
