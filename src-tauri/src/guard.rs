//! 防退出加固（guard）
//!
//! 诚实边界：Windows 下本地管理员总能结束用户态进程（任务管理器 / taskkill / PsExec）。
//! 本模块提供三层现实有效的防护，而不是"绝对禁止"：
//!
//! 1. `--watchdog` 看护进程：主程序被结束后自动拉起，并写审计
//! 2. `--install-guardian` 注册计划任务：登录时启动看护进程，并每 5 分钟自愈
//! 3. `--kiosk-lock on` 关闭当前用户的任务管理器（注册表策略）
//!
//! 真正的"杀不掉"需要 Windows 服务 + 标准用户 + AppLocker/ASR，或内核驱动（ObRegisterCallbacks），
//! 属后续架构改造，见 docs/17。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn marker_dir() -> PathBuf {
    if let Ok(p) = std::env::var("USBAV_MARKER_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("USBAV-Log")
}

fn quit_marker() -> PathBuf {
    marker_dir().join("quit.ok")
}

/// 正常退出前调用：写一个"干净退出"标记，看护进程据此决定不再拉起
pub fn mark_clean_exit() {
    let dir = marker_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(quit_marker(), chrono::Utc::now().to_rfc3339());
}

fn was_clean_exit(_since: Instant) -> bool {
    // 以标记文件内容里的时间为准（比文件 mtime 可靠，避免沙箱/时钟问题）
    let Ok(text) = std::fs::read_to_string(quit_marker()) else {
        return false;
    };
    let Ok(ts) = chrono::DateTime::parse_from_rfc3339(text.trim()) else {
        return false;
    };
    let age = chrono::Utc::now() - ts.with_timezone(&chrono::Utc);
    age.num_seconds() < 15
}

fn write_audit(action: &str, detail: &str) {
    // 看护进程独立写审计（复用主程序的 DB 解析与审计模块）
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(rt) = rt else { return };
    let _ = rt.block_on(async {
        let db = crate::db::Db::open(crate::db::resolve_db_path()).await?;
        crate::audit::write(&db.pool, "guard", action, "usbav-log", detail).await?;
        Ok::<(), anyhow::Error>(())
    });
}

/// 看护循环：启动主程序；若它被杀（没有干净退出标记），自动拉起
pub fn run_watchdog(exe: PathBuf) {
    crate::init_tracing();
    let mut restarts = 0u32;
    let window_start = Instant::now();
    loop {
        let started = Instant::now();
        let mut cmd = Command::new(&exe);
        // 看护进程不能再带 --watchdog，避免递归
        cmd.arg("--no-guard");
        tracing::info!("看护进程启动主程序: {}", exe.display());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("启动主程序失败: {e}");
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        let status = child.wait();
        let clean = was_clean_exit(started);
        if clean {
            tracing::info!("主程序正常退出（管理员确认），看护进程结束");
            return;
        }
        match status {
            Ok(s) => tracing::warn!("主程序退出码 {:?}，判定为异常退出", s.code()),
            Err(e) => tracing::warn!("等待主程序失败: {e}"),
        }
        write_audit("app.abnormal_exit", "看护进程检测到主程序被结束");
        restarts += 1;
        if restarts > 30 {
            tracing::error!("异常退出次数过多（{restarts}），为避免死循环停止看护");
            return;
        }
        if window_start.elapsed() > Duration::from_secs(3600) {
            restarts = 1;
        }
        let delay = Duration::from_secs(3);
        tracing::warn!("{delay:?} 后重新拉起（第 {restarts} 次）");
        std::thread::sleep(delay);
    }
}

/// 注册/卸载计划任务（登录启动 + 每 5 分钟自愈）
pub fn install_guardian(exe: &Path) -> Result<String, String> {
    let exe_path = exe
        .canonicalize()
        .unwrap_or_else(|_| exe.to_path_buf())
        .to_string_lossy()
        .to_string();
    let tr = format!("\"{exe_path}\" --watchdog");

    let run = |args: &[&str]| -> Result<(), String> {
        let out = Command::new("schtasks")
            .args(args)
            .output()
            .map_err(|e| format!("调用 schtasks 失败: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    };

    // 1) 登录触发
    run(&[
        "/Create",
        "/TN",
        "USBAV-Log-Guardian",
        "/TR",
        &tr,
        "/SC",
        "ONLOGON",
        "/RL",
        "HIGHEST",
        "/F",
    ])
    .map_err(|e| format!("注册登录任务失败：{e}"))?;

    // 2) 每 5 分钟兜底（看护进程若被杀，由计划任务重新拉起）
    let keep = run(&[
        "/Create",
        "/TN",
        "USBAV-Log-Guardian-Keep",
        "/TR",
        &tr,
        "/SC",
        "MINUTE",
        "/MO",
        "5",
        "/RL",
        "HIGHEST",
        "/F",
    ]);
    match keep {
        Ok(()) => Ok(
            "已注册计划任务 USBAV-Log-Guardian（登录启动）+ USBAV-Log-Guardian-Keep（每 5 分钟自愈）"
                .to_string(),
        ),
        Err(e) => Ok(format!(
            "已注册登录任务 USBAV-Log-Guardian；但每 5 分钟自愈任务创建失败（{e}），只能靠登录启动"
        )),
    }
}

pub fn remove_guardian() -> Result<String, String> {
    let mut removed = 0;
    for name in ["USBAV-Log-Guardian", "USBAV-Log-Guardian-Keep"] {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", name, "/F"])
            .output()
            .map_err(|e| format!("调用 schtasks 失败: {e}"))?;
        if out.status.success() {
            removed += 1;
        }
    }
    Ok(format!("已删除 {removed} 个看护计划任务"))
}
/// 开关当前用户的任务管理器（HKCU 策略，普通用户无法自行改回）
pub fn set_task_manager_disabled(disabled: bool) -> Result<String, String> {
    // 先试当前用户（普通用户即可写），失败再试机器级（需要管理员）
    let pairs = [
        ("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "当前用户"),
        ("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "本机"),
    ];
    let mut errors = Vec::new();
    for (key, scope) in pairs {
        let out = if disabled {
            Command::new("reg")
                .args([
                    "add", key, "/v", "DisableTaskMgr", "/t", "REG_DWORD", "/d", "1", "/f",
                ])
                .output()
        } else {
            Command::new("reg")
                .args(["delete", key, "/v", "DisableTaskMgr", "/f"])
                .output()
        };
        match out {
            Ok(o) if o.status.success() => {
                return Ok(if disabled {
                    format!("已禁用{scope}的任务管理器")
                } else {
                    format!("已恢复{scope}的任务管理器")
                });
            }
            Ok(o) => errors.push(format!(
                "{scope}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => errors.push(format!("{scope}: {e}")),
        }
    }
    Err(format!(
        "设置任务管理器策略失败（可能被系统策略或权限限制）：{}",
        errors.join("；")
    ))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_marker_roundtrip() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-data")
            .join(format!("guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("USBAV_MARKER_DIR", &dir) };
        mark_clean_exit();
        assert!(quit_marker().is_file());
        assert!(was_clean_exit(Instant::now()));
        let _ = std::fs::remove_file(quit_marker());
        assert!(!was_clean_exit(Instant::now()));
    }
}
