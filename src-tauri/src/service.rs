//! Windows 服务模式：监控/扫描/落库在服务里跑，GUI 只是客户端。
//!
//! - `--service`：由 SCM 启动（控制台外不可直接双击）
//! - `--service-console`：前台跑同一套后端，便于调试/受限环境验证
//! - `--install-service` / `--remove-service`：注册/卸载服务（需要管理员）

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

pub const SERVICE_NAME: &str = "USBAV-Log";

/// 后端主循环：设备监测 + 命令执行 + 心跳
pub fn run_backend(db_path: PathBuf, stop: Arc<AtomicBool>) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("构建运行时失败")?;
    rt.block_on(async move {
        let db = crate::db::Db::open(db_path.clone()).await?;
        tracing::info!("服务后端启动，数据库: {}", db.path.display());

        // 运行模式 + 心跳，GUI 据此判断走服务还是本地
        let _ = sqlx::query(
            "INSERT INTO policies(key, value, updated_by, updated_at) VALUES('runtime.mode', '\"service\"', 'service', ?)
             ON CONFLICT(key) DO UPDATE SET value = '\"service\"', updated_by = 'service', updated_at = excluded.updated_at",
        )
        .bind(crate::numbering::now_ts())
        .execute(&db.pool)
        .await;

        // 启动清理 / 对账
        let vault = crate::quarantine::quarantine_dir(&db.path);
        if let Ok((e, q)) = crate::quarantine::enforce(&db.pool, &vault).await {
            if e + q > 0 {
                tracing::info!("隔离区清理：超期 {e}、超额 {q}");
            }
        }
        let reconciled = crate::device::reconcile_open_sessions(&db.pool).await;
        if reconciled > 0 {
            tracing::info!("启动对账：闭合 {reconciled} 个残留会话");
        }

        // 设备监测（无 GUI 句柄）
        let active = crate::device::new_active_map();
        let watcher = tokio::spawn({
            let pool = db.pool.clone();
            let active = active.clone();
            let path = db.path.clone();
            async move {
                crate::device::run(None, pool, active, path).await;
            }
        });

        // 命令执行 + 心跳循环
        let mut last_beat = chrono::Utc::now() - chrono::Duration::seconds(10);
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = run_pending_commands(&db).await {
                tracing::warn!("命令执行失败: {e:#}");
            }
            if (chrono::Utc::now() - last_beat).num_seconds() >= 5 {
                let _ = sqlx::query(
                    "INSERT INTO policies(key, value, updated_by, updated_at)
                     VALUES('runtime.heartbeat', ?, 'service', ?)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                )
                .bind(format!("\"{}\"", crate::numbering::now_ts()))
                .bind(crate::numbering::now_ts())
                .execute(&db.pool)
                .await;
                last_beat = chrono::Utc::now();
            }
            tokio::time::sleep(Duration::from_millis(700)).await;
        }

        watcher.abort();
        // 退出时闭合会话
        crate::device::close_all_active(&db.pool, &active, "service_stop", "service").await;
        let _ = sqlx::query("DELETE FROM active_drives").execute(&db.pool).await;
        let _ = sqlx::query(
            "UPDATE policies SET value = '\"stopped\"', updated_at = ? WHERE key = 'runtime.mode'",
        )
        .bind(crate::numbering::now_ts())
        .execute(&db.pool)
        .await;
        tracing::info!("服务后端已停止");
        Ok::<(), anyhow::Error>(())
    })
}

async fn run_pending_commands(db: &crate::db::Db) -> Result<()> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT id, cmd, arg FROM control_commands WHERE status = 'pending' ORDER BY id LIMIT 5",
    )
    .fetch_all(&db.pool)
    .await?;
    for r in rows {
        let id: i64 = r.get("id");
        let cmd: String = r.get("cmd");
        let arg: Option<i64> = r.try_get("arg").ok();
        let _ = sqlx::query("UPDATE control_commands SET status='running' WHERE id=?")
            .bind(id)
            .execute(&db.pool)
            .await;

        let result: Result<String> = match cmd.as_str() {
            "start_scan" => match arg {
                Some(event_id) => crate::ops::start_scan(&db.pool, &db.path, event_id)
                    .await
                    .map(|_| "scan_started".to_string()),
                None => Err(anyhow::anyhow!("缺少 event_id")),
            },
            "cancel_scan" => match arg {
                Some(event_id) => {
                    let killed = crate::scanproc::kill(event_id);
                    Ok(if killed { "cancelled".to_string() } else { "no_worker".to_string() })
                }
                None => Err(anyhow::anyhow!("缺少 event_id")),
            },
            "rename" => match arg {
                Some(event_id) => crate::ops::rename_volume(&db.pool, event_id)
                    .await
                    .map(|label| format!("renamed:{label}")),
                None => Err(anyhow::anyhow!("缺少 event_id")),
            },
            "rename_all" => crate::ops::rename_all(&db.pool)
                .await
                .map(|items| serde_json::to_string(&items).unwrap_or_default()),
            other => Err(anyhow::anyhow!("未知命令: {other}")),
        };

        match result {
            Ok(msg) => {
                let _ = sqlx::query(
                    "UPDATE control_commands SET status='done', result=?, done_at=? WHERE id=?",
                )
                .bind(msg)
                .bind(crate::numbering::now_ts())
                .bind(id)
                .execute(&db.pool)
                .await;
            }
            Err(e) => {
                let _ = sqlx::query(
                    "UPDATE control_commands SET status='error', result=?, done_at=? WHERE id=?",
                )
                .bind(format!("{e:#}"))
                .bind(crate::numbering::now_ts())
                .bind(id)
                .execute(&db.pool)
                .await;
            }
        }
        let _ = crate::audit::write(
            &db.pool,
            "service",
            "control.command",
            &cmd,
            &format!("id={id} arg={arg:?}"),
        )
        .await;
    }
    Ok(())
}

// ================= SCM 封装 =================

pub fn install_service(exe: &std::path::Path) -> Result<String> {
    let exe_path = exe
        .canonicalize()
        .unwrap_or_else(|_| exe.to_path_buf())
        .to_string_lossy()
        .to_string();
    let out = std::process::Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &format!("\"{exe_path}\" --service"),
            "start=",
            "auto",
            "DisplayName=",
            "USBAV-Log U盘安全归档服务",
        ])
        .output()
        .context("调用 sc create 失败")?;
    if !out.status.success() {
        anyhow::bail!(
            "注册服务失败：{}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(format!(
        "服务 {SERVICE_NAME} 已注册（自动启动）。请用 `sc start {SERVICE_NAME}` 启动"
    ))
}

pub fn remove_service() -> Result<String> {
    let _ = std::process::Command::new("sc")
        .args(["stop", SERVICE_NAME])
        .output();
    let out = std::process::Command::new("sc")
        .args(["delete", SERVICE_NAME])
        .output()
        .context("调用 sc delete 失败")?;
    if !out.status.success() {
        anyhow::bail!(
            "删除服务失败：{}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(format!("服务 {SERVICE_NAME} 已删除"))
}

#[cfg(windows)]
mod scm {
    use super::*;
    use std::ffi::OsString;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    define_windows_service!(ffi_service_main, service_main);

    pub fn start() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_args: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_handler = stop.clone();
        let handler = service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop => {
                stop_for_handler.store(true, Ordering::Relaxed);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .expect("register control handler");

        let _ = handler.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let db_path = crate::db::resolve_db_path();
        let result = run_backend(db_path, stop);

        let exit = match result {
            Ok(()) => ServiceExitCode::Win32(0),
            Err(e) => {
                tracing::error!("服务异常退出: {e:#}");
                ServiceExitCode::ServiceSpecific(1)
            }
        };
        let _ = handler.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: exit,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

#[cfg(windows)]
pub fn run_scm() -> anyhow::Result<()> {
    crate::init_tracing();
    scm::start().map_err(|e| anyhow::anyhow!("服务启动失败: {e}"))
}
/// 服务 DACL 加固：
/// - SYSTEM / Administrators 全权
/// - 交互用户（IU）只能查询状态，不能 start/stop/pause
/// 说明：管理员仍可改回（Windows 安全模型），这里挡的是普通操作员。
pub fn harden_service() -> Result<String> {
    // SDDL: CC=查询配置 LC=查询状态 SW=枚举依赖 LO=询问 RC=读控制
    //       RP=启动 WP=停止 DT=暂停
    let sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";
    let out = std::process::Command::new("sc")
        .args(["sdset", SERVICE_NAME, sddl])
        .output()
        .context("调用 sc sdset 失败")?;
    if !out.status.success() {
        anyhow::bail!(
            "服务 DACL 加固失败：{}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(format!(
        "服务 {SERVICE_NAME} 已加固：普通用户可查询、不可停止（管理员仍可管理）"
    ))
}