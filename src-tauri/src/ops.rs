//! 设备操作内核（GUI 命令与服务命令共用）
//!
//! 这些函数只依赖 (pool, db_path, 参数)，不依赖 Tauri State；
//! GUI 的 #[tauri::command] 与服务端命令执行器都调用这里，避免两套逻辑漂移。

use std::path::Path;

use anyhow::{Context, Result};
use sqlx::SqlitePool;

fn volume_template_default() -> String {
    "{station}-{seq}".to_string()
}

pub async fn volume_template(pool: &SqlitePool) -> String {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM policies WHERE key = 'naming.volume_template'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let tpl = raw
        .unwrap_or_else(|| "\"{{station}}-{{seq}}\"".to_string())
        .trim_matches('"')
        .to_string();
    if tpl.is_empty() {
        volume_template_default()
    } else {
        tpl
    }
}

/// 重命名单个在线 U 盘（已拔出会被拒绝）
pub async fn rename_volume(pool: &SqlitePool, event_id: i64) -> Result<String> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT e.root_path, e.drive_letter, e.station_code, d.usb_no, e.unmounted_at
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.id = ?",
    )
    .bind(event_id)
    .fetch_optional(pool)
    .await?
    .context("接入记录不存在")?;
    let unmounted: Option<String> = row.try_get("unmounted_at").ok();
    if unmounted.is_some() {
        anyhow::bail!("该 U 盘已拔出，命名只针对当前插入的设备");
    }
    let root: String = row.get("root_path");
    let drive: String = row.get("drive_letter");
    let event_station: String = row.get("station_code");
    // 命名用"本机当前工站"，而不是接入时记录的工站（否则改了工站再命名还是旧前缀）
    let current: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let station = current
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(event_station);
    let usb_no: String = row.get("usb_no");
    let tpl = volume_template(pool).await;
    let label = crate::identity::volume_label_for(&usb_no, &station, &tpl);
    let root = if root.trim().is_empty() {
        format!("{drive}\\")
    } else {
        root
    };
    crate::identity::set_volume_label_auto(&root, &label)?;
    sqlx::query("UPDATE insert_events SET volume_label = ? WHERE id = ?")
        .bind(&label)
        .bind(event_id)
        .execute(pool)
        .await?;
    Ok(label)
}

/// 批量命名所有在线 U 盘
pub async fn rename_all(pool: &SqlitePool) -> Result<Vec<serde_json::Value>> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT e.id, e.root_path, e.drive_letter, e.station_code, d.usb_no
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.unmounted_at IS NULL AND e.deleted_at IS NULL
          ORDER BY e.id DESC",
    )
    .fetch_all(pool)
    .await?;
    let tpl = volume_template(pool).await;
    let mut out = Vec::new();
    let current: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    for r in rows {
        let id: i64 = r.get("id");
        let root: String = r.get("root_path");
        let drive: String = r.get("drive_letter");
        let event_station: String = r.get("station_code");
        let station = current
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(event_station);
        let usb_no: String = r.get("usb_no");
        let label = crate::identity::volume_label_for(&usb_no, &station, &tpl);
        let root = if root.trim().is_empty() {
            format!("{drive}\\")
        } else {
            root
        };
        let result = crate::identity::set_volume_label_auto(&root, &label);
        if result.is_ok() {
            let _ = sqlx::query("UPDATE insert_events SET volume_label = ? WHERE id = ?")
                .bind(&label)
                .bind(id)
                .execute(pool)
                .await;
        }
        out.push(serde_json::json!({
            "event_id": id,
            "drive": drive,
            "usb_no": usb_no,
            "label": label,
            "ok": result.is_ok(),
            "error": result.err().map(|e| e.to_string()).unwrap_or_default(),
        }));
    }
    Ok(out)
}

/// 启动一次扫描（由调用方决定是否服务端执行）
pub async fn start_scan(
    pool: &SqlitePool,
    db_path: &Path,
    event_id: i64,
) -> Result<()> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT COALESCE(d.usb_no, '') AS usb_no, e.root_path, COALESCE(d.simulated, 0) AS simulated
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.id = ?",
    )
    .bind(event_id)
    .fetch_optional(pool)
    .await?
    .context("接入记录不存在")?;
    let usb_no: String = row.get("usb_no");
    let root: String = row.get("root_path");
    let simulated = row.get::<i64, _>("simulated") != 0;
    crate::device::spawn_scan(
        None,
        pool.clone(),
        event_id,
        usb_no,
        root,
        db_path.to_path_buf(),
        simulated,
    );
    Ok(())
}
