//! 运维 CLI：无界面导出（服务器/脚本定时导出用）
//!
//! - `usbav-log.exe --export-xlsx <输出路径>`：导出接入记录 Excel
//! - `usbav-log.exe --evidence <event_id>`：生成单次接入证据包（默认落 exports 目录）

use std::path::PathBuf;

use crate::{db, export};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
}

pub fn run_export_xlsx(out: PathBuf) {
    crate::init_tracing();
    let rt = runtime();
    if let Err(e) = rt.block_on(async move {
        let db = db::Db::open(db::resolve_db_path()).await?;
        let outcome = export::export_events_xlsx(&db.pool, &out, 100_000).await?;
        println!("xlsx   = {}", outcome.path);
        println!("rows   = {}", outcome.rows);
        println!("bytes  = {}", outcome.bytes);
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("export failed: {e:#}");
        std::process::exit(2);
    }
}

pub fn run_evidence(event_id: i64) {
    crate::init_tracing();
    let rt = runtime();
    if let Err(e) = rt.block_on(async move {
        let db = db::Db::open(db::resolve_db_path()).await?;
        let dir = export::exports_dir(&db.path);
        let outcome = export::export_evidence(&db.pool, &dir, event_id).await?;
        println!("zip    = {}", outcome.path);
        println!("sha256 = {}", outcome.sha256);
        println!("bytes  = {}", outcome.bytes);
        println!("threats= {}", outcome.threats);
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("evidence failed: {e:#}");
        std::process::exit(2);
    }
}
/// 运维/验收：一键命名（`usbav-log.exe --rename <event_id>`）
pub fn run_rename(event_id: i64) {
    crate::init_tracing();
    let rt = runtime();
    if let Err(e) = rt.block_on(async move {
        let db = db::Db::open(db::resolve_db_path()).await?;
        use sqlx::Row;
        let row = sqlx::query(
            "SELECT e.root_path, e.drive_letter, d.usb_no
               FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
              WHERE e.id = ?",
        )
        .bind(event_id)
        .fetch_one(&db.pool)
        .await?;
        let root: String = row.get("root_path");
        let drive: String = row.get("drive_letter");
        let usb_no: String = row.get("usb_no");
        let label = crate::identity::short_volume_label(&usb_no);
        let root = if root.trim().is_empty() {
            format!("{drive}\\")
        } else {
            root
        };
        crate::identity::set_volume_label_auto(&root, &label)?;
        sqlx::query("UPDATE insert_events SET volume_label = ? WHERE id = ?")
            .bind(&label)
            .bind(event_id)
            .execute(&db.pool)
            .await?;
        println!("root  = {root}");
        println!("label = {label}");
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("rename failed: {e:#}");
        std::process::exit(2);
    }
}
/// 运维/验收：历史查询（`usbav-log.exe --query [关键词]`）
pub fn run_query(keyword: String, limit: i64) {
    crate::init_tracing();
    let rt = runtime();
    if let Err(e) = rt.block_on(async move {
        let db = db::Db::open(db::resolve_db_path()).await?;
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT e.id, e.event_no, COALESCE(d.usb_no,'') usb_no, e.station_code,
                    e.drive_letter, e.volume_label, e.mounted_at, e.unmounted_at,
                    COALESCE(e.unmount_reason,'') unmount_reason, e.verdict,
                    e.hostname, e.win_account, COALESCE(d.simulated,0) simulated
               FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
              WHERE ?1 = '' OR e.event_no LIKE '%' || ?1 || '%' OR d.usb_no LIKE '%' || ?1 || '%'
                    OR e.hostname LIKE '%' || ?1 || '%' OR e.win_account LIKE '%' || ?1 || '%'
                    OR e.drive_letter LIKE '%' || ?1 || '%' OR e.volume_label LIKE '%' || ?1 || '%'
              ORDER BY e.mounted_at DESC LIMIT ?2",
        )
        .bind(&keyword)
        .bind(limit.clamp(1, 5000))
        .fetch_all(&db.pool)
        .await?;
        println!("hits = {}", rows.len());
        for r in rows {
            println!(
                "{} | {} | {} | {} | {} | verdict={} | 拔出={} {} | 来源={}",
                r.get::<String, _>("mounted_at"),
                r.get::<String, _>("event_no"),
                r.get::<String, _>("usb_no"),
                r.get::<String, _>("station_code"),
                r.get::<String, _>("drive_letter"),
                r.get::<String, _>("verdict"),
                r.get::<Option<String>, _>("unmounted_at").unwrap_or_else(|| "-".into()),
                r.get::<String, _>("unmount_reason"),
                if r.get::<i64, _>("simulated") != 0 { "模拟" } else { "真实硬件" }
            );
        }
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("query failed: {e:#}");
        std::process::exit(2);
    }
}
/// 交给 Defender 处置：`usbav-log.exe --defender-clean <盘符或目录>`
pub fn run_defender_clean(root: String) {
    crate::init_tracing();
    match crate::scan::defender::clean_root(std::path::Path::new(&root)) {
        Ok(msg) => println!("{msg}"),
        Err(e) => {
            eprintln!("defender-clean failed: {e:#}");
            std::process::exit(2);
        }
    }
}
/// 隔离区维护：`usbav-log.exe --quarantine-maintain`
pub fn run_quarantine_maintain() {
    crate::init_tracing();
    let rt = runtime();
    if let Err(e) = rt.block_on(async move {
        let db = db::Db::open(db::resolve_db_path()).await?;
        let vault = crate::quarantine::quarantine_dir(&db.path);
        let (expired, quota) = crate::quarantine::enforce(&db.pool, &vault).await?;
        let info = crate::quarantine::info(&db.pool).await?;
        println!("retained     = {}", info.retained);
        println!("used_bytes   = {}", info.used_bytes);
        println!("retention    = {} 天", info.retention_days);
        println!("max_bytes    = {}", info.max_bytes);
        println!("purged       = 超期 {expired} / 超额 {quota}");
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("quarantine-maintain failed: {e:#}");
        std::process::exit(2);
    }
}