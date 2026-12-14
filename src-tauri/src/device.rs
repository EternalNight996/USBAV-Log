//! U 盘插拔监测（M0：1.5s 轮询，双通道中的「兜底通道」；M1 再加 WM_DEVICECHANGE 事件通道）

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sqlx::SqlitePool;
use tauri::{AppHandle, Emitter};
use tracing::{info, warn};

use crate::identity;
use crate::numbering;
use crate::scan;

pub type ActiveMap = Arc<Mutex<HashMap<String, i64>>>;

#[derive(Debug, Clone, Serialize)]
pub struct UsbInserted {
    pub drive: String,
    pub usb_no: String,
    pub event_no: String,
    pub event_id: i64,
    pub visit_seq: i64,
    pub station_code: String,
    pub station_name: String,
    pub vendor: String,
    pub product: String,
    pub capacity_bytes: u64,
    pub volume_label: String,
    pub fs_type: String,
    pub read_only: bool,
    pub is_new_device: bool,
    pub at: String,
}

/// 读取策略 scan.autostart（默认 true），决定插盘后是否自动扫描
async fn autostart_enabled(pool: &SqlitePool) -> bool {
    sqlx::query_scalar::<_, String>("SELECT value FROM policies WHERE key = 'scan.autostart'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|v| v.trim_matches('"').eq_ignore_ascii_case("true"))
        .unwrap_or(true)
}

/// 启动一次后台扫描，并把进度/结果推给前端
pub async fn spawn_scan_if_enabled(
    app: Option<AppHandle>,
    pool: SqlitePool,
    event_id: i64,
    usb_no: String,
    root: String,
    db_path: std::path::PathBuf,
    simulated: bool,
) {
    if !autostart_enabled(&pool).await {
        return;
    }
    spawn_scan(app, pool, event_id, usb_no, root, db_path, simulated);
}

/// 强制启动一次扫描（手动「重新扫描」用，忽略 autostart 策略）
pub fn spawn_scan(
    app: Option<AppHandle>,
    pool: SqlitePool,
    event_id: i64,
    usb_no: String,
    root: String,
    db_path: std::path::PathBuf,
    simulated: bool,
) {
    // 默认把扫描放到独立工作进程：U 盘中途掉线时同步 I/O 可能永久阻塞，
    // 只有子进程能被 taskkill 杀掉；父进程（界面/服务/explorer）不受影响。
    // USBAV_SCAN_INPROC=1 可回退到进程内执行（排查用）。
    let inproc = std::env::var("USBAV_SCAN_INPROC")
        .map(|v| v == "1")
        .unwrap_or(false);
    if !inproc {
        if let Ok(exe) = std::env::current_exe() {
            let drive: String = root.chars().take(2).collect();
            let max_secs: u64 = std::env::var("USBAV_SCAN_MAX_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let mut cmd = std::process::Command::new(&exe);
            cmd.args([
                "--scan-worker",
                &event_id.to_string(),
                &root,
                &usb_no,
                &db_path.display().to_string(),
                if simulated { "1" } else { "0" },
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            match cmd.spawn() {
                Ok(child) => {
                    let pid = child.id();
                    crate::scanproc::register(event_id, pid, drive, root.clone(), max_secs);
                    crate::scanproc::spawn_monitor(event_id, pool, max_secs);
                    std::thread::spawn(move || {
                        let mut child = child;
                        let _ = child.wait();
                        crate::scanproc::unregister(event_id);
                    });
                    info!("扫描已交给工作进程 pid={pid}（event {event_id}）");
                    return;
                }
                Err(e) => {
                    warn!("扫描工作进程启动失败，回退进程内执行: {e}");
                }
            }
        }
    }

    let app_for_sink = app.clone();
    let sink: scan::ProgressSink = Arc::new(move |p: scan::ScanProgress| {
        if let Some(a) = &app_for_sink {
            let _ = a.emit("scan:progress", p);
        }
    });
    let req = scan::ScanRequest {
        event_id,
        usb_no,
        root: std::path::PathBuf::from(root),
        mode: "quick".to_string(),
        db_path: Some(db_path),
        simulated,
    };
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        match scan::run(pool, req, sink).await {
            Ok(summary) => {
                if let Some(a) = &app {
                    let _ = a.emit("scan:finished", summary);
                }
            }
            Err(e) => {
                warn!("扫描失败: {e:#}");
                if let Some(a) = &app {
                    let _ = a.emit(
                        "scan:error",
                        serde_json::json!({"event_id": event_id, "message": format!("{e:#}")}),
                    );
                }
            }
        }
    });
}pub fn new_active_map() -> ActiveMap {
    Arc::new(Mutex::new(HashMap::new()))
}

pub async fn run(app: Option<AppHandle>, pool: SqlitePool, active: ActiveMap, db_path: std::path::PathBuf) {
    info!("U 盘监测已启动（轮询 1500ms）");
    let mut first_tick = true;
    loop {
        if let Err(e) = tick(&app, &pool, &active, first_tick, &db_path).await {
            warn!("监测轮次失败: {e:#}");
        }
        first_tick = false;
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
}

/// 写入一条拔插事件（append-only，作为原始证明）
pub async fn record_usb_event(
    pool: &SqlitePool,
    insert_event_id: Option<i64>,
    device_id: Option<i64>,
    event_type: &str,
    drive: &str,
    at: &str,
    reason: &str,
    source: &str,
    detail: &str,
) {
    let _ = sqlx::query(
        "INSERT INTO usb_events(insert_event_id, device_id, event_type, drive_letter, at, reason, source, detail)
         VALUES(?,?,?,?,?,?,?,?)",
    )
    .bind(insert_event_id)
    .bind(device_id)
    .bind(event_type)
    .bind(drive)
    .bind(at)
    .bind(reason)
    .bind(source)
    .bind(detail)
    .execute(pool)
    .await;
}

/// 程序退出时闭合所有还开着的会话（否则永远没有"拔出"记录）
pub async fn close_all_active(
    pool: &SqlitePool,
    active: &ActiveMap,
    reason: &str,
    source: &str,
) -> usize {
    let snapshot: Vec<(String, i64)> = {
        let mut map = active.lock().unwrap();
        let items = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
        map.clear();
        items
    };
    let ts = numbering::now_ts();
    for (drive, event_id) in &snapshot {
        let device_id: Option<i64> =
            sqlx::query_scalar("SELECT device_id FROM insert_events WHERE id = ?")
                .bind(event_id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        let _ = sqlx::query(
            "UPDATE insert_events SET unmounted_at = ?, unmount_reason = ? WHERE id = ?",
        )
        .bind(&ts)
        .bind(reason)
        .bind(event_id)
        .execute(pool)
        .await;
        record_usb_event(pool, Some(*event_id), device_id, "remove", drive, &ts, reason, source, "")
            .await;
        info!("闭合会话: {drive} event_id={event_id} reason={reason}");
    }
    snapshot.len()
}

/// 启动对账：上次异常退出时留下的"未拔出"会话，按缺失设备闭合
pub async fn reconcile_open_sessions(pool: &SqlitePool) -> usize {
    let rows = sqlx::query(
        "SELECT id, device_id, drive_letter FROM insert_events WHERE unmounted_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return 0;
    }
    let present: std::collections::HashSet<String> = identity::list_candidates()
        .into_iter()
        .map(|d| d.drive.clone())
        .collect();
    let ts = numbering::now_ts();
    let mut closed = 0;
    for row in rows {
        use sqlx::Row;
        let id: i64 = row.get("id");
        let device_id: Option<i64> = row.try_get("device_id").ok();
        let drive: String = row.get("drive_letter");
        if present.contains(&drive) {
            continue; // 盘还在，等监测线程接手
        }
        let _ = sqlx::query(
            "UPDATE insert_events SET unmounted_at = ?, unmount_reason = 'reconcile_missing' WHERE id = ?",
        )
        .bind(&ts)
        .bind(id)
        .execute(pool)
        .await;
        record_usb_event(
            pool,
            Some(id),
            device_id,
            "remove",
            &drive,
            &ts,
            "reconcile_missing",
            "startup",
            "启动时该盘已不在，判定为上次运行期间被拔出或程序异常退出",
        )
        .await;
        closed += 1;
    }
    closed
}

async fn current_station(pool: &SqlitePool) -> (String, String) {
    let code: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let code = code.unwrap_or_else(|| "GEN".to_string());
    let name: Option<String> =
        sqlx::query_scalar("SELECT name_zh FROM stations WHERE code = ?")
            .bind(&code)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    (code, name.unwrap_or_else(|| "公共/未分配".to_string()))
}

async fn tick(
    app: &Option<AppHandle>,
    pool: &SqlitePool,
    active: &ActiveMap,
    first_tick: bool,
    db_path: &std::path::Path,
) -> anyhow::Result<()> {
    // 仅调试构建：USBAV_DEBUG_FAKE_USB=1 时注入一个模拟盘，用于无硬件时联调 UI 与落库。
    // release 构建不包含此分支。
    #[cfg(not(debug_assertions))]
    let present = identity::list_candidates();

    #[cfg(debug_assertions)]
    let present = {
        let mut drives = identity::list_candidates();
        if std::env::var("USBAV_DEBUG_FAKE_USB").map(|v| v == "1").unwrap_or(false) {
            drives.push(identity::fake_drive_for_debug());
        }
        drives
    };

    let present_letters: HashSet<String> = present.iter().map(|d| d.drive.clone()).collect();

    let (gone, already): (Vec<String>, HashSet<String>) = {
        let map = active.lock().unwrap();
        (
            map.keys()
                .filter(|k| !present_letters.contains(*k))
                .cloned()
                .collect(),
            map.keys().cloned().collect(),
        )
    };

    // 拔出：闭合会话 + 写一条 remove 事件（证明链里最关键的一环）
    for drive in gone {
        let removed = active.lock().unwrap().remove(&drive);
        if let Some(event_id) = removed {
            let ts = numbering::now_ts();
            let device_id: Option<i64> =
                sqlx::query_scalar("SELECT device_id FROM insert_events WHERE id = ?")
                    .bind(event_id)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            let _ = sqlx::query(
                "UPDATE insert_events SET unmounted_at = ?, unmount_reason = 'device_removed' WHERE id = ?",
            )
            .bind(&ts)
            .bind(event_id)
            .execute(pool)
            .await;
            record_usb_event(
                pool,
                Some(event_id),
                device_id,
                "remove",
                &drive,
                &ts,
                "device_removed",
                "watcher",
                "",
            )
            .await;
            let payload = serde_json::json!({
                "drive": drive,
                "event_id": event_id,
                "at": ts,
            });
            emit_payload(app, "usb-removed", payload);
            let _ = sqlx::query("DELETE FROM active_drives WHERE drive = ?")
                .bind(&drive)
                .execute(pool)
                .await;
            info!("U 盘移除: {drive} (event_id={event_id})");
        }
    }

    // 插入
    let (station_code, station_name) = current_station(pool).await;
    for info_drive in present {
        if already.contains(&info_drive.drive) {
            continue;
        }
        match numbering::open_session(pool, &station_code, &info_drive).await {
            Ok(session) => {
                active
                    .lock()
                    .unwrap()
                    .insert(info_drive.drive.clone(), session.event_id);

                // 写一条 insert 事件：区分「程序启动时盘已插着」与「运行中插入」
                let (reason, source) = if first_tick {
                    ("startup_present", "startup")
                } else {
                    ("device_arrived", "watcher")
                };
                record_usb_event(
                    pool,
                    Some(session.event_id),
                    Some(session.device_id),
                    "insert",
                    &info_drive.drive,
                    &numbering::now_ts(),
                    reason,
                    source,
                    "",
                )
                .await;
                let payload = UsbInserted {
                    drive: info_drive.drive.clone(),
                    usb_no: session.usb_no.clone(),
                    event_no: session.event_no.clone(),
                    event_id: session.event_id,
                    visit_seq: session.visit_seq,
                    station_code: station_code.clone(),
                    station_name: station_name.clone(),
                    vendor: info_drive.vendor.clone(),
                    product: info_drive.product.clone(),
                    capacity_bytes: info_drive.total_bytes,
                    volume_label: info_drive.volume_label.clone(),
                    fs_type: info_drive.fs_type.clone(),
                    read_only: info_drive.read_only,
                    is_new_device: session.is_new_device,
                    at: numbering::now_ts(),
                };
                info!(
                    "U 盘接入: {} -> {} ({})",
                    payload.drive, payload.usb_no, payload.event_no
                );
                emit_payload(app, "usb-inserted", payload);
                let _ = sqlx::query(
                    "INSERT INTO active_drives(drive, event_id, updated_at) VALUES(?,?,?)
                     ON CONFLICT(drive) DO UPDATE SET event_id = excluded.event_id, updated_at = excluded.updated_at",
                )
                .bind(&info_drive.drive)
                .bind(session.event_id)
                .bind(numbering::now_ts())
                .execute(pool)
                .await;

                // 插盘即扫（策略 scan.autostart，默认开）
                spawn_scan_if_enabled(
                    app.clone(),
                    pool.clone(),
                    session.event_id,
                    session.usb_no.clone(),
                    info_drive.root.clone(),
                    db_path.to_path_buf(),
                    info_drive.simulated,
                )
                .await;
            }
            Err(e) => {
                warn!("U 盘 {} 建档失败: {e:#}", info_drive.drive);
                emit_payload(
                    app,
                    "usb-error",
                    serde_json::json!({"drive": info_drive.drive, "message": e.to_string()}),
                );
            }
        }
    }

    Ok(())
}
fn emit_payload<T: serde::Serialize + Clone>(app: &Option<AppHandle>, event: &str, payload: T) {
    if let Some(a) = app {
        let _ = a.emit(event, payload);
    }
}
/// 插拔盘后强制重绘：把窗口尺寸 +1 再改回，促使 WebView2 重建呈现面。
/// 用于规避"内容已更新但画面停留在黑屏"的合成故障。
fn force_repaint(app: &Option<AppHandle>) {
    use tauri::Manager;
    let Some(app) = app.as_ref() else { return };
    let Some(win) = app.get_webview_window("main") else { return };
    if let Ok(size) = win.inner_size() {
        let bump = tauri::PhysicalSize::new(size.width.saturating_add(1), size.height);
        let _ = win.set_size(bump);
        let _ = win.set_size(size);
        tracing::debug!("已触发窗口重绘");
    }
}
/// 插拔盘时给任务栏一个提示（窗口在托盘/最小化时也能被注意到）
fn notify_attention(app: &Option<AppHandle>) {
    use tauri::Manager;
    let Some(app) = app.as_ref() else { return };
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }
}