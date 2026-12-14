//! 前端 IPC 命令

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tauri::State;

use crate::identity;
use crate::numbering;
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct Overview {
    pub station_code: String,
    pub station_name: String,
    pub db_path: String,
    pub device_count: i64,
    pub event_count: i64,
    pub active_count: i64,
    pub today_events: i64,
    pub engine: String,
    pub version: String,
    pub hostname: String,
}

#[derive(Debug, Serialize)]
pub struct StationRow {
    pub code: String,
    pub name_zh: String,
    pub name_en: String,
    pub enabled: bool,
    pub sort: i64,
    pub note: String,
    pub device_count: i64,
}

#[derive(Debug, Serialize)]
pub struct DeviceRow {
    pub id: i64,
    pub usb_no: String,
    pub station_code: String,
    pub vendor: String,
    pub model: String,
    pub disk_serial: String,
    pub capacity_bytes: i64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub visit_count: i64,
    pub clone_flag: bool,
    pub status: String,
    pub last_drive: String,
    pub last_verdict: String,
}

#[derive(Debug, Serialize)]
pub struct EventRow {
    pub id: i64,
    pub event_no: String,
    pub usb_no: String,
    pub visit_seq: i64,
    pub station_code: String,
    pub station_name: String,
    pub drive_letter: String,
    pub volume_label: String,
    pub fs_type: String,
    pub read_only: bool,
    pub mounted_at: String,
    pub unmounted_at: Option<String>,
    pub unmount_reason: String,
    pub verdict: String,
    pub hostname: String,
    pub win_account: String,
    pub simulated: bool,
}

#[derive(Debug, Serialize)]
pub struct VolumeProbe {
    pub drive: String,
    pub drive_type: u32,
    pub drive_type_name: String,
    pub volume_label: String,
    pub volume_serial: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub vendor: String,
    pub product: String,
    pub disk_serial: String,
    pub bus_type: u32,
    pub is_usb: bool,
    pub is_removable: bool,
    pub read_only: bool,
    pub fingerprint: String,
}

async fn audit(state: &AppState, action: &str, target: &str, detail: &str) -> anyhow::Result<()> {
    let actor = crate::auth::current(&state.session)
        .map(|u| u.username)
        .unwrap_or_else(|| std::env::var("USERNAME").unwrap_or_else(|_| "system".into()));
    crate::audit::write(&state.db.pool, &actor, action, target, detail).await
}

#[tauri::command]
pub async fn get_overview(state: State<'_, AppState>) -> Result<Overview, String> {
    let pool = &state.db.pool;
    let station_code = sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE key = 'station.code'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| "GEN".to_string());
    let station_name = sqlx::query_scalar::<_, String>("SELECT name_zh FROM stations WHERE code = ?")
        .bind(&station_code)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "未分配".to_string());

    let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(pool)
        .await
        .map_err(|e| e.to_string())?;
    let event_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM insert_events")
        .fetch_one(pool)
        .await
        .map_err(|e| e.to_string())?;
    let active_count = state.active.lock().unwrap().len() as i64;
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let today_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM insert_events WHERE substr(mounted_at, 1, 10) = ?",
    )
    .bind(&today)
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    // 真实引擎状态：取最近一次扫描实际参与的引擎；从未扫描则显示"尚未扫描"
    let last_engine: Option<String> =
        sqlx::query_scalar("SELECT engine FROM scan_jobs ORDER BY id DESC LIMIT 1")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let engine_text = last_engine
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.split(',')
                .map(|e| e.split(':').next().unwrap_or(e).trim().to_string())
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .unwrap_or_else(|| "尚未扫描".to_string());

    Ok(Overview {
        station_code,
        station_name,
        db_path: state.db.path.display().to_string(),
        device_count,
        event_count,
        active_count,
        today_events,
        engine: engine_text,
        version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_default(),
    })
}

#[tauri::command]
pub async fn list_stations(state: State<'_, AppState>) -> Result<Vec<StationRow>, String> {
    let rows = sqlx::query(
        "SELECT s.code, s.name_zh, s.name_en, s.enabled, s.sort, s.note,
                (SELECT COUNT(*) FROM devices d WHERE d.station_code = s.code) AS device_count
           FROM stations s ORDER BY s.sort, s.code",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| StationRow {
            code: r.get("code"),
            name_zh: r.get("name_zh"),
            name_en: r.get("name_en"),
            enabled: r.get::<i64, _>("enabled") != 0,
            sort: r.get("sort"),
            note: r.get("note"),
            device_count: r.get("device_count"),
        })
        .collect())
}

#[tauri::command]
pub async fn save_station(
    state: State<'_, AppState>,
    code: String,
    name_zh: String,
    name_en: String,
    enabled: bool,
    sort: i64,
    note: String,
) -> Result<(), String> {
    let code = code.trim().to_ascii_uppercase();
    if code.len() < 2 || code.len() > 4 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("工站缩写必须是 2–4 位大写字母或数字".to_string());
    }
    if name_zh.trim().is_empty() {
        return Err("工站中文名不能为空".to_string());
    }
    sqlx::query(
        "INSERT INTO stations(code, name_zh, name_en, enabled, sort, note)
         VALUES(?, ?, ?, ?, ?, ?)
         ON CONFLICT(code) DO UPDATE SET
            name_zh = excluded.name_zh,
            name_en = excluded.name_en,
            enabled = excluded.enabled,
            sort    = excluded.sort,
            note    = excluded.note",
    )
    .bind(&code)
    .bind(name_zh.trim())
    .bind(name_en.trim())
    .bind(enabled as i64)
    .bind(sort)
    .bind(note.trim())
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    audit(&state, "station.save", &code, &name_zh)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn set_station(state: State<'_, AppState>, code: String) -> Result<(), String> {
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM stations WHERE code = ? AND enabled = 1")
            .bind(&code)
            .fetch_optional(&state.db.pool)
            .await
            .map_err(|e| e.to_string())?;
    if exists.is_none() {
        return Err(format!("工站 {code} 不存在或已停用"));
    }
    sqlx::query(
        "INSERT INTO settings(key, value) VALUES('station.code', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(&code)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    audit(&state, "station.bind", &code, "本机绑定工站")
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn list_devices(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> Result<Vec<DeviceRow>, String> {
    let limit = limit.unwrap_or(200).clamp(1, 2000);
    let rows = sqlx::query(
        "SELECT d.id, d.usb_no, d.station_code, d.vendor, d.model, d.disk_serial,
                d.capacity_bytes, d.first_seen_at, d.last_seen_at, d.visit_count,
                d.clone_flag, d.status,
                COALESCE((SELECT e.drive_letter FROM insert_events e
                           WHERE e.device_id = d.id ORDER BY e.id DESC LIMIT 1), '') AS last_drive,
                COALESCE((SELECT e.verdict FROM insert_events e
                           WHERE e.device_id = d.id ORDER BY e.id DESC LIMIT 1), '') AS last_verdict
           FROM devices d
          ORDER BY d.last_seen_at DESC
          LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| DeviceRow {
            id: r.get("id"),
            usb_no: r.get("usb_no"),
            station_code: r.get("station_code"),
            vendor: r.get("vendor"),
            model: r.get("model"),
            disk_serial: r.get("disk_serial"),
            capacity_bytes: r.get("capacity_bytes"),
            first_seen_at: r.get("first_seen_at"),
            last_seen_at: r.get("last_seen_at"),
            visit_count: r.get("visit_count"),
            clone_flag: r.get::<i64, _>("clone_flag") != 0,
            status: r.get("status"),
            last_drive: r.get("last_drive"),
            last_verdict: r.get("last_verdict"),
        })
        .collect())
}

#[tauri::command]
pub async fn list_events(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> Result<Vec<EventRow>, String> {
    let limit = limit.unwrap_or(200).clamp(1, 2000);
    let rows = sqlx::query(
        "SELECT e.id, e.event_no, d.usb_no, e.visit_seq, e.station_code,
                COALESCE(s.name_zh, '') AS station_name,
                e.drive_letter, e.volume_label, e.fs_type, e.read_only,
                e.mounted_at, e.unmounted_at, e.unmount_reason, e.verdict, e.hostname, e.win_account,
                COALESCE(d.simulated, 0) AS simulated
           FROM insert_events e
           JOIN devices d ON d.id = e.device_id
           LEFT JOIN stations s ON s.code = e.station_code
          ORDER BY e.id DESC
          LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| EventRow {
            id: r.get("id"),
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            visit_seq: r.get("visit_seq"),
            station_code: r.get("station_code"),
            station_name: r.get("station_name"),
            drive_letter: r.get("drive_letter"),
            volume_label: r.get("volume_label"),
            fs_type: r.get("fs_type"),
            read_only: r.get::<i64, _>("read_only") != 0,
            mounted_at: r.get("mounted_at"),
            unmounted_at: r.get("unmounted_at"),
            unmount_reason: r.get("unmount_reason"),
            verdict: r.get("verdict"),
            hostname: r.get("hostname"),
            win_account: r.get("win_account"),
            simulated: r.get::<i64, _>("simulated") != 0,
        })
        .collect())
}

#[tauri::command]
pub async fn probe_volumes() -> Result<Vec<VolumeProbe>, String> {
    Ok(identity::list_all()
        .into_iter()
        .map(|d| VolumeProbe {
            drive_type_name: identity::drive_type_name(d.drive_type).to_string(),
            is_removable: d.drive_type == identity::DRIVE_REMOVABLE,
            drive: d.drive,
            drive_type: d.drive_type,
            volume_label: d.volume_label,
            volume_serial: d.volume_serial,
            fs_type: d.fs_type,
            total_bytes: d.total_bytes,
            free_bytes: d.free_bytes,
            vendor: d.vendor,
            product: d.product,
            disk_serial: d.disk_serial,
            bus_type: d.bus_type,
            is_usb: d.is_usb,
            read_only: d.read_only,
            fingerprint: d.fingerprint,
        })
        .collect())
}

#[derive(Debug, Serialize)]
pub struct ActiveRow {
    pub drive: String,
    pub event_id: i64,
    pub usb_no: String,
    pub event_no: String,
    pub volume_label: String,
    pub station_code: String,
    pub station_name: String,
    pub mounted_at: String,
    pub verdict: String,
    pub threats: i64,
    pub engines: String,
    pub fs_type: String,
    pub max_severity: i64,
    pub simulated: bool,
}

#[tauri::command]
pub async fn list_active(state: State<'_, AppState>) -> Result<Vec<ActiveRow>, String> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT a.drive, a.event_id, e.event_no, e.volume_label, e.mounted_at,
                e.station_code, e.verdict, e.fs_type,
                COALESCE(s.name_zh, e.station_code) AS station_name,
                COALESCE(d.usb_no, '') AS usb_no, COALESCE(d.simulated, 0) AS simulated,
                COALESCE(j.threats, 0) AS threats, COALESCE(j.engine, '') AS engines,
                COALESCE((SELECT MAX(CASE t.severity
                                      WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                                      WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
                            FROM threats t WHERE t.scan_job_id = j.id), 0) AS max_sev
           FROM active_drives a
           JOIN insert_events e ON e.id = a.event_id
           LEFT JOIN devices d ON d.id = e.device_id
           LEFT JOIN stations s ON s.code = e.station_code
           LEFT JOIN scan_jobs j ON j.id = (
               SELECT id FROM scan_jobs WHERE insert_event_id = e.id ORDER BY id DESC LIMIT 1
           )
          ORDER BY a.updated_at DESC",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    // 实时校验：盘符已经不存在（用户拔盘/读卡器弹开/服务未及时清理）→ 立即从"在线"里去掉
    let mut alive = Vec::new();
    let mut vanished: Vec<(i64, String)> = Vec::new();
    for r in rows {
        let drive: String = r.get("drive");
        let event_id: i64 = r.get("event_id");
        let mounted_at: String = r.get("mounted_at");
        let fresh = chrono::DateTime::parse_from_rfc3339(&mounted_at)
            .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < 10)
            .unwrap_or(false);
        if drive_exists(&drive) || fresh {
            alive.push(r);
        } else {
            vanished.push((event_id, drive));
        }
    }

    // 清理掉已消失的设备（关闭会话 + 删在线记录），并留痕
    if !vanished.is_empty() {
        let pool = state.db.pool.clone();
        let items = vanished.clone();
        tauri::async_runtime::spawn(async move {
            for (event_id, drive) in items {
                let ts = numbering::now_ts();
                let _ = sqlx::query(
                    "UPDATE insert_events SET unmounted_at = ?, unmount_reason = 'device_gone'
                      WHERE id = ? AND unmounted_at IS NULL",
                )
                .bind(&ts)
                .bind(event_id)
                .execute(&pool)
                .await;
                let _ = sqlx::query("DELETE FROM active_drives WHERE drive = ?")
                    .bind(&drive)
                    .execute(&pool)
                    .await;
                tracing::info!("设备已不在：{drive}（event {event_id}）已从在线列表移除");
            }
        });
    }

    Ok(alive
        .into_iter()
        .map(|r| ActiveRow {
            drive: r.get("drive"),
            event_id: r.get("event_id"),
            usb_no: r.get("usb_no"),
            event_no: r.get("event_no"),
            volume_label: r.get("volume_label"),
            station_code: r.get("station_code"),
            station_name: r.get("station_name"),
            mounted_at: r.get("mounted_at"),
            verdict: r.get("verdict"),
            threats: r.get("threats"),
            engines: r.get("engines"),
            fs_type: r.get("fs_type"),
            max_severity: r.get("max_sev"),
            simulated: r.get::<i64, _>("simulated") != 0,
        })
        .collect())
}
#[derive(Debug, Serialize)]
pub struct ThreatDto {
    pub path: String,
    pub name: String,
    pub severity: String,
    pub action: String,
    pub engine: String,
    pub note: String,
}

/// 最近一次扫描结果：字段与前端 ScanSummary 对齐（engines/threats 必须是数组，
/// 曾经因为这里返回字符串导致前端 .join() 崩溃、整窗黑屏）
#[derive(Debug, Serialize)]
pub struct ScanStateDto {
    pub event_id: i64,
    pub job_id: i64,
    pub usb_no: String,
    pub status: String,
    pub verdict: String,
    pub total_files: i64,
    pub total_bytes: i64,
    pub threats: Vec<ThreatDto>,
    pub engines: Vec<String>,
    pub engine_errors: Vec<String>,
    pub suppressed: i64,
    pub elapsed_ms: i64,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: String,
}

/// 手动触发扫描（重新扫描按钮）
#[tauri::command]
pub async fn start_scan(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<(), String> {
    let row = sqlx::query(
        "SELECT e.drive_letter, e.root_path, e.verdict, d.usb_no
           FROM insert_events e JOIN devices d ON d.id = e.device_id
          WHERE e.id = ?",
    )
    .bind(event_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Err("接入流水不存在".to_string());
    };

    let drive: String = row.get("drive_letter");
    let root_path: String = row.get("root_path");
    let usb_no: String = row.get("usb_no");
    let root = if root_path.trim().is_empty() {
        format!("{}\\", drive.trim_end_matches('\\'))
    } else {
        root_path
    };

    // 容灾：把上一次残留的"扫描中"任务标记为失败，避免界面永远停在进度条
    let _ = sqlx::query(
        "UPDATE scan_jobs SET status = 'failed',
                error = COALESCE(NULLIF(error, ''), 'stale: 上次扫描未正常结束（已自动清理）'),
                finished_at = ?
          WHERE insert_event_id = ? AND status IN ('scanning', 'enumerating')",
    )
    .bind(numbering::now_ts())
    .bind(event_id)
    .execute(&state.db.pool)
    .await;

    crate::device::spawn_scan(Some(app), state.db.pool.clone(), event_id, usb_no, root, state.db.path.clone(), false);
    Ok(())
}

/// 最近一次扫描结果（页面刷新后恢复展示）
#[tauri::command]
pub async fn latest_scan(
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<Option<ScanStateDto>, String> {
    let job = sqlx::query(
        "SELECT id, status, engine, files_total, bytes_total, threats, started_at, finished_at, error
           FROM scan_jobs WHERE insert_event_id = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(event_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(job) = job else {
        return Ok(None);
    };
    let job_id: i64 = job.get("id");
    let rows = sqlx::query(
        "SELECT file_path, threat_name, severity, action, engine, note
           FROM threats WHERE scan_job_id = ? ORDER BY id",
    )
    .bind(job_id)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    let verdict: String =
        sqlx::query_scalar("SELECT verdict FROM insert_events WHERE id = ?")
            .bind(event_id)
            .fetch_one(&state.db.pool)
            .await
            .unwrap_or_else(|_| "pending".to_string());

    let items = rows
        .into_iter()
        .map(|r| ThreatDto {
            path: r.get("file_path"),
            name: r.get("threat_name"),
            severity: r.get("severity"),
            action: r.get("action"),
            engine: r.get("engine"),
            note: r.get("note"),
        })
        .collect();

    let engine_raw: String = job.get("engine");
    let engines: Vec<String> = engine_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let error_raw: String = job.get("error");
    let engine_errors: Vec<String> = error_raw
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let usb_no: String =
        sqlx::query_scalar("SELECT COALESCE(d.usb_no, '') FROM insert_events e JOIN devices d ON d.id = e.device_id WHERE e.id = ?")
            .bind(event_id)
            .fetch_optional(&state.db.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
    let started_at: Option<String> = job.get("started_at");
    let finished_at: Option<String> = job.get("finished_at");
    let elapsed_ms = match (&started_at, &finished_at) {
        (Some(a), Some(b)) => {
            match (
                chrono::DateTime::parse_from_rfc3339(a),
                chrono::DateTime::parse_from_rfc3339(b),
            ) {
                (Ok(a), Ok(b)) => (b - a).num_milliseconds().max(0),
                _ => 0,
            }
        }
        _ => 0,
    };

    Ok(Some(ScanStateDto {
        event_id,
        job_id,
        usb_no,
        status: job.get("status"),
        verdict,
        total_files: job.get("files_total"),
        total_bytes: job.get("bytes_total"),
        threats: items,
        engines,
        engine_errors,
        suppressed: job.try_get("suppressed").unwrap_or(0),
        elapsed_ms,
        started_at,
        finished_at,
        error: error_raw,
    }))
}
/// 最近一次扫描结果（前端启动晚于扫描时回补）
#[tauri::command]
pub async fn last_scan() -> Result<Option<crate::scan::ScanSummary>, String> {
    Ok(crate::scan::last_summary())
}
// ================= 导出与证据包 =================

/// 导出全部（或最近 N 条）接入记录为 Excel
#[tauri::command]
pub async fn export_events_xlsx(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> Result<crate::export::ExportOutcome, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    let dir = crate::export::exports_dir(&state.db.path);
    let ts = crate::numbering::now_ts().replace([':', '-'], "").replace('T', "-");
    let out = dir.join(format!("USBAV-Log_接入记录_{ts}.xlsx"));
    crate::export::export_events_xlsx(&state.db.pool, &out, limit.unwrap_or(1000).clamp(1, 100000))
        .await
        .map_err(|e| format!("{e:#}"))
}

/// 生成单次接入的证据包（zip）
#[tauri::command]
pub async fn export_evidence(
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<crate::export::EvidenceOutcome, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    let dir = crate::export::exports_dir(&state.db.path);
    crate::export::export_evidence(&state.db.pool, &dir, event_id)
        .await
        .map_err(|e| format!("{e:#}"))
}
// ================= 放行与例外 =================

/// 人工放行本次接入（操作员确认「设备可信，允许使用」）
#[tauri::command]
pub async fn release_event(
    state: State<'_, AppState>,
    event_id: i64,
    note: Option<String>,
) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["auditor", "admin"])?.username;
    let ts = crate::numbering::now_ts();
    sqlx::query(
        "UPDATE insert_events
            SET verdict = 'released', release_by = ?, release_at = ?, note = ?
          WHERE id = ?",
    )
    .bind(&actor)
    .bind(&ts)
    .bind(note.unwrap_or_default())
    .bind(event_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    sqlx::query(
        "UPDATE threats SET action = 'released'
          WHERE scan_job_id IN (SELECT id FROM scan_jobs WHERE insert_event_id = ?)",
    )
    .bind(event_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    audit(&state, "event.release", &event_id.to_string(), "人工放行本次接入")
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// 把某条威胁加入例外白名单（默认按文件名，避免同一安装包每次插盘都告警）
#[tauri::command]
pub async fn add_exception(
    state: State<'_, AppState>,
    threat_id: i64,
    kind: Option<String>,
    note: Option<String>,
) -> Result<String, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    let row = sqlx::query("SELECT file_path, threat_name FROM threats WHERE id = ?")
        .bind(threat_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Err("威胁记录不存在".to_string());
    };
    let path: String = row.get("file_path");
    let name: String = row.get("threat_name");
    let kind = kind.unwrap_or_else(|| "name".to_string());
    let value = if kind == "path" {
        path.clone()
    } else {
        path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string()
    };

    let ts = crate::numbering::now_ts();
    let actor = crate::auth::require(&state.session, &["auditor", "admin"])?.username;
    sqlx::query(
        "INSERT INTO exceptions(kind, value, note, created_by, created_at) VALUES(?,?,?,?,?)",
    )
    .bind(&kind)
    .bind(&value)
    .bind(note.unwrap_or_else(|| format!("来自威胁：{name}")))
    .bind(&actor)
    .bind(&ts)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    let _ = sqlx::query("UPDATE threats SET action = 'allowed' WHERE id = ?")
        .bind(threat_id)
        .execute(&state.db.pool)
        .await;

    audit(&state, "exception.add", &value, &format!("kind={kind} threat={name}"))
        .await
        .map_err(|e| e.to_string())?;
    Ok(value)
}
// ================= 一键命名 =================

/// 读卷标命名模板（策略 naming.volume_template，默认「工站-序号」）
async fn volume_template(pool: &sqlx::SqlitePool) -> String {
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
        "{station}-{seq}".to_string()
    } else {
        tpl
    }
}

/// 把 U 盘卷标改成与该盘编号一致的短名（Windows 资源管理器里能看到）
#[tauri::command]
pub async fn rename_volume(state: State<'_, AppState>, event_id: i64) -> Result<String, String> {
    crate::auth::require(&state.session, &[])?;
    let row = sqlx::query(
        "SELECT e.root_path, e.drive_letter, e.station_code, d.usb_no, e.unmounted_at
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.id = ?",
    )
    .bind(event_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Err("接入记录不存在".to_string());
    };
    let unmounted: Option<String> = row.try_get("unmounted_at").ok();
    if unmounted.is_some() {
        return Err("该 U 盘已拔出，命名只针对当前插入的设备".to_string());
    }
    let root: String = row.get("root_path");
    let drive: String = row.get("drive_letter");
    let station: String = row.get("station_code");
    let usb_no: String = row.get("usb_no");
    let tpl = volume_template(&state.db.pool).await;
    let label = crate::identity::volume_label_for(&usb_no, &station, &tpl);

    let root = if root.trim().is_empty() {
        format!("{drive}\\")
    } else {
        root
    };
    crate::identity::set_volume_label_auto(&root, &label).map_err(|e| e.to_string())?;

    sqlx::query("UPDATE insert_events SET volume_label = ? WHERE id = ?")
        .bind(&label)
        .bind(event_id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;

    audit(&state, "drive.rename", &label, &format!("event={event_id} root={root}"))
        .await
        .map_err(|e| e.to_string())?;
    Ok(label)
}

// ================= 历史查询 =================

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQuery {
    pub keyword: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub verdict: Option<String>,
    pub station: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// 历史记录查询：关键词（编号/盘符/主机/账号）+ 时间范围 + 结论 + 工站
#[tauri::command]
pub async fn query_history(
    state: State<'_, AppState>,
    query: HistoryQuery,
) -> Result<Vec<EventRow>, String> {
    crate::auth::require(&state.session, &[])?;
    let keyword = query.keyword.unwrap_or_default();
    let from = query.from.unwrap_or_default();
    let to = query.to.unwrap_or_default();
    let verdict = query.verdict.unwrap_or_default();
    let station = query.station.unwrap_or_default();
    let limit = query.limit.unwrap_or(500).clamp(1, 5000);

    let rows = sqlx::query(
        "SELECT e.id, e.event_no, COALESCE(d.usb_no, '') AS usb_no, e.visit_seq, e.station_code,
                COALESCE(s.name_zh, e.station_code) AS station_name,
                e.drive_letter, e.volume_label, e.fs_type, e.read_only,
                e.mounted_at, e.unmounted_at, e.unmount_reason,
                e.hostname, e.win_account, e.verdict,
                COALESCE(d.simulated, 0) AS simulated
           FROM insert_events e
           LEFT JOIN devices d ON d.id = e.device_id
           LEFT JOIN stations s ON s.code = e.station_code
          WHERE e.deleted_at IS NULL
            AND (?1 = '' OR e.event_no LIKE '%' || ?1 || '%'
                 OR d.usb_no LIKE '%' || ?1 || '%'
                 OR e.hostname LIKE '%' || ?1 || '%'
                 OR e.win_account LIKE '%' || ?1 || '%'
                 OR e.drive_letter LIKE '%' || ?1 || '%'
                 OR e.volume_label LIKE '%' || ?1 || '%')
            AND (?2 = '' OR datetime(e.mounted_at) >= datetime(?2))
            AND (?3 = '' OR datetime(e.mounted_at) <= datetime(?3))
            AND (?4 = '' OR e.verdict = ?4)
            AND (?5 = '' OR e.station_code = ?5)
          ORDER BY e.mounted_at DESC
          LIMIT ?6",
    )
    .bind(&keyword)
    .bind(&from)
    .bind(&to)
    .bind(&verdict)
    .bind(&station)
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| EventRow {
            id: r.get("id"),
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            visit_seq: r.get("visit_seq"),
            station_code: r.get("station_code"),
            station_name: r.get("station_name"),
            drive_letter: r.get("drive_letter"),
            volume_label: r.get("volume_label"),
            fs_type: r.get("fs_type"),
            read_only: r.get::<i64, _>("read_only") != 0,
            mounted_at: r.get("mounted_at"),
            unmounted_at: r.get("unmounted_at"),
            unmount_reason: r.get("unmount_reason"),
            verdict: r.get("verdict"),
            hostname: r.get("hostname"),
            win_account: r.get("win_account"),
            simulated: r.get::<i64, _>("simulated") != 0,
        })
        .collect())
}

/// 审计日志（谁在什么时候做了什么）
#[tauri::command]
pub async fn list_audit(state: State<'_, AppState>, limit: Option<i64>) -> Result<Vec<AuditRow>, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    let limit = limit.unwrap_or(200).clamp(1, 2000);
    let rows = sqlx::query(
        "SELECT id, at, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| AuditRow {
            id: r.get("id"),
            at: r.get("at"),
            actor: r.get("actor"),
            action: r.get("action"),
            target: r.get("target"),
            detail: r.get("detail"),
        })
        .collect())
}
// ================= 账号与角色 =================

#[derive(Debug, Clone, serde::Serialize)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub enabled: bool,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalRow {
    pub id: i64,
    pub kind: String,
    pub target_id: i64,
    pub event_no: String,
    pub usb_no: String,
    pub requested_by: String,
    pub requested_at: String,
    pub status: String,
    pub note: String,
    pub decided_by: Option<String>,
    pub target_desc: String,
}

#[tauri::command]
pub async fn login(
    state: State<'_, AppState>,
    username: String,
    pin: String,
) -> Result<crate::auth::UserView, String> {
    let user = crate::auth::login(&state.db.pool, &state.session, &username, &pin).await?;
    let _ = audit(
        &state,
        "auth.login",
        &user.username,
        &format!("role={}", user.role),
    )
    .await;
    Ok(user)
}

#[tauri::command]
pub async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    if let Some(u) = crate::auth::current(&state.session) {
        let _ = audit(&state, "auth.logout", &u.username, "").await;
    }
    crate::auth::logout(&state.session);
    Ok(())
}

#[tauri::command]
pub async fn whoami(state: State<'_, AppState>) -> Result<Option<crate::auth::UserView>, String> {
    Ok(crate::auth::current(&state.session))
}

#[tauri::command]
pub async fn list_users(state: State<'_, AppState>) -> Result<Vec<UserRow>, String> {
    crate::auth::require(&state.session, &["admin"])?;
    let rows = sqlx::query(
        "SELECT id, username, display_name, role, enabled, created_at, last_login_at
           FROM users ORDER BY id",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| UserRow {
            id: r.get("id"),
            username: r.get("username"),
            display_name: r.get("display_name"),
            role: r.get("role"),
            enabled: r.get::<i64, _>("enabled") != 0,
            created_at: r.get("created_at"),
            last_login_at: r.get("last_login_at"),
        })
        .collect())
}

#[tauri::command]
pub async fn create_user(
    state: State<'_, AppState>,
    username: String,
    display_name: String,
    role: String,
    pin: String,
) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["admin"])?;
    crate::auth::create_user(&state.db.pool, &username, &display_name, &role, &pin).await?;
    let _ = audit(
        &state,
        "user.create",
        &username,
        &format!("role={role} by={}", actor.username),
    )
    .await;
    Ok(())
}

#[tauri::command]
pub async fn reset_pin(
    state: State<'_, AppState>,
    username: String,
    new_pin: String,
) -> Result<(), String> {
    crate::auth::require(&state.session, &["admin"])?;
    crate::auth::reset_pin(&state.db.pool, &username, &new_pin).await?;
    let _ = audit(&state, "user.reset_pin", &username, "").await;
    Ok(())
}

#[tauri::command]
pub async fn set_user_enabled(
    state: State<'_, AppState>,
    username: String,
    enabled: bool,
) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["admin"])?;
    if actor.username == username && !enabled {
        return Err("不能停用当前登录账号".into());
    }
    crate::auth::set_enabled(&state.db.pool, &username, enabled).await?;
    let _ = audit(
        &state,
        "user.set_enabled",
        &username,
        if enabled { "enabled" } else { "disabled" },
    )
    .await;
    Ok(())
}

// ================= 删除审批（软删除） =================

/// 申请删除某条接入记录（真正删除需管理员批准，且只做软删除）
#[tauri::command]
pub async fn request_delete(
    state: State<'_, AppState>,
    event_id: i64,
    note: Option<String>,
) -> Result<i64, String> {
    let user = crate::auth::require(&state.session, &[])?;
    let exists: Option<String> =
        sqlx::query_scalar("SELECT event_no FROM insert_events WHERE id = ? AND deleted_at IS NULL")
            .bind(event_id)
            .fetch_optional(&state.db.pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some(event_no) = exists else {
        return Err("记录不存在或已删除".into());
    };
    let ts = numbering::now_ts();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO approvals(kind, target_id, requested_by, requested_at, status, note)
         VALUES('delete_event', ?, ?, ?, 'pending', ?) RETURNING id",
    )
    .bind(event_id)
    .bind(&user.username)
    .bind(&ts)
    .bind(note.unwrap_or_default())
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let _ = audit(&state, "approval.request", &event_no, "删除申请").await;
    Ok(id)
}

#[tauri::command]
pub async fn list_approvals(state: State<'_, AppState>) -> Result<Vec<ApprovalRow>, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    let rows = sqlx::query(
        "SELECT a.id, a.kind, a.target_id, COALESCE(e.event_no, '') AS event_no,
                COALESCE(d.usb_no, '') AS usb_no, a.requested_by, a.requested_at,
                a.status, a.note, a.decided_by,
                COALESCE(q.orig_path, '') AS target_desc
           FROM approvals a
           LEFT JOIN insert_events e ON e.id = a.target_id AND a.kind = 'delete_event'
           LEFT JOIN devices d ON d.id = e.device_id
           LEFT JOIN quarantine q ON q.id = a.target_id AND a.kind = 'restore_quarantine'
          ORDER BY a.id DESC LIMIT 200",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| ApprovalRow {
            id: r.get("id"),
            kind: r.get("kind"),
            target_id: r.get("target_id"),
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            requested_by: r.get("requested_by"),
            requested_at: r.get("requested_at"),
            status: r.get("status"),
            note: r.get("note"),
            decided_by: r.get("decided_by"),
            target_desc: r.get("target_desc"),
        })
        .collect())
}

/// 审批：批准后做软删除（记录保留，默认查询隐藏）
#[tauri::command]
pub async fn decide_approval(
    state: State<'_, AppState>,
    approval_id: i64,
    approve: bool,
    note: Option<String>,
) -> Result<(), String> {
    let admin = crate::auth::require(&state.session, &["admin"])?;
    let row = sqlx::query("SELECT kind, target_id, status FROM approvals WHERE id = ?")
        .bind(approval_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "审批不存在".to_string())?;
    let status: String = row.get("status");
    if status != "pending" {
        return Err("该审批已处理".into());
    }
    let target_id: i64 = row.get("target_id");
    let ts = numbering::now_ts();
    let new_status = if approve { "approved" } else { "rejected" };

    sqlx::query(
        "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?
          WHERE id = ?",
    )
    .bind(new_status)
    .bind(&admin.username)
    .bind(&ts)
    .bind(approval_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    let kind: String = row.get("kind");
    if approve {
        match kind.as_str() {
            "delete_event" => {
                sqlx::query(
                    "UPDATE insert_events
                        SET deleted_at = ?, deleted_by = ?, delete_note = ?
                      WHERE id = ?",
                )
                .bind(&ts)
                .bind(&admin.username)
                .bind(note.clone().unwrap_or_default())
                .bind(target_id)
                .execute(&state.db.pool)
                .await
                .map_err(|e| e.to_string())?;
            }
            "restore_quarantine" => {
                let q = sqlx::query(
                    "SELECT stored_path, orig_abs, sha256, encrypted, nonce_hex, action
                       FROM quarantine WHERE id = ?",
                )
                .bind(target_id)
                .fetch_one(&state.db.pool)
                .await
                .map_err(|e| e.to_string())?;
                crate::quarantine::restore_file(
                    &crate::quarantine::quarantine_dir(&state.db.path),
                    std::path::Path::new(&q.get::<String, _>("stored_path")),
                    std::path::Path::new(&q.get::<String, _>("orig_abs")),
                    &q.get::<String, _>("sha256"),
                    q.get::<i64, _>("encrypted") != 0,
                    &q.get::<String, _>("nonce_hex"),
                )
                .map_err(|e| e.to_string())?;
                sqlx::query(
                    "UPDATE quarantine SET action = 'restored', restored_at = ?, restored_by = ?
                      WHERE id = ?",
                )
                .bind(&ts)
                .bind(&admin.username)
                .bind(target_id)
                .execute(&state.db.pool)
                .await
                .map_err(|e| e.to_string())?;
            }
            _ => {}
        }
    }

    let _ = audit(
        &state,
        "approval.decide",
        &approval_id.to_string(),
        if approve { "approved(soft delete)" } else { "rejected" },
    )
    .await;
    Ok(())
}

/// 已被软删除的记录（仅管理员可见，用于审计核对）
#[tauri::command]
pub async fn list_deleted(state: State<'_, AppState>) -> Result<Vec<EventRow>, String> {
    crate::auth::require(&state.session, &["admin"])?;
    let rows = sqlx::query(
        "SELECT e.id, e.event_no, COALESCE(d.usb_no, '') AS usb_no, e.visit_seq, e.station_code,
                COALESCE(s.name_zh, e.station_code) AS station_name,
                e.drive_letter, e.volume_label, e.fs_type, e.read_only,
                e.mounted_at, e.unmounted_at, e.unmount_reason,
                e.hostname, e.win_account, e.verdict,
                COALESCE(d.simulated, 0) AS simulated
           FROM insert_events e
           LEFT JOIN devices d ON d.id = e.device_id
           LEFT JOIN stations s ON s.code = e.station_code
          WHERE e.deleted_at IS NOT NULL
          ORDER BY e.deleted_at DESC LIMIT 500",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| EventRow {
            id: r.get("id"),
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            visit_seq: r.get("visit_seq"),
            station_code: r.get("station_code"),
            station_name: r.get("station_name"),
            drive_letter: r.get("drive_letter"),
            volume_label: r.get("volume_label"),
            fs_type: r.get("fs_type"),
            read_only: r.get::<i64, _>("read_only") != 0,
            mounted_at: r.get("mounted_at"),
            unmounted_at: r.get("unmounted_at"),
            unmount_reason: r.get("unmount_reason"),
            verdict: r.get("verdict"),
            hostname: r.get("hostname"),
            win_account: r.get("win_account"),
            simulated: r.get::<i64, _>("simulated") != 0,
        })
        .collect())
}
// ================= 隔离区（可恢复） =================

#[tauri::command]
pub async fn quarantine_threat(
    state: State<'_, AppState>,
    threat_id: i64,
) -> Result<crate::quarantine::QuarantineRow, String> {
    let actor = crate::auth::require(&state.session, &["auditor", "admin"])?.username;

    let row = sqlx::query(
        "SELECT t.file_path, t.sha256, t.threat_name, j.insert_event_id
           FROM threats t LEFT JOIN scan_jobs j ON j.id = t.scan_job_id
          WHERE t.id = ?",
    )
    .bind(threat_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "威胁记录不存在".to_string())?;
    let rel: String = row.get("file_path");
    let sha: String = row.get("sha256");
    let name: String = row.get("threat_name");
    let event_id: Option<i64> = row.try_get("insert_event_id").ok();

    let Some(event_id) = event_id else {
        return Err("该威胁没有关联接入记录，无法定位文件".into());
    };
    let event = sqlx::query(
        "SELECT e.root_path, COALESCE(d.usb_no, '') AS usb_no
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.id = ?",
    )
    .bind(event_id)
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let root: String = event.get("root_path");
    let usb_no: String = event.get("usb_no");

    let root_path = if root.trim().is_empty() {
        return Err("接入记录缺少根路径，无法隔离".into());
    } else {
        std::path::PathBuf::from(&root)
    };
    let abs = root_path.join(rel.replace('\\', "/").replace('/', std::path::MAIN_SEPARATOR_STR));

    let vault = crate::quarantine::quarantine_dir(&state.db.path);
    let (stored, hash, size, encrypted, nonce_hex) =
        crate::quarantine::quarantine_file(&vault, &abs, Some(&sha)).map_err(|e| e.to_string())?;

    let id = crate::quarantine::insert_row(
        &state.db.pool,
        Some(threat_id),
        Some(event_id),
        &usb_no,
        &rel,
        &abs.to_string_lossy(),
        &stored.to_string_lossy(),
        &hash,
        size as i64,
        encrypted,
        &nonce_hex,
        &actor,
    )
    .await
    .map_err(|e| e.to_string())?;

    let _ = sqlx::query("UPDATE threats SET action = 'quarantined' WHERE id = ?")
        .bind(threat_id)
        .execute(&state.db.pool)
        .await;


    let _ = audit(
        &state,
        "quarantine.add",
        &usb_no,
        &format!("threat={threat_id} file={rel} hash={hash} by={actor}"),
    )
    .await;

    Ok(crate::quarantine::QuarantineRow {
        id,
        threat_id: Some(threat_id),
        event_id: Some(event_id),
        usb_no,
        orig_path: rel,
        orig_abs: abs.to_string_lossy().to_string(),
        stored_path: stored.to_string_lossy().to_string(),
        sha256: hash,
        size: size as i64,
        at: numbering::now_ts(),
        actor,
        action: "quarantined".into(),
        encrypted,
        restored_at: None,
        restored_by: None,
        note: name,
    })
}

#[tauri::command]
pub async fn list_quarantine(
    state: State<'_, AppState>,
) -> Result<Vec<crate::quarantine::QuarantineRow>, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    crate::quarantine::list(&state.db.pool)
        .await
        .map_err(|e| e.to_string())
}

/// 恢复隔离文件（误报时用；校验哈希后才写回）
#[tauri::command]
pub async fn restore_quarantine(
    state: State<'_, AppState>,
    id: i64,
    note: Option<String>,
) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    let row = sqlx::query(
        "SELECT stored_path, orig_abs, sha256, action, encrypted, nonce_hex FROM quarantine WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "隔离记录不存在".to_string())?;
    let action: String = row.get("action");
    if action != "quarantined" {
        return Err("该记录已恢复或已销毁".into());
    }
    let stored: String = row.get("stored_path");
    let orig: String = row.get("orig_abs");
    let sha: String = row.get("sha256");
    let encrypted = row.get::<i64, _>("encrypted") != 0;
    let nonce_hex: String = row.get("nonce_hex");

    crate::quarantine::restore_file(
        &crate::quarantine::quarantine_dir(&state.db.path),
        std::path::Path::new(&stored),
        std::path::Path::new(&orig),
        &sha,
        encrypted,
        &nonce_hex,
    )
    .map_err(|e| e.to_string())?;

    let ts = numbering::now_ts();
    sqlx::query(
        "UPDATE quarantine SET action = 'restored', restored_at = ?, restored_by = ?, note = ?
          WHERE id = ?",
    )
    .bind(&ts)
    .bind(&actor)
    .bind(note.unwrap_or_default())
    .bind(id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    let _ = audit(&state, "quarantine.restore", &orig, &format!("by={actor}")).await;
    Ok(())
}

/// 彻底删除隔离文件（不可逆，仅管理员）
#[tauri::command]
pub async fn purge_quarantine(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    let row = sqlx::query("SELECT stored_path, action FROM quarantine WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "隔离记录不存在".to_string())?;
    let action: String = row.get("action");
    if action != "quarantined" {
        return Err("该记录已恢复或已销毁".into());
    }
    let stored: String = row.get("stored_path");
    let _ = std::fs::remove_file(&stored);
    sqlx::query("UPDATE quarantine SET action = 'purged', note = 'permanent delete' WHERE id = ?")
        .bind(id)
        .execute(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    let _ = audit(&state, "quarantine.purge", &stored, &format!("by={actor}")).await;
    Ok(())
}
/// 交给 Microsoft Defender 处置（-Remove，由系统引擎自己隔离/删除）
#[tauri::command]
pub async fn defender_clean(state: State<'_, AppState>, event_id: i64) -> Result<String, String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    let root: Option<String> = sqlx::query_scalar("SELECT root_path FROM insert_events WHERE id = ?")
        .bind(event_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    let root = root.filter(|r| !r.trim().is_empty()).ok_or_else(|| "缺少扫描根路径".to_string())?;

    let root_clone = root.clone();
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(900),
        tokio::task::spawn_blocking(move || {
            crate::scan::defender::clean_root(std::path::Path::new(&root_clone))
        }),
    )
    .await
    .map_err(|_| "Defender 处置超时（15 分钟）".to_string())?
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    let _ = audit(
        &state,
        "defender.clean",
        &root,
        &format!("by={actor} result={outcome}"),
    )
    .await;
    Ok(outcome)
}
/// 申请恢复隔离文件（真正恢复需管理员批准）
#[tauri::command]
pub async fn request_restore(
    state: State<'_, AppState>,
    quarantine_id: i64,
    note: Option<String>,
) -> Result<i64, String> {
    let user = crate::auth::require(&state.session, &[])?;
    let row = sqlx::query("SELECT orig_path, action FROM quarantine WHERE id = ?")
        .bind(quarantine_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "隔离记录不存在".to_string())?;
    let action: String = row.get("action");
    if action != "quarantined" {
        return Err("该记录已恢复或已销毁".into());
    }
    let orig: String = row.get("orig_path");
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approvals
          WHERE kind = 'restore_quarantine' AND target_id = ? AND status = 'pending'",
    )
    .bind(quarantine_id)
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    if pending > 0 {
        return Err("该文件已有待审批的恢复申请".into());
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO approvals(kind, target_id, requested_by, requested_at, status, note)
         VALUES('restore_quarantine', ?, ?, ?, 'pending', ?) RETURNING id",
    )
    .bind(quarantine_id)
    .bind(&user.username)
    .bind(numbering::now_ts())
    .bind(note.unwrap_or_default())
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    let _ = audit(&state, "approval.request", &orig, "恢复申请").await;
    Ok(id)
}
/// 隔离区容量与保留策略（界面提示用）
#[tauri::command]
pub async fn quarantine_info(
    state: State<'_, AppState>,
) -> Result<crate::quarantine::QuarantineInfo, String> {
    crate::auth::require(&state.session, &["auditor", "admin"])?;
    crate::quarantine::info(&state.db.pool)
        .await
        .map_err(|e| e.to_string())
}
/// 一键命名所有当前插着的 U 盘（主界面批量用）
#[tauri::command]
pub async fn rename_all_volumes(
    state: State<'_, AppState>,
) -> Result<Vec<serde_json::Value>, String> {
    crate::auth::require(&state.session, &[])?;
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT e.id, e.root_path, e.drive_letter, e.station_code, d.usb_no
           FROM insert_events e LEFT JOIN devices d ON d.id = e.device_id
          WHERE e.unmounted_at IS NULL AND e.deleted_at IS NULL
          ORDER BY e.id DESC",
    )
    .fetch_all(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    let tpl = volume_template(&state.db.pool).await;
    let mut out = Vec::new();
    for r in rows {
        let id: i64 = r.get("id");
        let root: String = r.get("root_path");
        let drive: String = r.get("drive_letter");
        let station: String = r.get("station_code");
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
                .execute(&state.db.pool)
                .await;
            let _ = audit(&state, "drive.rename", &label, &format!("event={id} batch")).await;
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

// ================= 关闭保护 =================

/// 是否要求管理员 PIN 才能退出
#[tauri::command]
pub async fn close_guard_enabled(state: State<'_, AppState>) -> Result<bool, String> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT value FROM policies WHERE key = 'security.close_requires_admin'",
    )
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(raw
        .map(|v| !v.trim_matches('"').eq_ignore_ascii_case("false"))
        .unwrap_or(true))
}

/// 输入管理员 PIN 后退出程序
#[tauri::command]
pub async fn confirm_quit(state: State<'_, AppState>, pin: String) -> Result<(), String> {
    if !crate::auth::verify_admin_pin(&state.db.pool, &pin).await {
        return Err("管理员 PIN 不正确".into());
    }
    let actor = crate::auth::current(&state.session)
        .map(|u| u.username)
        .unwrap_or_else(|| "unknown".into());
    let _ = audit(&state, "app.quit", &actor, "管理员 PIN 确认退出").await;
    crate::guard::mark_clean_exit();
    std::process::exit(0);
}
// ================= 服务化：模式/命令通道 =================

/// 当前是否由服务在跑（心跳 15 秒内有效）
#[tauri::command]
pub async fn runtime_mode(state: State<'_, AppState>) -> Result<String, String> {
    let beat: Option<String> =
        sqlx::query_scalar("SELECT updated_at FROM policies WHERE key = 'runtime.heartbeat'")
            .fetch_optional(&state.db.pool)
            .await
            .ok()
            .flatten();
    if let Some(ts) = beat {
        if let Ok(t) = chrono::DateTime::parse_from_rfc3339(ts.trim_matches('"')) {
            let age = (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds();
            if age < 15 {
                return Ok("service".to_string());
            }
        }
    }
    Ok("gui".to_string())
}

/// GUI 把命令写进 control_commands，由服务执行（无 IPC 依赖）
#[tauri::command]
pub async fn submit_command(
    state: State<'_, AppState>,
    cmd: String,
    arg: Option<i64>,
) -> Result<String, String> {
    crate::auth::require(&state.session, &[])?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO control_commands(cmd, arg, created_at) VALUES(?,?,?) RETURNING id",
    )
    .bind(&cmd)
    .bind(arg)
    .bind(numbering::now_ts())
    .fetch_one(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;

    // 轮询结果（最多 8 秒；长任务由服务继续执行，GUI 先返回 accepted）
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let row = sqlx::query("SELECT status, result FROM control_commands WHERE id = ?")
            .bind(id)
            .fetch_one(&state.db.pool)
            .await
            .map_err(|e| e.to_string())?;
        let status: String = row.get("status");
        let result: String = row.get("result");
        if status == "done" {
            return Ok(result);
        }
        if status == "error" {
            return Err(result);
        }
    }
    Ok("accepted".to_string())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanLive {
    pub job_id: i64,
    pub event_id: i64,
    pub percent: f64,
    pub current: String,
    pub status: String,
    pub files_done: i64,
    pub files_total: i64,
    pub threats: i64,
    pub error: String,
}

/// 当前扫描进度（服务写库、GUI 轮询）
#[tauri::command]
pub async fn scan_live(state: State<'_, AppState>) -> Result<Option<ScanLive>, String> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT j.id, j.insert_event_id, j.progress_percent, j.current_path, j.status,
                j.files_done, j.files_total, j.threats, j.error
           FROM scan_jobs j
          WHERE j.insert_event_id IS NOT NULL
          ORDER BY j.id DESC LIMIT 1",
    )
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.map(|r| ScanLive {
        job_id: r.get("id"),
        event_id: r.get("insert_event_id"),
        percent: r.get("progress_percent"),
        current: r.get("current_path"),
        status: r.get("status"),
        files_done: r.get("files_done"),
        files_total: r.get("files_total"),
        threats: r.get("threats"),
        error: r.get("error"),
    }))
}
// ================= 引擎状态 =================

#[derive(Debug, Clone, serde::Serialize)]
pub struct EngineInfo {
    pub id: String,
    pub label: String,
    pub available: bool,
    pub detail: String,
}

/// 各杀毒引擎真实可用性（界面展示用，不再硬编码"未接入"）
#[tauri::command]
pub async fn engine_status(state: State<'_, AppState>) -> Result<Vec<EngineInfo>, String> {
    crate::auth::require(&state.session, &[])?;
    let hash_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hash_lists")
        .fetch_one(&state.db.pool)
        .await
        .unwrap_or(0);

    let probe_root = std::env::temp_dir();
    let clam = crate::scan::clamav::ClamAvEngine::locate(&probe_root);
    let defender =
        crate::scan::defender::DefenderEngine::locate(&probe_root, chrono::Utc::now());

    Ok(vec![
        EngineInfo {
            id: "heuristic".into(),
            label: "启发式特征".into(),
            available: true,
            detail: "内置规则：autorun、双扩展名、根目录可执行文件等".into(),
        },
        EngineInfo {
            id: "hashdb".into(),
            label: "离线特征库（ClamAV 哈希）".into(),
            available: crate::scan::hashdb::summary().is_some(),
            detail: crate::scan::hashdb::summary()
                .map(|(m, s, p)| format!("随包分发：MD5 {m} 条 / SHA256 {s} 条（{p}）"))
                .unwrap_or_else(|| "未找到 tools/signatures/watchlist.bin".into()),
        },
        EngineInfo {
            id: "hashlist".into(),
            label: "哈希黑名单".into(),
            available: hash_count > 0,
            detail: if hash_count > 0 {
                format!("已导入 {hash_count} 条哈希")
            } else {
                "尚未导入哈希库".into()
            },
        },
        EngineInfo {
            id: "clamav".into(),
            label: "ClamAV".into(),
            available: clam.is_some(),
            detail: if clam.is_some() {
                "已找到 clamscan".into()
            } else {
                "未安装（可选，离线病毒库）".into()
            },
        },
        EngineInfo {
            id: "defender".into(),
            label: "Microsoft Defender".into(),
            available: defender.is_some(),
            detail: if defender.is_some() {
                "已找到 MpCmdRun（大盘默认跳过，可手动深扫）".into()
            } else {
                "未找到 MpCmdRun".into()
            },
        },
    ])
}
// ================= Defender 深扫（可取消 + 实时输出） =================

/// 启动深扫：立即返回 job_id，前端轮询状态
#[tauri::command]
pub async fn defender_deep_scan(
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<i64, String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT root_path, mounted_at, unmounted_at FROM insert_events WHERE id = ?",
    )
    .bind(event_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "接入记录不存在".to_string())?;
    let root: String = row.get("root_path");
    let mounted: String = row.get("mounted_at");
    let unmounted: Option<String> = row.try_get("unmounted_at").ok();
    if unmounted.is_some() {
        return Err("该 U 盘已拔出，深扫只针对当前插入的设备".into());
    }
    let since = chrono::DateTime::parse_from_rfc3339(&mounted)
        .map(|t| t.with_timezone(&chrono::Utc) - chrono::Duration::seconds(60))
        .unwrap_or_else(|_| chrono::Utc::now() - chrono::Duration::hours(1));

    let job_id = crate::deepscan::start(
        state.deep.clone(),
        state.db.pool.clone(),
        state.db.path.clone(),
        event_id,
        root.clone(),
        since,
    )
    .map_err(|e| e.to_string())?;

    let _ = audit(
        &state,
        "defender.deep_scan",
        &root,
        &format!("by={actor} job={job_id} started"),
    )
    .await;
    Ok(job_id)
}

/// 深扫实时状态（运行中轮询）
#[tauri::command]
pub async fn deep_scan_status(
    state: State<'_, AppState>,
) -> Result<Option<crate::deepscan::Status>, String> {
    crate::auth::require(&state.session, &["admin"])?;
    Ok(crate::deepscan::status(&state.deep))
}

/// 立即停止深扫
#[tauri::command]
pub async fn deep_scan_stop(state: State<'_, AppState>) -> Result<(), String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    crate::deepscan::stop(&state.deep).map_err(|e| e.to_string())?;
    let _ = audit(&state, "defender.deep_scan", "stop", &format!("by={actor}") ).await;
    Ok(())
}
/// 删除工站（管理员）：有引用时拒绝，建议改为停用
#[tauri::command]
pub async fn delete_station(
    state: State<'_, AppState>,
    code: String,
) -> Result<(), String> {
    crate::auth::require(&state.session, &["admin"])?;
    let code = code.trim().to_ascii_uppercase();
    if code.is_empty() {
        return Err("工站缩写不能为空".to_string());
    }
    let device_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE station_code = ?")
            .bind(&code)
            .fetch_one(&state.db.pool)
            .await
            .map_err(|e| e.to_string())?;
    let event_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM insert_events WHERE station_code = ?")
            .bind(&code)
            .fetch_one(&state.db.pool)
            .await
            .map_err(|e| e.to_string())?;
    if device_count > 0 || event_count > 0 {
        return Err(format!(
            "工站 {code} 已被引用（设备 {device_count} 台、流水 {event_count} 条），不能删除；请改为「停用」"
        ));
    }
    let affected = sqlx::query("DELETE FROM stations WHERE code = ?")
        .bind(&code)
        .execute(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();
    if affected == 0 {
        return Err(format!("工站 {code} 不存在"));
    }
    audit(&state, "station.delete", &code, "删除工站")
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
/// 手动修复画面：把窗口尺寸 +1 再改回，强制 WebView2 重绘
#[tauri::command]
pub async fn force_repaint(app: tauri::AppHandle) -> Result<(), String> {
    use tauri::Manager;
    let win = app.get_webview_window("main").ok_or_else(|| "主窗口未创建".to_string())?;
    let size = win
        .inner_size()
        .map_err(|e| format!("读取窗口尺寸失败：{e}"))?;
    win.set_size(tauri::PhysicalSize::new(
        size.width.saturating_add(1),
        size.height,
    ))
    .map_err(|e| e.to_string())?;
    win.set_size(size).map_err(|e| e.to_string())?;
    Ok(())
}
/// 盘符当前是否还存在（GetLogicalDrives 位掩码）
fn drive_exists(drive: &str) -> bool {
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn GetLogicalDrives() -> u32;
        }
        let letter = drive
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or('A');
        if !letter.is_ascii_alphabetic() {
            return false;
        }
        let bit = (letter as u8 - b'A') as u32;
        let mask = unsafe { GetLogicalDrives() };
        mask & (1 << bit) != 0
    }
    #[cfg(not(windows))]
    {
        std::path::Path::new(drive).exists()
    }
}
/// 把主窗口叫到前台（高危发现时用）
#[tauri::command]
pub async fn focus_main(app: tauri::AppHandle) -> Result<(), String> {
    use tauri::Manager;
    let win = app.get_webview_window("main").ok_or_else(|| "主窗口未创建".to_string())?;
    let _ = win.show();
    let _ = win.unminimize();
    let _ = win.set_focus();
    let _ = win.request_user_attention(Some(tauri::UserAttentionType::Critical));
    Ok(())
}
/// 删除某次扫描命中的威胁文件（管理员；不可恢复，需二次确认）
#[tauri::command]
pub async fn delete_threats(
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<String, String> {
    let actor = crate::auth::require(&state.session, &["admin"])?.username;
    use sqlx::Row;
    let root: String = sqlx::query_scalar("SELECT root_path FROM insert_events WHERE id = ?")
        .bind(event_id)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "接入流水不存在".to_string())?;
    let job_id: i64 = sqlx::query_scalar(
        "SELECT id FROM scan_jobs WHERE insert_event_id = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(event_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "该设备还没有扫描记录".to_string())?;

    let rows = sqlx::query("SELECT id, file_path FROM threats WHERE scan_job_id = ?")
        .bind(job_id)
        .fetch_all(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;

    let root_path = std::path::Path::new(&root);
    let mut deleted = 0;
    let mut failed = 0;
    for r in rows {
        let tid: i64 = r.get("id");
        let rel: String = r.get("file_path");
        let target = root_path.join(rel.trim_start_matches('\\').trim_start_matches('/'));
        // 安全校验：必须落在扫描根目录内
        let ok_scope = match (target.canonicalize(), root_path.canonicalize()) {
            (Ok(t), Ok(rootc)) => t.starts_with(&rootc),
            _ => false,
        };
        if !ok_scope {
            failed += 1;
            continue;
        }
        match std::fs::remove_file(&target) {
            Ok(_) => {
                deleted += 1;
                let _ = sqlx::query("UPDATE threats SET action = 'deleted' WHERE id = ?")
                    .bind(tid)
                    .execute(&state.db.pool)
                    .await;
            }
            Err(_) => failed += 1,
        }
    }

    let _ = audit(
        &state,
        "threat.delete",
        &root,
        &format!("by={actor} deleted={deleted} failed={failed}"),
    )
    .await;
    Ok(format!(
        "已删除 {deleted} 个威胁文件{}（删除前已确认，操作不可恢复）",
        if failed > 0 {
            format!("，{failed} 个删除失败（可能只读或已被移动）")
        } else {
            String::new()
        }
    ))
}
// ================= 私有哈希库导入 =================

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportResult {
    pub added: i64,
    pub skipped: i64,
    pub invalid: i64,
    pub total: i64,
}

/// 导入私有哈希库（sha256 列表）
/// 支持格式（每行一条，忽略空行与 # 注释）：
///   <sha256>
///   <sha256>,<名称>[,<级别 high|medium|low>]
///   <sha256>:<名称>
#[tauri::command]
pub async fn import_hashlist(
    state: State<'_, AppState>,
    path: String,
    source: Option<String>,
) -> Result<ImportResult, String> {
    crate::auth::require(&state.session, &["admin"])?;
    let raw = std::fs::read_to_string(&path).map_err(|e| format!("读取文件失败：{e}"))?;
    let src = source
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            std::path::Path::new(&path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "私有库".to_string())
        });

    let mut added = 0i64;
    let mut skipped = 0i64;
    let mut invalid = 0i64;
    let mut total = 0i64;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total += 1;
        let (hash_part, rest) = match line.split_once(|c| c == ',' || c == ':' || c == '\t' || c == '|') {
            Some((h, r)) => (h.trim(), r.trim()),
            None => (line, ""),
        };
        let hash = hash_part.to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            invalid += 1;
            continue;
        }
        let mut parts = rest.split([',', '\t', '|']);
        let name = parts.next().unwrap_or("Private.Hash").trim();
        let name = if name.is_empty() { "Private.Hash" } else { name };
        let severity = parts
            .next()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s == "high" || s == "medium" || s == "low")
            .unwrap_or_else(|| "high".to_string());
        let res = sqlx::query(
            "INSERT INTO hash_lists(hash, name, severity, source, added_at)
             VALUES(?,?,?,?,?)
             ON CONFLICT(hash) DO UPDATE SET name = excluded.name, severity = excluded.severity, source = excluded.source",
        )
        .bind(&hash)
        .bind(name)
        .bind(&severity)
        .bind(&src)
        .bind(numbering::now_ts())
        .execute(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;
        if res.rows_affected() > 0 {
            added += 1;
        } else {
            skipped += 1;
        }
    }
    let _ = audit(
        &state,
        "hashlist.import",
        &path,
        &format!("added={added} invalid={invalid} source={src}"),
    )
    .await;
    Ok(ImportResult {
        added,
        skipped,
        invalid,
        total,
    })
}

/// 清空私有哈希库
#[tauri::command]
pub async fn clear_hashlist(state: State<'_, AppState>) -> Result<i64, String> {
    crate::auth::require(&state.session, &["admin"])?;
    let n = sqlx::query("DELETE FROM hash_lists")
        .execute(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();
    let _ = audit(&state, "hashlist.clear", "all", &format!("deleted={n}")).await;
    Ok(n as i64)
}

/// 私有库当前条数
#[tauri::command]
pub async fn hashlist_count(state: State<'_, AppState>) -> Result<i64, String> {
    crate::auth::require(&state.session, &[])?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hash_lists")
        .fetch_one(&state.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(n)
}
/// 用户手动结束扫描：杀掉扫描工作进程 + 标记任务失败
#[tauri::command]
pub async fn cancel_scan(
    state: State<'_, AppState>,
    event_id: i64,
) -> Result<i64, String> {
    crate::auth::require(&state.session, &[])?;

    // 1) 本进程内登记的扫描子进程（界面自己启动的）
    let killed = crate::scanproc::kill(event_id);

    // 2) 服务模式：让服务也杀一次（服务进程有自己的登记表）
    let fresh = sqlx::query_scalar::<_, String>(
        "SELECT updated_at FROM policies WHERE key = 'runtime.heartbeat'",
    )
    .fetch_optional(&state.db.pool)
    .await
    .ok()
    .flatten()
    .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts.trim_matches('"')).ok())
    .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < 15)
    .unwrap_or(false);
    if fresh {
        let _ = sqlx::query(
            "INSERT INTO control_commands(cmd, arg, note, created_at)
             VALUES('cancel_scan', ?, 'user cancel', ?)",
        )
        .bind(event_id)
        .bind(numbering::now_ts())
        .execute(&state.db.pool)
        .await;
    }

    let n = sqlx::query(
        "UPDATE scan_jobs SET status = 'interrupted', error = '用户手动结束扫描', finished_at = ?
          WHERE insert_event_id = ? AND status IN ('scanning', 'enumerating')",
    )
    .bind(numbering::now_ts())
    .bind(event_id)
    .execute(&state.db.pool)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();

    tracing::info!(
        "用户结束扫描 event={event_id} killed_worker={killed} jobs_marked={n}"
    );
    Ok(n as i64)
}