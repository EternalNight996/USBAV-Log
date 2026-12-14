//! 扫描编排：枚举 → 逐引擎扫描 → 落库 → 结论

pub mod clamav;
pub mod defender;
pub mod engine;
pub mod hashlist;
pub mod hashdb;
pub mod heuristic;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::SqlitePool;
use tracing::{info, warn};

use engine::{Engine, ScanFile};

/// 枚举时跳过的系统目录
const SKIP_DIRS: &[&str] = &["System Volume Information", "$RECYCLE.BIN", "RECYCLER", "$SysReset"];

#[derive(Debug, Clone, Serialize)]
pub struct ScanProgress {
    pub event_id: i64,
    /// enumerating | scanning | done
    pub phase: String,
    pub total_files: u64,
    pub done_files: u64,
    pub total_bytes: u64,
    pub done_bytes: u64,
    pub current: String,
    pub threats: u64,
    pub percent: f64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatView {
    pub id: i64,
    pub path: String,
    pub name: String,
    pub severity: String,
    pub action: String,
    pub engine: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub event_id: i64,
    pub usb_no: String,
    pub verdict: String,
    pub total_files: u64,
    pub total_bytes: u64,
    pub threats: Vec<ThreatView>,
    pub engines: Vec<String>,
    pub engine_errors: Vec<String>,
    pub suppressed: usize,
    pub elapsed_ms: u64,
}

pub type ProgressSink = Arc<dyn Fn(ScanProgress) + Send + Sync>;

/// 最近一次扫描结果：前端启动晚于扫描时用它回补展示
static LAST_SUMMARY: std::sync::Mutex<Option<ScanSummary>> = std::sync::Mutex::new(None);

pub fn set_last_summary(summary: ScanSummary) {
    if let Ok(mut slot) = LAST_SUMMARY.lock() {
        *slot = Some(summary);
    }
}

pub fn last_summary() -> Option<ScanSummary> {
    LAST_SUMMARY.lock().ok().and_then(|s| s.clone())
}

pub struct ScanRequest {
    pub event_id: i64,
    pub usb_no: String,
    pub root: PathBuf,
    pub mode: String,
    /// 数据库路径（用于定位隔离区；None 表示不做自动隔离）
    pub db_path: Option<PathBuf>,
    /// 是否为模拟盘（模拟盘永不自动隔离，避免误删演示数据）
    pub simulated: bool,
}

fn enumerate(root: &Path) -> (Vec<ScanFile>, u64) {
    let mut files = Vec::new();
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                if SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| name.clone());
                bytes += meta.len();
                files.push(ScanFile {
                    abs: path,
                    rel,
                    size: meta.len(),
                });
            }
        }
    }
    (files, bytes)
}

async fn policy_i64(pool: &SqlitePool, key: &str, default: i64) -> i64 {
    sqlx::query_scalar::<_, String>("SELECT value FROM policies WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.trim_matches('"').parse::<i64>().ok())
        .unwrap_or(default)
}

pub fn now_ts() -> String {
    crate::numbering::now_ts()
}

pub async fn run(pool: SqlitePool, req: ScanRequest, sink: ProgressSink) -> Result<ScanSummary> {
    let started = Instant::now();
    let event_id = req.event_id;

    let job_id: i64 = sqlx::query_scalar(
        "INSERT INTO scan_jobs(insert_event_id, engine, mode, status, started_at)
         VALUES(?, 'pending', ?, 'enumerating', ?) RETURNING id",
    )
    .bind(event_id)
    .bind(&req.mode)
    .bind(now_ts())
    .fetch_one(&pool)
    .await
    .context("创建扫描任务失败")?;

    sink(ScanProgress {
        event_id,
        phase: "enumerating".into(),
        total_files: 0,
        done_files: 0,
        total_bytes: 0,
        done_bytes: 0,
        current: "正在清点文件…".into(),
        threats: 0,
        percent: 0.0,
        elapsed_ms: 0,
    });

    // ---- 阶段一：清点 ----
    let root = req.root.clone();
    let (files, total_bytes) = tokio::task::spawn_blocking(move || enumerate(&root))
        .await
        .context("清点任务失败")?;
    let total_files = files.len() as u64;

    sink(ScanProgress {
        event_id,
        phase: "enumerating".into(),
        total_files,
        done_files: 0,
        total_bytes,
        done_bytes: 0,
        current: format!("共 {total_files} 个文件"),
        threats: 0,
        percent: 10.0,
        elapsed_ms: started.elapsed().as_millis() as u64,
    });

    let _ = sqlx::query(
        "UPDATE scan_jobs SET status='scanning', files_total=?, bytes_total=? WHERE id=?",
    )
    .bind(total_files as i64)
    .bind(total_bytes as i64)
    .bind(job_id)
    .execute(&pool)
    .await;

    // ---- 阶段二：逐引擎扫描 ----
    let max_hash_bytes = policy_i64(&pool, "scan.max_hash_bytes", 512 * 1024 * 1024).await as u64;

    // 引擎白名单：USBAV_ENGINES=heuristic,defender / 策略 scan.engines
    let allowed = engine_allowlist(&pool).await;
    let wanted = |id: &str| allowed.iter().any(|e| e == id);

    let mut engines: Vec<Box<dyn Engine>> = Vec::new();
    // 立刻把"计划参与的引擎"写进任务，避免界面一直显示 pending
    {
        let planned: Vec<String> = engines.iter().map(|e| e.id().to_string()).collect();
        if !planned.is_empty() {
            let _ = sqlx::query("UPDATE scan_jobs SET engine = ? WHERE id = ?")
                .bind(planned.join("+"))
                .bind(job_id)
                .execute(&pool)
                .await;
        }
    }
    // 引擎跳过/失败原因（大盘跳过 Defender 等），随任务一起落库
    let mut engine_errors: Vec<String> = Vec::new();
    if wanted("heuristic") {
        engines.push(Box::new(heuristic::HeuristicEngine));
    }
    if wanted("hashlist") {
        match hashlist::HashListEngine::load(&pool, max_hash_bytes).await {
            Ok(e) if e.available() => engines.push(Box::new(e)),
            Ok(e) => warn!("哈希黑名单为空，跳过（{} 条）", e.len()),
            Err(e) => warn!("哈希黑名单加载失败: {e:#}"),
        }
    }
    if wanted("hashdb") {
        if let Some(e) = crate::scan::hashdb::HashDbEngine::locate(std::path::Path::new(&req.root)) {
            engines.push(Box::new(e));
        } else {
            engine_errors.push("hashdb: 未找到离线特征库".to_string());
        }
    }
    if wanted("clamav") {
        if let Some(e) = clamav::ClamAvEngine::locate(&req.root) {
            engines.push(Box::new(e));
        }
    }
    // 以「本次接入时间」作为 Defender 检测记录的下界（含 60 秒宽限），
    // 避免把该盘上一次接入的历史检出算进本次结论。
    let since = mounted_at_since(&pool, req.event_id).await;
    if wanted("defender") {
        // 大盘保护：Defender 对 50GB 级 U 盘做自定义扫描会非常久（实测可拖到十几分钟），
        // 超过阈值直接跳过并记录原因，避免阻塞产线。阈值可用策略 scan.defender_max_bytes 调整。
        let defender_max = policy_i64(&pool, "scan.defender_max_bytes", 8 * 1024 * 1024 * 1024).await as u64;
        if total_bytes > defender_max {
            engine_errors.push(format!(
                "defender: 盘容量 {:.1} GB 超过阈值 {:.1} GB，已跳过（策略 scan.defender_max_bytes）",
                total_bytes as f64 / 1024.0 / 1024.0 / 1024.0,
                defender_max as f64 / 1024.0 / 1024.0 / 1024.0
            ));
        } else if let Some(e) = defender::DefenderEngine::locate(&req.root, since) {
            engines.push(Box::new(e));
        }
    }

    // 盘已掉线：直接中止，避免对不存在的卷做阻塞 I/O
    let drive_letter: String = req.root.to_string_lossy().chars().take(2).collect();
    if !crate::scanproc::drive_exists(&drive_letter) {
        let ts = crate::numbering::now_ts();
        let _ = sqlx::query(
            "UPDATE scan_jobs SET status='interrupted', error='U盘已拔出，扫描中止', finished_at=?
              WHERE id = ?",
        )
        .bind(&ts)
        .bind(job_id)
        .execute(&pool)
        .await;
        anyhow::bail!("U盘已拔出，扫描中止");
    }

    let hits = Arc::new(std::sync::Mutex::new(Vec::<(String, engine::Hit)>::new()));
    let counter = Arc::new(AtomicU64::new(0));
    let mut used: Vec<String> = Vec::new();

    // 总时限：超过就把剩余引擎跳过，保证"插盘扫描不超过 N 秒"
    let scan_deadline_secs = sqlx::query_scalar::<_, String>(
        "SELECT value FROM policies WHERE key = 'scan.max_seconds'",
    )
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten()
    .and_then(|v| v.trim_matches('"').parse::<u64>().ok())
    .unwrap_or(20);

    for engine in engines {
        if started.elapsed().as_secs() >= scan_deadline_secs {
            let id = engine.id().to_string();
            engine_errors.push(format!(
                "{id}: 超过总时限 {scan_deadline_secs} 秒，已跳过（可调 scan.max_seconds）"
            ));
            continue;
        }
        let id = engine.id().to_string();
        let label = engine.label();
        if !crate::scanproc::drive_exists(&drive_letter) {
            engine_errors.push(format!("{id}: U盘已拔出，跳过"));
            let ts = crate::numbering::now_ts();
            let _ = sqlx::query(
                "UPDATE scan_jobs SET status='interrupted',
                        error=COALESCE(NULLIF(error,''),'U盘已拔出，扫描中止'), finished_at=?
                  WHERE id = ? AND status IN ('scanning','enumerating')",
            )
            .bind(&ts)
            .bind(job_id)
            .execute(&pool)
            .await;
            anyhow::bail!("U盘已拔出，扫描中止");
        }
        if !engine.available() {
            engine_errors.push(format!("{id}: 不可用（未配置）"));
            continue;
        }

        // 单引擎超时：卡住就跳过，保证扫描最终一定能结束
        let engine_timeout = sqlx::query_scalar::<_, String>(
            "SELECT value FROM policies WHERE key = 'scan.engine_timeout_sec'",
        )
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.trim_matches('"').parse::<u64>().ok())
        .unwrap_or(90);
        let engine_started = Instant::now();

        // 批处理引擎不参与逐文件进度，避免进度条回退
        let files_for_engine = if engine.is_batch() { Vec::new() } else { files.clone() };
        let sink_cb = sink.clone();
        let counter_cb = counter.clone();
        let totals = (total_files, total_bytes);
        let started_cb = started;

        let engine_task = tokio::task::spawn_blocking(move || {
            let mut done_files = 0u64;
            let mut done_bytes = 0u64;
            let mut last_emit = Instant::now();
            let mut tick = |f: &ScanFile| {
                done_files += 1;
                done_bytes += f.size;
                if last_emit.elapsed().as_millis() >= 120 || done_files == totals.0 {
                    last_emit = Instant::now();
                    let ratio = if totals.1 == 0 {
                        0.0
                    } else {
                        (done_bytes as f64 / totals.1 as f64).min(1.0)
                    };
                    sink_cb(ScanProgress {
                        event_id,
                        phase: "scanning".into(),
                        total_files: totals.0,
                        done_files,
                        total_bytes: totals.1,
                        done_bytes,
                        current: f.rel.clone(),
                        threats: counter_cb.load(Ordering::Relaxed),
                        percent: (10.0 + 88.0 * ratio).min(98.0),
                        elapsed_ms: started_cb.elapsed().as_millis() as u64,
                    });
                }
            };
            engine.scan(&files_for_engine, &mut tick)
        });

        let result = match tokio::time::timeout(
            std::time::Duration::from_secs(engine_timeout),
            engine_task,
        )
        .await
        {
            Ok(joined) => joined.context("扫描任务失败")?,
            Err(_) => {
                warn!("引擎 {id} 超时（{engine_timeout}s），已跳过");
                engine_errors.push(format!("{id}: 超时 {engine_timeout} 秒，已跳过"));
                continue;
            }
        };

        match result {
            Ok(list) => {
                let mut guard = hits.lock().unwrap();
                for h in list {
                    guard.push((id.clone(), h));
                }
                let total_hits = guard.len() as u64;
                drop(guard);
                counter.store(total_hits, Ordering::Relaxed);
                used.push(format!("{id}:{label}"));
                info!("引擎 {id} 完成（{:?}），累计命中 {total_hits}", engine_started.elapsed());
            }
            Err(e) => {
                warn!("引擎 {id} 失败: {e}");
                engine_errors.push(format!("{id}: {e}"));
            }
        }
    }

    // 去重（同一文件同一名称只留一条）
    let mut seen = std::collections::HashSet::new();
    let mut merged: Vec<(String, engine::Hit)> = Vec::new();
    for (eid, hit) in hits.lock().unwrap().iter() {
        if seen.insert((hit.rel.clone(), hit.name.clone())) {
            merged.push((eid.clone(), hit.clone()));
        }
    }

    // ---- 命中文件指纹（用于按 SHA256 做例外；超大文件跳过） ----
    let mut fingerprints: std::collections::HashMap<String, (String, i64)> =
        std::collections::HashMap::new();
    {
        let by_rel: std::collections::HashMap<String, (std::path::PathBuf, u64)> = files
            .iter()
            .map(|f| (f.rel.clone(), (f.abs.clone(), f.size)))
            .collect();
        for (_, hit) in &merged {
            if let Some((abs, size)) = by_rel.get(&hit.rel) {
                if *size <= 64 * 1024 * 1024 {
                    if let Ok(hash) = crate::scan::hashlist::sha256_file(abs) {
                        fingerprints.insert(hit.rel.clone(), (hash, *size as i64));
                    }
                }
            }
        }
    }

    // ---- 例外白名单过滤（同名 / 路径 / SHA256） ----
    let exceptions = load_exceptions(&pool).await;
    let before = merged.len();
    if !exceptions.is_empty() {
        merged.retain(|(_, hit)| {
            let hash = fingerprints.get(&hit.rel).map(|(h, _)| h.as_str());
            !matches_exception(&exceptions, &hit.rel, &hit.name, hash)
        });
    }
    let suppressed = before - merged.len();
    if suppressed > 0 {
        info!("按例外白名单忽略 {suppressed} 项");
    }

    // ---- 落库 ----
    let ts = now_ts();
    let mut threat_views = Vec::new();
    for (eid, hit) in &merged {
        let threat_id: i64 = sqlx::query_scalar(
            "INSERT INTO threats(scan_job_id, file_path, threat_name, severity, action, detected_at, engine, note, sha256, file_size)
             VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id",
        )
        .bind(job_id)
        .bind(&hit.rel)
        .bind(&hit.name)
        .bind(hit.severity.as_str())
        .bind(&hit.action)
        .bind(&ts)
        .bind(eid)
        .bind(&hit.note)
        .bind(fingerprints.get(&hit.rel).map(|(h, _)| h.clone()).unwrap_or_default())
        .bind(fingerprints.get(&hit.rel).map(|(_, s)| *s).unwrap_or(0))
        .fetch_one(&pool)
        .await
        .context("写入威胁明细失败")?;
        threat_views.push(ThreatView {
            id: threat_id,
            path: hit.rel.clone(),
            name: hit.name.clone(),
            severity: hit.severity.as_str().to_string(),
            action: hit.action.clone(),
            engine: eid.clone(),
            note: hit.note.clone(),
        });
    }

    let verdict = if merged.is_empty() { "clean" } else { "threat" };
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let update_result = sqlx::query(
        "UPDATE scan_jobs
            SET engine=?, status='done', files_total=?, files_done=?, bytes_total=?, bytes_done=?,
                threats=?, finished_at=?, exit_code=0, suppressed=?, progress_percent=100,
                error=?
          WHERE id=?",
    )
    .bind(used.join(","))
    .bind(total_files as i64)
    .bind(total_files as i64)
    .bind(total_bytes as i64)
    .bind(total_bytes as i64)
    .bind(merged.len() as i64)
    .bind(&ts)
    .bind(suppressed as i64)
    .bind(engine_errors.join(" | "))
    .bind(job_id)
    .execute(&pool)
    .await;
    if let Err(e) = update_result {
        warn!("更新扫描任务失败: {e:#}");
    }

    let _ = sqlx::query("UPDATE insert_events SET verdict=? WHERE id=?")
        .bind(verdict)
        .bind(event_id)
        .execute(&pool)
        .await;

    sink(ScanProgress {
        event_id,
        phase: "done".into(),
        total_files,
        done_files: total_files,
        total_bytes,
        done_bytes: total_bytes,
        current: if merged.is_empty() {
            "扫描完成，未发现威胁".into()
        } else {
            format!("扫描完成，发现 {} 项威胁", merged.len())
        },
        threats: merged.len() as u64,
        percent: 100.0,
        elapsed_ms,
    });

    let summary = ScanSummary {
        event_id,
        usb_no: req.usb_no,
        verdict: verdict.to_string(),
        total_files,
        total_bytes,
        threats: threat_views,
        engines: used,
        engine_errors,
        suppressed,
        elapsed_ms,
    };
    set_last_summary(summary.clone());
    Ok(summary)
}
/// 无界面扫描（`usbav-log.exe --scan <目录>`）：建档 → 扫描 → 打印结果
pub fn run_headless(root: PathBuf) {
    crate::init_tracing();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    if let Err(e) = rt.block_on(async move {
        let db = crate::db::Db::open(crate::db::resolve_db_path()).await?;
        let station: String =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
                .fetch_optional(&db.pool)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "GEN".to_string());

        // 盘符根（G: / G:\）按真实硬件身份建档；普通目录才按"文件夹模拟盘"
        let info = if crate::identity::is_drive_root(&root.to_string_lossy()) {
            crate::identity::drive_info_by_letter(&root.to_string_lossy())
                .unwrap_or_else(|| crate::identity::folder_drive_info(&root))
        } else {
            crate::identity::folder_drive_info(&root)
        };
        let session = crate::numbering::open_session(&db.pool, &station, &info).await?;
        // 命令行扫描也留一条插入事件，便于和图形界面/监听模式的记录对齐
        crate::device::record_usb_event(
            &db.pool,
            Some(session.event_id),
            Some(session.device_id),
            "insert",
            &info.drive,
            &crate::numbering::now_ts(),
            "cli_scan",
            "cli",
            "",
        )
        .await;
        println!("device  = {} ({})", session.usb_no, session.event_no);
        println!("root    = {}", info.root);

        let sink: ProgressSink = Arc::new(|p: ScanProgress| {
            if p.phase == "done" {
                println!("[done] {:.0}% {}", p.percent, p.current);
            } else {
                println!(
                    "[{}] {:.1}% {}/{} {}",
                    p.phase, p.percent, p.done_files, p.total_files, p.current
                );
            }
        });
        let summary = run(
            db.pool.clone(),
            ScanRequest {
                event_id: session.event_id,
                usb_no: session.usb_no.clone(),
                root,
                mode: "quick".to_string(),
                db_path: Some(db.path.clone()),
                simulated: info.simulated,
            },
            sink,
        )
        .await?;
        println!(
            "verdict = {} (files={} bytes={} elapsed={}ms)",
            summary.verdict, summary.total_files, summary.total_bytes, summary.elapsed_ms
        );
        println!("engines = {:?}", summary.engines);
        println!("suppressed = {}", summary.suppressed);
        if !summary.engine_errors.is_empty() {
            println!("engine_errors = {:?}", summary.engine_errors);
        }
        for t in &summary.threats {
            println!(
                "THREAT  {} | {} | {} | engine={}",
                t.severity, t.name, t.path, t.engine
            );
        }
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("scan failed: {e:#}");
        std::process::exit(2);
    }
}
/// 读取本次接入的挂载时间，作为检出记录的起始时间（含 60 秒宽限）
async fn mounted_at_since(pool: &SqlitePool, event_id: i64) -> chrono::DateTime<chrono::Utc> {
    let fallback = chrono::Utc::now() - chrono::Duration::minutes(10);
    let row: Option<String> =
        sqlx::query_scalar("SELECT mounted_at FROM insert_events WHERE id = ?")
            .bind(event_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(raw) = row else { return fallback };
    match chrono::DateTime::parse_from_rfc3339(&raw) {
        Ok(ts) => {
            let since = ts.with_timezone(&chrono::Utc) - chrono::Duration::seconds(60);
            // 防御：挂载时间明显异常（未来/过旧）时退回默认窗口
            let now = chrono::Utc::now();
            if since > now + chrono::Duration::minutes(1) || since < now - chrono::Duration::days(30) {
                fallback
            } else {
                since
            }
        }
        Err(_) => fallback,
    }
}
/// 引擎白名单：环境变量 `USBAV_ENGINES`（逗号分隔）优先，其次策略 `scan.engines`，默认全量
async fn engine_allowlist(pool: &SqlitePool) -> Vec<String> {
    if let Ok(raw) = std::env::var("USBAV_ENGINES") {
        let list: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            return list;
        }
    }
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM policies WHERE key = 'scan.engines'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if let Some(raw) = raw {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(&raw) {
            let list: Vec<String> = items.into_iter().map(|s| s.to_ascii_lowercase()).collect();
            if !list.is_empty() {
                return list;
            }
        }
    }
    vec![
        "heuristic".into(),
        "hashdb".into(),
        "hashlist".into(),
        "clamav".into(),
        "defender".into(),
    ]
}
#[derive(Debug, Clone)]
struct ExceptionRule {
    kind: String,
    value: String,
}

async fn load_exceptions(pool: &SqlitePool) -> Vec<ExceptionRule> {
    let enabled: Option<String> =
        sqlx::query_scalar("SELECT value FROM policies WHERE key = 'scan.exceptions_enabled'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if enabled
        .as_deref()
        .map(|v| v.trim_matches('"').eq_ignore_ascii_case("false"))
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let rows = sqlx::query("SELECT kind, value FROM exceptions")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    rows.into_iter()
        .map(|r| {
            use sqlx::Row;
            ExceptionRule {
                kind: r.get("kind"),
                value: r.get("value"),
            }
        })
        .collect()
}

fn file_basename(rel: &str) -> String {
    rel.rsplit(['\\', '/']).next().unwrap_or(rel).to_string()
}

fn matches_exception(rules: &[ExceptionRule], rel: &str, name: &str, hash: Option<&str>) -> bool {
    let base = file_basename(rel).to_ascii_lowercase();
    for rule in rules {
        let value = rule.value.trim().to_ascii_lowercase();
        if value.is_empty() {
            continue;
        }
        match rule.kind.as_str() {
            "name" => {
                // 文件名 或 判定名（如「U盘根目录可执行文件 .exe」整体）命中都算
                if base == value || name.to_ascii_lowercase() == value {
                    return true;
                }
            }
            "path" => {
                let rel_l = rel.to_ascii_lowercase();
                if rel_l == value || rel_l.starts_with(&value) {
                    return true;
                }
            }
            "sha256" => {
                if let Some(h) = hash {
                    if h.eq_ignore_ascii_case(&value) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}
