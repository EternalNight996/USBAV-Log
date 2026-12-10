//! Defender 深扫：可取消、带实时输出尾巴的后台任务
//!
//! Defender 的 `MpCmdRun` 不提供逐文件进度，所以这里不做假进度：
//! - 前端显示"不确定进度条 + 已用时 + 实时输出尾巴"；
//! - 结束/取消后，再解析 Defender 检测记录拿命中明细。

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Default)]
pub struct DeepJob {
    pub job_id: i64,
    pub event_id: i64,
    pub root: String,
    pub started: Option<Instant>,
    pub running: bool,
    pub cancelled: bool,
    pub done: bool,
    pub hits: i64,
    pub message: String,
    pub tail: Vec<String>,
    pub pid: Option<u32>,
}

pub type Shared = Arc<Mutex<Option<DeepJob>>>;

pub fn new_shared() -> Shared {
    Arc::new(Mutex::new(None))
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub job_id: i64,
    pub event_id: i64,
    pub running: bool,
    pub cancelled: bool,
    pub done: bool,
    pub elapsed_ms: i64,
    pub hits: i64,
    pub message: String,
    pub tail: String,
}

pub fn status(shared: &Shared) -> Option<Status> {
    let guard = shared.lock().ok()?;
    let job = guard.as_ref()?;
    Some(Status {
        job_id: job.job_id,
        event_id: job.event_id,
        running: job.running,
        cancelled: job.cancelled,
        done: job.done,
        elapsed_ms: job
            .started
            .map(|s| s.elapsed().as_millis() as i64)
            .unwrap_or(0),
        hits: job.hits,
        message: job.message.clone(),
        tail: job.tail.join("\n"),
    })
}

/// 停止当前深扫（杀掉子进程）
pub fn stop(shared: &Shared) -> Result<()> {
    let mut guard = shared.lock().map_err(|_| anyhow::anyhow!("状态锁失败"))?;
    let Some(job) = guard.as_mut() else {
        anyhow::bail!("当前没有正在进行的深扫");
    };
    if !job.running {
        anyhow::bail!("深扫已结束");
    }
    job.cancelled = true;
    if let Some(pid) = job.pid {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    Ok(())
}

/// 启动深扫（后台线程执行；立即返回 job_id）
pub fn start(
    shared: Shared,
    pool: SqlitePool,
    db_path: PathBuf,
    event_id: i64,
    root: String,
    since: chrono::DateTime<chrono::Utc>,
) -> Result<i64> {
    if let Ok(guard) = shared.lock() {
        if let Some(job) = guard.as_ref() {
            if job.running {
                anyhow::bail!("已有深扫在进行中（job {}）", job.job_id);
            }
        }
    }

    let exe = crate::scan::defender::mpcmd_exe()
        .context("未找到 MpCmdRun.exe（Defender 不可用）")?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("构建运行时失败")?;
    let job_id: i64 = rt.block_on(async {
        sqlx::query_scalar(
            "INSERT INTO scan_jobs(insert_event_id, engine, mode, status, started_at)
             VALUES(?, 'defender:deep', 'deep', 'scanning', ?) RETURNING id",
        )
        .bind(event_id)
        .bind(crate::numbering::now_ts())
        .fetch_one(&pool)
        .await
    })?;

    {
        let mut guard = shared.lock().map_err(|_| anyhow::anyhow!("状态锁失败"))?;
        *guard = Some(DeepJob {
            job_id,
            event_id,
            root: root.clone(),
            started: Some(Instant::now()),
            running: true,
            done: false,
            message: "正在调用 Microsoft Defender 扫描…".to_string(),
            ..Default::default()
        });
    }

    let shared_thread = shared.clone();
    std::thread::spawn(move || {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args([
            "-Scan",
            "-ScanType",
            "3",
            "-File",
            &root,
            "-DisableRemediation",
            "-Timeout",
            "1",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                finish(&shared_thread, &rt, &pool, job_id, event_id, &root, since, Some(format!("启动失败: {e}")));
                return;
            }
        };
        if let Ok(mut guard) = shared_thread.lock() {
            if let Some(job) = guard.as_mut() {
                job.pid = Some(child.id());
            }
        }

        if let Some(out) = child.stdout.take() {
            let shared_reader = shared_thread.clone();
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    if let Ok(mut guard) = shared_reader.lock() {
                        if let Some(job) = guard.as_mut() {
                            let line = line.trim().to_string();
                            if !line.is_empty() {
                                job.tail.push(line);
                                if job.tail.len() > 12 {
                                    job.tail.remove(0);
                                }
                            }
                        }
                    }
                }
            });
        }

        let status = child.wait();
        let cancelled = shared_thread
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|j| j.cancelled))
            .unwrap_or(false);

        if cancelled {
            finish(&shared_thread, &rt, &pool, job_id, event_id, &root, since, Some("已由用户停止".to_string()));
            return;
        }
        let err = match status {
            Ok(s) if s.success() || s.code() == Some(2) => None,
            Ok(s) => Some(format!("MpCmdRun 退出码 {:?}", s.code())),
            Err(e) => Some(format!("等待进程失败: {e}")),
        };
        finish(&shared_thread, &rt, &pool, job_id, event_id, &root, since, err);
    });

    Ok(job_id)
}
#[allow(clippy::too_many_arguments)]
fn finish(
    shared: &Shared,
    rt: &tokio::runtime::Runtime,
    pool: &SqlitePool,
    job_id: i64,
    event_id: i64,
    root: &str,
    since: chrono::DateTime<chrono::Utc>,
    err: Option<String>,
) {
    let mut message = err.clone().unwrap_or_default();
    let mut hit_count = 0i64;

    if err.is_none() {
        let db = crate::scan::defender::query_detection_db();
        let hits = crate::scan::defender::detections_to_hits(
            std::path::Path::new(root),
            since,
            &db,
        );
        hit_count = hits.len() as i64;
        for h in &hits {
            let _ = rt.block_on(async {
                sqlx::query(
                    "INSERT INTO threats(scan_job_id, file_path, threat_name, severity, action, detected_at, engine, note)
                     VALUES(?,?,?,?,?,?,?,?)",
                )
                .bind(job_id)
                .bind(&h.rel)
                .bind(&h.name)
                .bind(h.severity.as_str())
                .bind(&h.action)
                .bind(crate::numbering::now_ts())
                .bind("defender")
                .bind(&h.note)
                .execute(pool)
                .await
            });
        }
        if hit_count > 0 {
            let _ = rt.block_on(async {
                sqlx::query("UPDATE insert_events SET verdict='threat' WHERE id=?")
                    .bind(event_id)
                    .execute(pool)
                    .await
            });
        }
        message = format!("深扫完成，命中 {hit_count} 项");
    }

    let _ = rt.block_on(async {
        sqlx::query(
            "UPDATE scan_jobs SET status=?, threats=?, error=?, finished_at=? WHERE id=?",
        )
        .bind(if err.is_some() { "error" } else { "done" })
        .bind(hit_count)
        .bind(err.clone().unwrap_or_default())
        .bind(crate::numbering::now_ts())
        .bind(job_id)
        .execute(pool)
        .await
    });

    if let Ok(mut guard) = shared.lock() {
        if let Some(job) = guard.as_mut() {
            job.running = false;
            job.done = true;
            job.hits = hit_count;
            job.message = message;
        }
    }
}
