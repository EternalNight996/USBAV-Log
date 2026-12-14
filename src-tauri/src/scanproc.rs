//! 扫描进程管理：把扫描放到独立子进程，父进程只负责监控与终止。
//!
//! 背景：U 盘在扫描过程中被拔掉时，Windows 上的同步文件 I/O 可能**永久阻塞**
//! （不可中断的等待）。如果扫描跑在界面/服务进程里，整个进程会卡死，
//! 连启动它的 explorer 也会显示未响应。
//!
//! 方案：扫描由 `usbav-log.exe --scan-worker ...` 子进程执行；
//! 父进程用本模块登记 PID，并监控：
//!   - 盘符消失   → `taskkill /T /F` 杀掉子进程
//!   - 超过时限   → 杀掉子进程
//!   - 用户取消   → 杀掉子进程
//! 子进程被杀只会丢失本次扫描，不会影响界面、服务和 explorer。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sqlx::SqlitePool;

#[derive(Debug, Clone)]
pub struct ScanProc {
    pub pid: u32,
    pub event_id: i64,
    pub drive: String,
    pub root: String,
    pub started: Instant,
    pub max_secs: u64,
    pub killed: bool,
}

fn registry() -> &'static Mutex<HashMap<i64, ScanProc>> {
    static REG: OnceLock<Mutex<HashMap<i64, ScanProc>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 登记子进程（同 event 覆盖旧的）
pub fn register(event_id: i64, pid: u32, drive: String, root: String, max_secs: u64) {
    if let Ok(mut m) = registry().lock() {
        m.insert(
            event_id,
            ScanProc {
                pid,
                event_id,
                drive,
                root,
                started: Instant::now(),
                max_secs,
                killed: false,
            },
        );
    }
}

pub fn unregister(event_id: i64) {
    if let Ok(mut m) = registry().lock() {
        m.remove(&event_id);
    }
}

pub fn is_running(event_id: i64) -> bool {
    registry()
        .lock()
        .map(|m| m.contains_key(&event_id))
        .unwrap_or(false)
}

/// 杀掉某个事件对应的扫描子进程（含子进程树）
pub fn kill(event_id: i64) -> bool {
    let pid = {
        let Ok(mut m) = registry().lock() else {
            return false;
        };
        match m.get_mut(&event_id) {
            Some(p) => {
                p.killed = true;
                Some(p.pid)
            }
            None => None,
        }
    };
    match pid {
        Some(pid) => {
            kill_tree(pid);
            true
        }
        None => false,
    }
}

/// 退出时清理全部扫描子进程
pub fn kill_all() {
    let pids: Vec<u32> = registry()
        .lock()
        .map(|m| m.values().map(|p| p.pid).collect())
        .unwrap_or_default();
    for pid in pids {
        kill_tree(pid);
    }
}

pub fn kill_tree(pid: u32) {
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .output();
}

/// 盘符当前是否还在（GetLogicalDrives 位掩码）
#[cfg(windows)]
pub fn drive_exists(drive: &str) -> bool {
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
pub fn drive_exists(drive: &str) -> bool {
    std::path::Path::new(drive).exists()
}

/// 监控线程：盘掉线 / 超时 / 用户取消时杀掉子进程，并把任务标记为失败
pub fn spawn_monitor(event_id: i64, pool: SqlitePool, max_secs: u64) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(_) => return,
        };
        loop {
            std::thread::sleep(Duration::from_millis(800));
            let (pid, drive, started, killed, root) = {
                let Ok(m) = registry().lock() else { return };
                match m.get(&event_id) {
                    Some(p) => (p.pid, p.drive.clone(), p.started, p.killed, p.root.clone()),
                    None => return,
                }
            };

            if killed {
                return;
            }

            let gone = !drive_exists(&drive);
            let timeout = started.elapsed().as_secs() > max_secs + 15;
            if gone || timeout {
                kill_tree(pid);
                let reason = if gone {
                    format!("U盘已拔出（{drive}），扫描进程已终止")
                } else {
                    format!("扫描超过 {} 秒，已终止（可调 scan.max_seconds）", max_secs)
                };
                // storage 层的 status 有 CHECK 约束：只能用 interrupted / timeout
                let final_status = if gone { "interrupted" } else { "timeout" };
                let ts = crate::numbering::now_ts();
                let _ = rt.block_on(async {
                    sqlx::query(
                        "UPDATE scan_jobs SET status=?, error=?, finished_at=?
                          WHERE insert_event_id=? AND status IN ('scanning','enumerating')",
                    )
                    .bind(final_status)
                    .bind(&reason)
                    .bind(&ts)
                    .bind(event_id)
                    .execute(&pool)
                    .await
                });
                let _ = root;
                tracing::warn!("{reason}（event {event_id}）");
                unregister(event_id);
                return;
            }

            // 子进程自行退出：取消登记即可（结果由子进程写库）
            if registry().lock().map(|m| !m.contains_key(&event_id)).unwrap_or(true) {
                return;
            }
        }
    });
}
