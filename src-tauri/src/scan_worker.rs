//! 扫描工作进程入口：独立进程跑一次扫描，父进程可随时 taskkill。
//!
//! 这样即使磁盘 I/O 永久阻塞，也只会卡住本进程，不会拖死界面/服务/explorer。

use std::path::PathBuf;

pub fn run(event_id: i64, root: String, usb_no: String, db_path: String, simulated: bool) -> i32 {
    if event_id <= 0 || root.trim().is_empty() || db_path.trim().is_empty() {
        eprintln!("scan-worker: 参数不足");
        return 2;
    }
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("scan-worker: 运行时创建失败 {e}");
            return 2;
        }
    };
    rt.block_on(async move {
        let db = match crate::db::Db::open(PathBuf::from(&db_path)).await {
            Ok(db) => db,
            Err(e) => {
                eprintln!("scan-worker: 打开数据库失败 {e:#}");
                return 2;
            }
        };
        let req = crate::scan::ScanRequest {
            event_id,
            usb_no,
            root: PathBuf::from(&root),
            mode: "quick".to_string(),
            db_path: Some(PathBuf::from(&db_path)),
            simulated,
        };
        // 工作进程不推事件，进度由编排器写库，界面轮询读取
        let sink: crate::scan::ProgressSink = std::sync::Arc::new(|_p| {});
        match crate::scan::run(db.pool.clone(), req, sink).await {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("scan-worker: 扫描失败 {e:#}");
                // 兜底：无论编排器里哪一步失败，都把残留任务标为失败，
                // 保证界面不会永远停在"扫描中"
                let ts = crate::numbering::now_ts();
                match sqlx::query(
                    "UPDATE scan_jobs SET status='failed',
                            error=CASE WHEN error='' THEN ? ELSE error END, finished_at=?
                      WHERE insert_event_id=? AND status IN ('scanning','enumerating')",
                )
                .bind(format!("扫描失败：{e:#}"))
                .bind(&ts)
                .bind(event_id)
                .execute(&db.pool)
                .await
                {
                    Ok(r) => tracing::warn!("scan-worker: 已把 {} 个残留任务标记为失败", r.rows_affected()),
                    Err(err) => tracing::error!("scan-worker: 标记残留任务失败 {err:#}"),
                }
                3
            }
        }
    })
}
