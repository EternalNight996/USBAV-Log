//! 扫描编排集成测试：目录即「U 盘」，验证枚举 → 启发式引擎 → 落库 → 结论

use std::sync::Arc;

use sqlx::Row;
use usbav_log_lib::{db, identity, numbering, scan};

fn temp_data_dir(tag: &str) -> std::path::PathBuf {
    let mut dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.push("target");
    dir.push("test-data");
    dir.push(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

#[tokio::test]
async fn heuristic_scan_detects_and_persists() {
    let dir = temp_data_dir("scan");
    // 「U 盘」单独一个子目录：数据库不能放进去，否则会被一起枚举
    let usb = dir.join("usb");
    write(&usb.join("autorun.inf"), "[autorun]\nopen=setup.exe\n");
    write(&usb.join("发票.pdf.exe"), "not a real exe, but name is spoofed");
    write(&usb.join("readme.txt"), "clean file");
    write(&usb.join("资料").join("report.pdf"), "clean pdf");

    let db = db::Db::open(dir.join("scan.db")).await.expect("open db");

    let info = identity::folder_drive_info(&usb);
    assert!(info.root.starts_with("F:") || !info.root.starts_with(r"\\?\"), "root 不应带 \\\\?\\ 前缀: {}", info.root);

    let session = numbering::open_session(&db.pool, "TST", &info)
        .await
        .expect("open session");
    assert!(session.usb_no.starts_with("USBAV-TST-"));

    let sink: scan::ProgressSink = Arc::new(|_p: scan::ScanProgress| {});
    let summary = scan::run(
        db.pool.clone(),
        scan::ScanRequest {
            event_id: session.event_id,
            usb_no: session.usb_no.clone(),
            root: std::path::PathBuf::from(&info.root),
            mode: "quick".to_string(),
            db_path: Some(db.path.clone()),
            simulated: false,
        },
        sink,
    )
    .await
    .expect("scan");

    assert_eq!(summary.total_files, 4, "应枚举到 4 个文件");
    assert_eq!(summary.verdict, "threat");
    let names: Vec<String> = summary.threats.iter().map(|t| t.name.clone()).collect();
    assert!(names.iter().any(|n| n.contains("autorun")), "{names:?}");
    assert!(names.iter().any(|n| n.contains("双扩展名")), "{names:?}");
    assert_eq!(summary.threats.len(), 2, "{names:?}");

    // 落库校验
    let verdict: String = sqlx::query_scalar("SELECT verdict FROM insert_events WHERE id = ?")
        .bind(session.event_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(verdict, "threat");

    let job = sqlx::query(
        "SELECT status, files_total, threats, engine FROM scan_jobs WHERE insert_event_id = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(session.event_id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(job.get::<String, _>("status"), "done");
    assert_eq!(job.get::<i64, _>("files_total"), 4);
    assert_eq!(job.get::<i64, _>("threats"), 2);
    assert!(job.get::<String, _>("engine").contains("heuristic"));

    let threat_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threats")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(threat_rows, 2);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn clean_drive_is_clean() {
    let dir = temp_data_dir("clean");
    let usb = dir.join("usb");
    write(&usb.join("readme.txt"), "hello");
    write(&usb.join("资料").join("a.pdf"), "pdf");

    let db = db::Db::open(dir.join("clean.db")).await.expect("open db");
    let info = identity::folder_drive_info(&usb);
    let session = numbering::open_session(&db.pool, "TST", &info)
        .await
        .unwrap();

    let sink: scan::ProgressSink = Arc::new(|_p: scan::ScanProgress| {});
    let summary = scan::run(
        db.pool.clone(),
        scan::ScanRequest {
            event_id: session.event_id,
            usb_no: session.usb_no.clone(),
            root: std::path::PathBuf::from(&info.root),
            mode: "quick".to_string(),
            db_path: Some(db.path.clone()),
            simulated: false,
        },
        sink,
    )
    .await
    .unwrap();

    assert_eq!(summary.verdict, "clean");
    assert!(summary.threats.is_empty());

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
