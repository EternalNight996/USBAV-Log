//! 例外白名单：同名文件命中后不再告警，且计入 suppressed

use std::sync::Arc;

use sqlx::Row;
use usbav_log_lib::{db, identity, numbering, scan};

fn work_dir(tag: &str) -> std::path::PathBuf {
    let mut dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.push("target");
    dir.push("test-data");
    dir.push(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &std::path::Path, content: &str) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

async fn scan_once(db: &db::Db, event_id: i64, usb_no: &str, root: &str) -> scan::ScanSummary {
    let sink: scan::ProgressSink = Arc::new(|_p: scan::ScanProgress| {});
    scan::run(
        db.pool.clone(),
        scan::ScanRequest {
            event_id,
            usb_no: usb_no.to_string(),
            root: std::path::PathBuf::from(root),
            mode: "quick".to_string(),
            db_path: Some(db.path.clone()),
            simulated: false,
        },
        sink,
    )
    .await
    .expect("scan")
}

#[tokio::test]
async fn exception_suppresses_known_hits() {
    let dir = work_dir("exception");
    let usb = dir.join("usb");
    write(&usb.join("autorun.inf"), "[autorun]\nopen=setup.exe\n");
    write(&usb.join("invoice.pdf.exe"), "spoofed");

    let db = db::Db::open(dir.join("ex.db")).await.expect("open db");
    let info = identity::folder_drive_info(&usb);
    let session = numbering::open_session(&db.pool, "TST", &info)
        .await
        .expect("session");

    let first = scan_once(&db, session.event_id, &session.usb_no, &info.root).await;
    assert_eq!(first.threats.len(), 2, "首次应命中 2 项");
    assert_eq!(first.suppressed, 0);

    // 人工加入「按文件名」例外
    sqlx::query(
        "INSERT INTO exceptions(kind, value, note, created_by, created_at)
         VALUES('name', 'autorun.inf', '测试例外', 'tester', ?)",
    )
    .bind(usbav_log_lib::numbering::now_ts())
    .execute(&db.pool)
    .await
    .unwrap();

    let second = scan_once(&db, session.event_id, &session.usb_no, &info.root).await;
    let names: Vec<String> = second.threats.iter().map(|t| t.name.clone()).collect();
    assert_eq!(second.suppressed, 1, "应忽略 1 项: {names:?}");
    assert_eq!(second.threats.len(), 1, "应剩 1 项: {names:?}");
    assert!(
        !names.iter().any(|n| n.contains("autorun")),
        "被例外的项不应再出现: {names:?}"
    );

    // 关掉例外开关后应恢复
    sqlx::query("UPDATE policies SET value='false' WHERE key='scan.exceptions_enabled'")
        .execute(&db.pool)
        .await
        .unwrap();
    let third = scan_once(&db, session.event_id, &session.usb_no, &info.root).await;
    assert_eq!(third.suppressed, 0);
    assert_eq!(third.threats.len(), 2);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
