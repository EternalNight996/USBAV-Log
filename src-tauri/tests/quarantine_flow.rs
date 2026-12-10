//! 隔离闭环：扫描命中 → 隔离 → 原文件消失 → 可恢复

use std::sync::Arc;

use sqlx::Row;
use usbav_log_lib::{db, identity, numbering, quarantine, scan};

fn work_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-data")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn scan_then_quarantine_then_restore() {
    let dir = work_dir("qflow");
    let usb = dir.join("usb");
    std::fs::create_dir_all(&usb).unwrap();
    let evil = usb.join("invoice.pdf.exe");
    std::fs::write(&evil, b"fake payload").unwrap();
    std::fs::write(usb.join("readme.txt"), b"hello").unwrap();

    let db = db::Db::open(dir.join("q.db")).await.expect("open db");
    let info = identity::folder_drive_info(&usb);
    let session = numbering::open_session(&db.pool, "TST", &info)
        .await
        .expect("session");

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
    assert!(summary.threats.iter().any(|t| t.path.contains("invoice.pdf.exe")));

    let threat = summary
        .threats
        .iter()
        .find(|t| t.path.contains("invoice.pdf.exe"))
        .unwrap()
        .clone();

    // 隔离
    let vault = quarantine::quarantine_dir(&db.path);
    let (stored, hash, size, enc, nonce) =
        quarantine::quarantine_file(&vault, &evil, Some("")).expect("quarantine");
    assert!(!evil.exists(), "原文件应被移走");
    assert!(stored.exists());

    quarantine::insert_row(
        &db.pool,
        Some(threat.id),
        Some(session.event_id),
        &session.usb_no,
        &threat.path,
        &evil.to_string_lossy(),
        &stored.to_string_lossy(),
        &hash,
        size as i64,
        enc,
        &nonce,
        "tester",
    )
    .await
    .expect("insert row");
    sqlx::query("UPDATE threats SET action = 'quarantined' WHERE id = ?")
        .bind(threat.id)
        .execute(&db.pool)
        .await
        .unwrap();

    let action: String = sqlx::query_scalar("SELECT action FROM threats WHERE id = ?")
        .bind(threat.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(action, "quarantined");

    // 恢复
    quarantine::restore_file(&vault, &stored, &evil, &hash, enc, &nonce).expect("restore");
    assert!(evil.exists(), "恢复后原文件应回来");
    assert!(!stored.exists(), "恢复后隔离文件应删除");

    // 库里留档
    let row = sqlx::query("SELECT usb_no, sha256, size FROM quarantine LIMIT 1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("sha256"), hash);
    assert_eq!(row.get::<i64, _>("size"), b"fake payload".len() as i64);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
