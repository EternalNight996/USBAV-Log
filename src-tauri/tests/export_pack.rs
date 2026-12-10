//! M2 导出验收：Excel 三表 + 证据包（zip/meta/report/manifest）

use std::io::Read;
use std::sync::Arc;

use usbav_log_lib::{db, device, export, identity, numbering, scan};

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

fn zip_names(path: &std::path::Path) -> Vec<String> {
    let f = std::fs::File::open(path).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut out = Vec::new();
    for i in 0..z.len() {
        let entry = z.by_index(i).unwrap();
        out.push(entry.name().unwrap().to_string());
    }
    out
}

fn zip_text(path: &std::path::Path, name: &str) -> String {
    let f = std::fs::File::open(path).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut s = String::new();
    z.by_name(name).unwrap().read_to_string(&mut s).unwrap();
    s
}

#[tokio::test]
async fn export_excel_and_evidence_package() {
    let dir = work_dir("export");
    let usb = dir.join("usb");
    write(&usb.join("autorun.inf"), "[autorun]\nopen=setup.exe\n");
    write(&usb.join("发票.pdf.exe"), "spoofed executable name");
    write(&usb.join("readme.txt"), "clean");

    let db = db::Db::open(dir.join("exp.db")).await.expect("open db");
    let info = identity::folder_drive_info(&usb);
    let session = numbering::open_session(&db.pool, "MOD", &info)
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
    assert_eq!(summary.verdict, "threat");

    // 模拟监听器写入 insert 事件（真实运行时由 device::tick 完成）
    device::record_usb_event(
        &db.pool,
        Some(session.event_id),
        Some(session.device_id),
        "insert",
        "Z:",
        &numbering::now_ts(),
        "device_arrived",
        "watcher",
        "",
    )
    .await;

    // 模拟程序退出闭合 → 必须有 remove 事件 + unmount_reason=app_exit
    let active = device::new_active_map();
    active
        .lock()
        .unwrap()
        .insert("Z:".to_string(), session.event_id);
    let closed = device::close_all_active(&db.pool, &active, "app_exit", "exit").await;
    assert_eq!(closed, 1);

    let (unmounted, reason): (Option<String>, String) = {
        let row = sqlx::query("SELECT unmounted_at, unmount_reason FROM insert_events WHERE id = ?")
            .bind(session.event_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        use sqlx::Row;
        (row.get("unmounted_at"), row.get("unmount_reason"))
    };
    assert!(unmounted.is_some(), "退出后必须有拔出时间");
    assert_eq!(reason, "app_exit");

    let exports = dir.join("exports");

    // ---- Excel ----
    let xlsx = exports.join("report.xlsx");
    let out = export::export_events_xlsx(&db.pool, &xlsx, 100)
        .await
        .expect("export xlsx");
    assert!(out.rows >= 1);
    assert!(xlsx.exists());
    assert!(
        std::fs::metadata(&xlsx).unwrap().len() > 4_000,
        "xlsx 太小，可能没写入内容"
    );
    let names = zip_names(&xlsx);
    assert!(names.iter().any(|n| n == "xl/workbook.xml"), "{names:?}");
    let wb = zip_text(&xlsx, "xl/workbook.xml");
    assert!(wb.contains("接入明细"), "缺少接入明细表");
    assert!(wb.contains("威胁清单"), "缺少威胁清单表");
    assert!(wb.contains("工站汇总"), "缺少工站汇总表");
    assert!(wb.contains("拔插记录"), "缺少拔插记录表");

    // ---- 证据包 ----
    let ev = export::export_evidence(&db.pool, &exports, session.event_id)
        .await
        .expect("export evidence");
    let ev_path = std::path::PathBuf::from(&ev.path);
    assert!(ev_path.exists());
    assert_eq!(ev.sha256.len(), 64, "zip 摘要应为 sha256 hex");
    assert!(ev.bytes > 4_000);

    let names = zip_names(&ev_path);
    for expect in ["meta.json", "detail.xlsx", "report.html", "manifest.sha256"] {
        assert!(
            names.iter().any(|n| n == expect),
            "证据包缺少 {expect}: {names:?}"
        );
    }

    let report = zip_text(&ev_path, "report.html");
    assert!(report.contains("autorun") || report.contains("双扩展名"), "报告里应有威胁");
    assert!(report.contains("梦神"), "报告页脚应含署名");
    assert!(report.contains("拔插记录"), "报告应含拔插记录段");

    let meta: serde_json::Value =
        serde_json::from_str(&zip_text(&ev_path, "meta.json")).expect("meta.json 应可解析");
    assert_eq!(meta["schema"], "usbav-log/evidence/v1");
    assert_eq!(meta["device"]["usb_no"], session.usb_no);
    assert!(meta["threats"].as_array().unwrap().len() >= 2);
    let events = meta["events"].as_array().expect("meta 应有 events");
    assert!(events.len() >= 2, "插入与拔出都应留痕: {events:?}");
    assert!(events
        .iter()
        .any(|e| e["type"] == "insert" && e["reason"] == "device_arrived"));
    assert!(events
        .iter()
        .any(|e| e["type"] == "remove" && e["reason"] == "app_exit"));

    let manifest = zip_text(&ev_path, "manifest.sha256");
    assert!(manifest.contains("detail.xlsx"));
    assert!(manifest.contains("meta.json"));

    // 落库
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_packages")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    let stored: String = sqlx::query_scalar("SELECT zip_sha256 FROM evidence_packages")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, ev.sha256);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
