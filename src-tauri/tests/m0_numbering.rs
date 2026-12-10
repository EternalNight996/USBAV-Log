//! M0 核心验收：编号发放与接入流水
//!
//! 覆盖：
//! 1) 首次接入 → 建档 + 按工站发号（USBAV-<STATION>-<YYYYMMDD>-0001）
//! 2) 同盘再次接入 → 编号不变、visit_seq 递增、visit_count 增加
//! 3) 同工站另一支盘 → 同日前缀 + 0002（不撞号）
//! 4) 换到另一工站 → 该工站当日独立从 0001 起
//! 5) 拔出回填 unmounted_at

use chrono::Local;
use sqlx::Row;
use usbav_log_lib::db::Db;
use usbav_log_lib::identity::DriveInfo;
use usbav_log_lib::numbering;

fn fake_drive(letter: &str, serial: &str, vendor: &str, model: &str, capacity: u64) -> DriveInfo {
    let fingerprint = usbav_log_lib::identity::make_fingerprint(
        serial, vendor, model, capacity, "11223344",
    );
    DriveInfo {
        drive: format!("{}:", letter),
        drive_type: 2,
        root: format!("{}:\\", letter),
        volume_label: "TEST".to_string(),
        volume_serial: "11223344".to_string(),
        fs_type: "exFAT".to_string(),
        read_only: false,
        total_bytes: capacity,
        free_bytes: capacity / 2,
        vendor: vendor.to_string(),
        product: model.to_string(),
        revision: "1.00".to_string(),
        disk_serial: serial.to_string(),
        bus_type: 0x07,
        is_usb: true,
        fingerprint,
        simulated: false,
    }
}

async fn temp_db(tag: &str) -> Db {
    // 放在工作区内：会话沙箱只允许工作区写入，%TEMP% 会被拒绝
    let mut dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.push("target");
    dir.push("test-data");
    std::fs::create_dir_all(&dir).expect("create test dir");
    let path = dir.join(format!(
        "usbav-test-{}-{}-{}.db",
        tag,
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let _ = std::fs::remove_file(&path);
    Db::open(path).await.expect("open temp db")
}

#[tokio::test]
async fn numbering_and_sessions() {
    let db = temp_db("m0").await;
    let pool = &db.pool;
    let today = Local::now().format("%Y%m%d").to_string();

    let drive_a = fake_drive("E", "AA0000000001", "Kingston", "DataTraveler", 32_000_000_000);
    let drive_b = fake_drive("F", "BB0000000002", "SanDisk", "Cruzer", 16_000_000_000);

    // 1) 首次接入
    let s1 = numbering::open_session(pool, "MOD", &drive_a)
        .await
        .expect("first insert");
    assert_eq!(s1.usb_no, format!("USBAV-MOD-{}-0001", today));
    assert_eq!(s1.event_no, format!("{}-V01", s1.usb_no));
    assert!(s1.is_new_device);
    assert_eq!(s1.visit_seq, 1);

    // 2) 同盘再次接入：编号不变、次数递增
    let s2 = numbering::open_session(pool, "MOD", &drive_a)
        .await
        .expect("second insert");
    assert_eq!(s2.usb_no, s1.usb_no, "同一支盘必须复用编号");
    assert!(!s2.is_new_device);
    assert_eq!(s2.visit_seq, 2);
    assert_eq!(s2.event_no, format!("{}-V02", s1.usb_no));

    // 3) 同工站另一支盘：同一日期前缀，流水 +1
    let s3 = numbering::open_session(pool, "MOD", &drive_b)
        .await
        .expect("other device");
    assert_eq!(s3.usb_no, format!("USBAV-MOD-{}-0002", today));
    assert_ne!(s3.usb_no, s1.usb_no);

    // 4) 换工站：已有编号不变（编号归属首次发现工站）
    let s4 = numbering::open_session(pool, "ICS", &drive_b)
        .await
        .expect("cross station");
    assert_eq!(
        s4.usb_no, s3.usb_no,
        "已建档设备换工站不得改编号，只记录本次接入工站"
    );
    assert_eq!(s4.station_code, "ICS", "流水要记录真实接入工站");

    // 4b) 另一支新盘首次出现在 ICS → 该工站当日独立从 0001 起
    let drive_c = fake_drive("G", "CC0000000003", "Samsung", "BAR Plus", 64_000_000_000);
    let drive_d = fake_drive("H", "DD0000000004", "Lexar", "JumpDrive", 8_000_000_000);
    let s5 = numbering::open_session(pool, "ICS", &drive_c)
        .await
        .expect("ics first");
    assert_eq!(s5.usb_no, format!("USBAV-ICS-{}-0001", today));
    let s6 = numbering::open_session(pool, "ICS", &drive_d)
        .await
        .expect("ics second");
    assert_eq!(s6.usb_no, format!("USBAV-ICS-{}-0002", today), "工站流水独立计数");

    // 5) 拔出回填
    let ts = numbering::now_ts();
    sqlx::query("UPDATE insert_events SET unmounted_at = ? WHERE id = ?")
        .bind(&ts)
        .bind(s2.event_id)
        .execute(pool)
        .await
        .expect("close session");
    let unmounted: Option<String> =
        sqlx::query_scalar("SELECT unmounted_at FROM insert_events WHERE id = ?")
            .bind(s2.event_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(unmounted.is_some());

    // 统计校验
    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(pool)
        .await
        .unwrap();
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM insert_events")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(devices, 4);
    assert_eq!(events, 6);

    let visit_count: i64 = sqlx::query_scalar("SELECT visit_count FROM devices WHERE usb_no = ?")
        .bind(&s1.usb_no)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(visit_count, 2);

    // 视图中应包含工站中文名
    let row = sqlx::query("SELECT station_name, issue_station FROM v_device_history WHERE event_no = ?")
        .bind(&s3.event_no)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("station_name"), "模块");
    assert_eq!(row.get::<String, _>("issue_station"), "MOD");

    let db_path = db.path.clone();
    drop(db);
    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn fingerprint_is_stable_and_distinct() {
    let a1 = usbav_log_lib::identity::make_fingerprint("SN-A", "V", "P", 1000, "01");
    let a2 = usbav_log_lib::identity::make_fingerprint(" sn-a ", "v", "p", 1000, "02");
    let b = usbav_log_lib::identity::make_fingerprint("SN-B", "V", "P", 1000, "01");
    assert_eq!(a1, a2, "大小写/空格/卷序列号不应影响指纹");
    assert_ne!(a1, b);
    assert_eq!(a1.len(), 16);
}
