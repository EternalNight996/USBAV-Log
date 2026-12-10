//! 编号发放与接入流水落库
//!
//! 编号规则：`USBAV-<STATION>-<YYYYMMDD>-<NNNN>`
//! - STATION：工站英文缩写（stations.code）
//! - YYYYMMDD：该 U 盘首次发现日期（本地时区）
//! - NNNN：该工站当日流水号，事务内 UPSERT 递增

use anyhow::{Context, Result};
use chrono::{Local, SecondsFormat, Utc};
use sqlx::{Row, SqlitePool};

use crate::identity::DriveInfo;

pub fn now_ts() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub struct Session {
    #[allow(dead_code)] // M1 起用于关联扫描任务
    pub device_id: i64,
    pub usb_no: String,
    pub event_no: String,
    pub event_id: i64,
    pub visit_seq: i64,
    pub station_code: String,
    pub is_new_device: bool,
}

pub async fn open_session(
    pool: &SqlitePool,
    station_code: &str,
    info: &DriveInfo,
) -> Result<Session> {
    let ts = now_ts();
    let day = Local::now().format("%Y%m%d").to_string();

    let existing = sqlx::query("SELECT id, usb_no FROM devices WHERE fingerprint = ? LIMIT 1")
        .bind(&info.fingerprint)
        .fetch_optional(pool)
        .await
        .context("按指纹查询设备失败")?;

    let (device_id, usb_no, is_new_device) = match existing {
        Some(row) => {
            let device_id: i64 = row.try_get("id")?;
            let usb_no: String = row.try_get("usb_no")?;
            sqlx::query(
                "UPDATE devices
                    SET last_seen_at = ?, visit_count = visit_count + 1,
                        vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END,
                        model  = CASE WHEN model  = '' THEN ? ELSE model  END,
                        disk_serial = CASE WHEN disk_serial = '' THEN ? ELSE disk_serial END
                  WHERE id = ?",
            )
            .bind(&ts)
            .bind(&info.vendor)
            .bind(&info.product)
            .bind(&info.disk_serial)
            .bind(device_id)
            .execute(pool)
            .await?;
            (device_id, usb_no, false)
        }
        None => {
            // 编号发放与建档必须同事务：流水号自增 + 设备行插入
            let mut tx = pool.begin().await?;
            let seq: i64 = sqlx::query_scalar(
                "INSERT INTO usb_no_seq(station_code, day, last_n) VALUES(?, ?, 1)
                 ON CONFLICT(station_code, day) DO UPDATE SET last_n = last_n + 1
                 RETURNING last_n",
            )
            .bind(station_code)
            .bind(&day)
            .fetch_one(&mut *tx)
            .await
            .context("分配当日流水号失败")?;

            let usb_no = format!("USBAV-{}-{}-{:04}", station_code, day, seq);

            let device_id: i64 = sqlx::query_scalar(
                "INSERT INTO devices(fingerprint, usb_no, station_code, vendor, model, disk_serial,
                                     capacity_bytes, first_seen_at, last_seen_at, visit_count, simulated)
                 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                 RETURNING id",
            )
            .bind(&info.fingerprint)
            .bind(&usb_no)
            .bind(station_code)
            .bind(&info.vendor)
            .bind(&info.product)
            .bind(&info.disk_serial)
            .bind(info.total_bytes as i64)
            .bind(&ts)
            .bind(&ts)
            .bind(info.simulated as i64)
            .fetch_one(&mut *tx)
            .await
            .context("创建设备档案失败")?;

            tx.commit().await?;
            (device_id, usb_no, true)
        }
    };

    let visit_seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(visit_seq), 0) + 1 FROM insert_events WHERE device_id = ?",
    )
    .bind(device_id)
    .fetch_one(pool)
    .await?;
    let event_no = format!("{}-V{:02}", usb_no, visit_seq);

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_default();
    let win_account = std::env::var("USERNAME").unwrap_or_default();

    let event_id: i64 = sqlx::query_scalar(
        "INSERT INTO insert_events(device_id, event_no, visit_seq, station_code, drive_letter,
                                   volume_label, volume_serial, fs_type, read_only, mounted_at,
                                   hostname, win_account, verdict, root_path)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
         RETURNING id",
    )
    .bind(device_id)
    .bind(&event_no)
    .bind(visit_seq)
    .bind(station_code)
    .bind(&info.drive)
    .bind(&info.volume_label)
    .bind(&info.volume_serial)
    .bind(&info.fs_type)
    .bind(info.read_only as i64)
    .bind(&ts)
    .bind(&hostname)
    .bind(&win_account)
    .bind(&info.root)
    .fetch_one(pool)
    .await
    .context("写入接入流水失败")?;

    Ok(Session {
        device_id,
        usb_no,
        event_no,
        event_id,
        visit_seq,
        station_code: station_code.to_string(),
        is_new_device,
    })
}
