//! 无界面自检模式（`usbav-log.exe --probe`）
//!
//! 用途：
//! 1) 工厂现场排查：不启动 GUI 也能确认「能不能识别到 U 盘、能不能发号、库能不能写」
//! 2) CI / 沙箱环境验证：桌面渲染不可用时，仍可验证设备识别与编号链路
//!
//! 输出为逐行文本，便于脚本断言。

use crate::{db, identity, numbering};

async fn run_async() -> anyhow::Result<()> {
    let path = db::resolve_db_path();
    println!("db_path = {}", path.display());

    let db = db::Db::open(path).await?;
    println!("db_ready = true");

    let volumes = identity::list_all();
    println!("volumes = {}", volumes.len());
    for v in &volumes {
        println!(
            "  vol {} type={} removable={} label={:?} fs={} total={} usb={} serial={:?} vendor={:?} product={:?} fp={}",
            v.drive,
            identity::drive_type_name(v.drive_type),
            v.drive_type == identity::DRIVE_REMOVABLE,
            v.volume_label,
            v.fs_type,
            v.total_bytes,
            v.is_usb,
            v.disk_serial,
            v.vendor,
            v.product,
            v.fingerprint
        );
    }

    let removable = identity::list_removable();
    println!("removable = {}", removable.len());
    let candidates = identity::list_candidates();
    println!("candidates = {}", candidates.len());
    if candidates.is_empty() {
        println!("result = no_candidate_drive");
        return Ok(());
    }

    // 工站：与 GUI 相同的设置项
    let station: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
            .fetch_optional(&db.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "GEN".to_string());
    println!("station = {station}");

    for d in &candidates {
        match numbering::open_session(&db.pool, &station, d).await {
            Ok(s) => println!(
                "  usb {} -> usb_no={} event_no={} visit={} new_device={}",
                d.drive, s.usb_no, s.event_no, s.visit_seq, s.is_new_device
            ),
            Err(e) => println!("  usb {} -> ERROR {e:#}", d.drive),
        }
    }

    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&db.pool)
        .await?;
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM insert_events")
        .fetch_one(&db.pool)
        .await?;
    println!("totals devices={devices} events={events}");
    println!("result = ok");
    Ok(())
}

pub fn run_probe() {
    crate::init_tracing();
    let pause = ensure_console();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    match rt.block_on(run_async()) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("probe failed: {e:#}");
            if pause {
                wait_enter();
            }
            std::process::exit(2);
        }
    }

    // 双击启动（自建控制台）时停住，便于看结果；从终端/脚本调用时不阻塞
    if pause {
        wait_enter();
    }
}

fn wait_enter() {
    println!("\n按回车键退出...");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// release 构建是 windows 子系统，没有控制台；`--probe` 需要把输出接回来。
/// 返回 true 表示应暂停等待回车（双击场景：自己新建了控制台且 stdin 是控制台）。
#[cfg(windows)]
fn ensure_console() -> bool {
    use std::ffi::c_void;

    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn AllocConsole() -> i32;
        fn SetConsoleOutputCP(code_page_id: u32) -> i32;
        fn SetConsoleCP(code_page_id: u32) -> i32;
        fn GetStdHandle(std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const CP_UTF8: u32 = 65001;

    let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0;
    if !attached {
        unsafe { AllocConsole() };
    }
    // 控制台默认是 OEM 代码页（中文系统 936），中文会乱码
    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    }
    if attached {
        return false;
    }

    // 新建的控制台里，只有 stdin 真是控制台时才等回车（重定向/无 stdin 直接退出）
    let mut mode: u32 = 0;
    let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    (unsafe { GetConsoleMode(stdin, &mut mode) }) != 0
}

#[cfg(not(windows))]
fn ensure_console() -> bool {
    false
}
/// 无界面拔插监听（`usbav-log.exe --watch <秒>`）
///
/// 用途：**真实 U 盘硬件验收**。插上/拔下真盘，命令行就能看到并落库的 insert/remove 事件，
/// 不需要打开图形界面，适合在产线机器上直接跑。
pub fn run_watch(seconds: u64) {
    crate::init_tracing();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    if let Err(e) = rt.block_on(async move {
        let db = crate::db::Db::open(crate::db::resolve_db_path()).await?;
        let reconciled = crate::device::reconcile_open_sessions(&db.pool).await;
        if reconciled > 0 {
            println!("[reconcile] 闭合 {reconciled} 个上次残留的会话");
        }

        let station: String =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'station.code'")
                .fetch_optional(&db.pool)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "GEN".to_string());
        println!("db_path = {}", db.path.display());
        println!("station = {station}");
        println!("正在监听 U 盘拔插，{seconds} 秒后自动结束（Ctrl+C 也可退出）…");

        let active = crate::device::new_active_map();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
        let mut first = true;
        while std::time::Instant::now() < deadline {
            let present = crate::identity::list_candidates();
            let present_set: std::collections::HashSet<String> =
                present.iter().map(|d| d.drive.clone()).collect();

            // 拔出
            let gone: Vec<String> = {
                let map = active.lock().unwrap();
                map.keys()
                    .filter(|k| !present_set.contains(*k))
                    .cloned()
                    .collect()
            };
            for drive in gone {
                let event_id = active.lock().unwrap().remove(&drive);
                if let Some(id) = event_id {
                    let ts = crate::numbering::now_ts();
                    let _ = sqlx::query(
                        "UPDATE insert_events SET unmounted_at = ?, unmount_reason = 'device_removed' WHERE id = ?",
                    )
                    .bind(&ts)
                    .bind(id)
                    .execute(&db.pool)
                    .await;
                    crate::device::record_usb_event(
                        &db.pool, Some(id), None, "remove", &drive, &ts, "device_removed", "cli", "",
                    )
                    .await;
                    println!("[remove] {} {}  (event_id={id}, reason=device_removed)", local_now(), drive);
                }
            }

            // 插入
            let already: std::collections::HashSet<String> =
                active.lock().unwrap().keys().cloned().collect();
            for info in present {
                if already.contains(&info.drive) {
                    continue;
                }
                match crate::numbering::open_session(&db.pool, &station, &info).await {
                    Ok(s) => {
                        active.lock().unwrap().insert(info.drive.clone(), s.event_id);
                        let (reason, source) = if first {
                            ("startup_present", "cli")
                        } else {
                            ("device_arrived", "cli")
                        };
                        crate::device::record_usb_event(
                            &db.pool,
                            Some(s.event_id),
                            Some(s.device_id),
                            "insert",
                            &info.drive,
                            &crate::numbering::now_ts(),
                            reason,
                            source,
                            "",
                        )
                        .await;
                        println!(
                            "[insert] {} {}  -> {} ({}){}",
                            local_now(),
                            info.drive,
                            s.usb_no,
                            s.event_no,
                            if s.is_new_device { "  新设备" } else { "" }
                        );
                    }
                    Err(e) => println!("[error ] {} 建档失败: {e:#}", info.drive),
                }
            }
            first = false;
            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        }

        let closed = crate::device::close_all_active(&db.pool, &active, "watch_end", "cli").await;
        if closed > 0 {
            println!("[exit] 监听结束，闭合 {closed} 个仍插着的会话（watch_end）");
        }
        println!("result = ok");
        Ok::<(), anyhow::Error>(())
    }) {
        eprintln!("watch failed: {e:#}");
        std::process::exit(2);
    }
}

fn local_now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}
