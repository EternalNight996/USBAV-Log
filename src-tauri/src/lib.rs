mod commands;
pub mod cli_export;
pub mod db;
pub mod deepscan;
pub mod export;
pub mod audit;
pub mod auth;
pub mod device;
pub mod guard;
pub mod identity;
pub mod numbering;
pub mod ops;
pub mod quarantine;
pub mod scan;
pub mod scanproc;
pub mod scan_worker;
pub mod service;
pub mod probe;

use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

/// 统一的日志初始化（GUI 与命令行模式共用；重复调用安全）
pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "usbav_log_lib=info,warn".into()),
        )
        .try_init();
}
pub struct AppState {
    pub db: db::Db,
    pub active: device::ActiveMap,
    pub session: auth::Session,
    pub deep: deepscan::Shared,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "usbav_log_lib=info,warn".into()),
                )
                .init();

            // 数据库位置：环境变量 > 便携模式(data 目录) > %APPDATA%，见 db::resolve_db_path
            let db_path = db::resolve_db_path();
            let db = tauri::async_runtime::block_on(db::Db::open(db_path))
                .map_err(|e| format!("{e:#}"))?;

            // 启动对账：上次异常退出/直接断电时留下的「未拔出」会话，补一条 remove 证据
            let reconciled = tauri::async_runtime::block_on(device::reconcile_open_sessions(&db.pool));
            if reconciled > 0 {
                tracing::info!("启动对账：闭合 {reconciled} 个残留会话（reconcile_missing）");
            }

            // 异常退出检测：上一条审计不是 app.quit，说明上次是被强杀/断电
            {
                let pool = db.pool.clone();
                let _ = tauri::async_runtime::block_on(async move {
                    let last: Option<String> =
                        sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1")
                            .fetch_optional(&pool)
                            .await
                            .ok()
                            .flatten();
                    if let Some(last) = last {
                        if last != "app.quit" {
                            let _ = audit::write(
                                &pool,
                                "system",
                                "app.abnormal_exit",
                                "usbav-log",
                                &format!("上次最后动作: {last}，疑似被强制结束或断电"),
                            )
                            .await;
                        }
                    }
                });
            }

            // 注意：隔离区清理不再自动执行（业主规则：所有涉及文件的动作必须人工授权）。
            // 如需清理，请手动执行 `usbav-log.exe --quarantine-maintain`。

            let active = device::new_active_map();
            let session = auth::new_session();

            // 服务模式：服务已有心跳 → GUI 只做客户端，不再启动自己的监测线程
            let service_running = tauri::async_runtime::block_on(async {
                let beat: Option<String> =
                    sqlx::query_scalar("SELECT updated_at FROM policies WHERE key = 'runtime.heartbeat'")
                        .fetch_optional(&db.pool)
                        .await
                        .ok()
                        .flatten();
                beat.and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts.trim_matches('"')).ok())
                    .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < 15)
                    .unwrap_or(false)
            });
            if service_running {
                tracing::info!("检测到 USBAV-Log 服务在运行：GUI 以客户端模式启动（不重复监测）");
            }

            // 启动对账：上次异常退出时残留的"扫描中"任务一律标记失败，
            // 否则界面会永远停在进度条（扫描现在跑在子进程，重启后必然已不在）
            {
                let n = tauri::async_runtime::block_on(async {
                    sqlx::query(
                        "UPDATE scan_jobs SET status='failed',
                                error=COALESCE(NULLIF(error,''),'stale: 程序重启前的扫描未结束'),
                                finished_at=?
                          WHERE status IN ('scanning','enumerating')",
                    )
                    .bind(numbering::now_ts())
                    .execute(&db.pool)
                    .await
                    .map(|r| r.rows_affected())
                    .unwrap_or(0)
                });
                if n > 0 {
                    tracing::warn!("启动对账：清理残留扫描任务 {n} 个");
                }
            }

            // 首次启动建管理员账号（默认 PIN 123456，可用 USBAV_ADMIN_PIN 覆盖）
            let default_pin =
                std::env::var("USBAV_ADMIN_PIN").unwrap_or_else(|_| "123456".to_string());
            match tauri::async_runtime::block_on(auth::bootstrap_admin(&db.pool, &default_pin)) {
                Ok(true) => tracing::warn!("已创建默认管理员 admin（PIN 请在设置页尽快修改）"),
                Ok(false) => {}
                Err(e) => tracing::error!("初始化管理员失败: {e:#}"),
            }

            app.manage(AppState {
                db: db.clone(),
                active: active.clone(),
                session: session.clone(),
                deep: deepscan::new_shared(),
            });

            if !service_running {
                let handle = app.handle().clone();
                let pool = db.pool.clone();
                let db_path_for_watch = db.path.clone();
                tauri::async_runtime::spawn(async move {
                    device::run(Some(handle), pool, active.clone(), db_path_for_watch).await;
                });
            } else {
                // 服务可能中途被停掉：GUI 兜底接管监测，避免"拔了盘还显示在线"
                let handle = app.handle().clone();
                let pool = db.pool.clone();
                let active_fb = active.clone();
                let db_path_fb = db.path.clone();
                tauri::async_runtime::spawn(async move {
                    use std::sync::atomic::{AtomicBool, Ordering};
                    let started = std::sync::Arc::new(AtomicBool::new(false));
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                        if started.load(Ordering::Relaxed) {
                            continue;
                        }
                        let beat: Option<String> = sqlx::query_scalar(
                            "SELECT updated_at FROM policies WHERE key = 'runtime.heartbeat'",
                        )
                        .fetch_optional(&pool)
                        .await
                        .ok()
                        .flatten();
                        let fresh = beat
                            .and_then(|ts| {
                                chrono::DateTime::parse_from_rfc3339(ts.trim_matches('"')).ok()
                            })
                            .map(|t| {
                                (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds()
                                    < 30
                            })
                            .unwrap_or(false);
                        if !fresh {
                            tracing::warn!("服务心跳已消失：GUI 接管监测（防止在线列表不更新）");
                            started.store(true, Ordering::Relaxed);
                            device::run(
                                Some(handle.clone()),
                                pool.clone(),
                                active_fb.clone(),
                                db_path_fb.clone(),
                            )
                            .await;
                        }
                    }
                });
            }

            // 主窗口由 tauri.conf.json 的 app.windows 声明式创建（不再手工建窗，
            // 手工 WebviewWindowBuilder + data_directory 是 WebView2 空白/黑屏的已知诱因）。
            // WebView2 兼容参数在配置里：--disable-features=CalculateNativeWinOcclusion
            //   --disable-gpu --disable-gpu-compositing --disable-direct-composition
            let win = app
                .get_webview_window("main")
                .ok_or_else(|| "主窗口未创建".to_string())?;
            let _ = win.show();
            let _ = win.set_focus();

            // 关闭按钮不退出，隐藏到右下角托盘（真正退出走托盘菜单）
            let hide_handle = win.clone();
            win.on_window_event(move |event| {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = hide_handle.hide();
                    tracing::info!("窗口关闭 -> 最小化到托盘");
                }
            });
            // 托盘：左键唤出，右键菜单（打开主界面 / 退出）
            {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

                let open_item = MenuItem::with_id(app, "open", "打开主界面", true, None::<&str>)?;
                let quit_item = MenuItem::with_id(app, "quit", "退出 USBAV-Log", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&open_item, &quit_item])?;

                TrayIconBuilder::with_id("main-tray")
                    .icon(app.default_window_icon().unwrap().clone())
                    .tooltip("USBAV-Log · U盘安全归档与追溯")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "open" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                        "quit" => {
                            let app_handle = app.clone();
                            tauri::async_runtime::spawn(async move {
                                use tauri::Manager;
                                let state = app_handle.state::<AppState>();
                                let guard: bool = sqlx::query_scalar(
                                    "SELECT value FROM policies WHERE key = 'security.close_requires_admin'",
                                )
                                .fetch_optional(&state.db.pool)
                                .await
                                .ok()
                                .flatten()
                                .map(|v: String| !v.trim_matches('"').eq_ignore_ascii_case("false"))
                                .unwrap_or(true);
                                if guard {
                                    if let Some(w) = app_handle.get_webview_window("main") {
                                        let _ = w.show();
                                        let _ = w.unminimize();
                                        let _ = w.set_focus();
                                    }
                                    use tauri::Emitter;
                                    let _ = app_handle.emit("app:quit-requested", ());
                                } else {
                                    guard::mark_clean_exit();
                                    app_handle.exit(0);
                                }
                            });
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                    })
                    .build(app)?;
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_overview,
            commands::list_stations,
            commands::save_station,
            commands::delete_station,
            commands::set_station,
            commands::list_devices,
            commands::list_events,
            commands::list_active,
            commands::probe_volumes,
            commands::start_scan,
            commands::latest_scan,
            commands::last_scan,
            commands::export_events_xlsx,
            commands::export_evidence,
            commands::release_event,
            commands::add_exception,
            commands::rename_volume,
            commands::query_history,
            commands::list_audit,
            commands::login,
            commands::logout,
            commands::whoami,
            commands::list_users,
            commands::create_user,
            commands::reset_pin,
            commands::set_user_enabled,
            commands::request_delete,
            commands::list_approvals,
            commands::decide_approval,
            commands::list_deleted,
            commands::quarantine_threat,
            commands::list_quarantine,
            commands::restore_quarantine,
            commands::purge_quarantine,
            commands::defender_clean,
            commands::request_restore,
            commands::quarantine_info,
            commands::runtime_mode,
            commands::submit_command,
            commands::scan_live,
            commands::engine_status,
            commands::defender_deep_scan,
            commands::deep_scan_status,
            commands::deep_scan_stop,
            commands::cancel_scan,
            commands::import_hashlist,
            commands::clear_hashlist,
            commands::hashlist_count,
            commands::delete_threats,
            commands::force_repaint,
            commands::focus_main,
            commands::rename_all_volumes,
            commands::close_guard_enabled,
            commands::confirm_quit,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| {
            // 退出前把还开着的会话闭合，保证每次插入都有对应的拔出记录
            if let tauri::RunEvent::Exit = event {
                // 退出时确保扫描子进程一起结束，避免残留
                crate::scanproc::kill_all();
                let state = app_handle.state::<AppState>();
                let pool = state.db.pool.clone();
                let active = state.active.clone();
                let service_mode = tauri::async_runtime::block_on(async {
                    let beat: Option<String> =
                        sqlx::query_scalar("SELECT updated_at FROM policies WHERE key = 'runtime.heartbeat'")
                            .fetch_optional(&pool)
                            .await
                            .ok()
                            .flatten();
                    beat.and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts.trim_matches('"')).ok())
                        .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < 15)
                        .unwrap_or(false)
                });
                if service_mode {
                    tracing::info!("服务仍在运行：GUI 退出不闭合会话（由服务负责）");
                } else {
                    let closed = tauri::async_runtime::block_on(async move {
                        device::close_all_active(&pool, &active, "app_exit", "exit").await
                    });
                    tracing::info!("退出闭合会话 {closed} 个（app_exit）");
                }
            }
        });
}
