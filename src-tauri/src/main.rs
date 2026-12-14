// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 稳定性优先：部分 Windows/WebView2 组合（远程桌面、虚拟机、老显卡）在 GPU 合成下
    // 会出现"首帧正常、随后整窗黑屏"，且插拔 U 盘等 DOM 变化会触发。
    // 这里默认走软件合成；如需恢复 GPU，设置 USBAV_WEBVIEW_ARGS=default 或自定义参数。
    #[cfg(windows)]
    {
        let custom = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_ok();
        let disable = std::env::var("USBAV_WEBVIEW_ARGS")
            .map(|v| v != "default")
            .unwrap_or(true);
        if !custom && disable {
            unsafe {
                std::env::set_var(
                    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                    "--disable-gpu --disable-gpu-compositing --disable-features=CalculateNativeWinOcclusion --disable-direct-composition",
                );
            }
        }
    }
    let args: Vec<String> = std::env::args().collect();

    // 无界面自检：设备识别 + 编号发放 + 落库
    if args.iter().any(|a| a == "--probe") {
        usbav_log_lib::probe::run_probe();
        return;
    }

    // 启动期崩溃给用户弹窗，而不是静默消失/黑屏
    std::panic::set_hook(Box::new(|info| {
        let msg = format!(
            "USBAV-Log 启动失败：\\n{info}\\n\\n常见原因：\\n1) 已有一个实例在运行（请先退出旧窗口）\\n2) WebView2 数据目录被占用\\n3) WebView2 运行时缺失或损坏\\n\\n可尝试：重启电脑后只启动一个实例；或运行 修复-WebView2.bat"
        );
        eprintln!("{msg}");
        show_error_box(&msg);
    }));

    // 单实例：GUI 已开着一个就不再开第二个（服务/CLI 模式不受影响）
    let is_cli = args.iter().any(|a| {
        a.starts_with("--")
            || a == "--service"
    });
    if !is_cli && !single_instance_guard() {
        println!("USBAV-Log 已在运行，已切换到现有窗口。");
        return;
    }

    // Windows 服务模式（SCM 启动）
    if args.iter().any(|a| a == "--service") {
        unsafe { std::env::set_var("USBAV_SERVICE", "1") };
        if let Err(e) = usbav_log_lib::service::run_scm() {
            eprintln!("service failed: {e:#}");
            std::process::exit(2);
        }
        return;
    }

    // 前台跑服务后端（调试/受限环境）
    if args.iter().any(|a| a == "--service-console") {
        unsafe { std::env::set_var("USBAV_SERVICE", "1") };
        usbav_log_lib::init_tracing();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Err(e) = usbav_log_lib::service::run_backend(
            usbav_log_lib::db::resolve_db_path(),
            stop,
        ) {
            eprintln!("service-console failed: {e:#}");
            std::process::exit(2);
        }
        return;
    }

    // 服务 DACL 加固
    if args.iter().any(|a| a == "--harden-service") {
        match usbav_log_lib::service::harden_service() {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("harden-service failed: {e:#}"),
        }
        return;
    }

    // 注册/卸载 Windows 服务
    if args.iter().any(|a| a == "--install-service") {
        let exe = std::env::current_exe().unwrap_or_default();
        match usbav_log_lib::service::install_service(&exe) {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("install-service failed: {e:#}"),
        }
        return;
    }
    if args.iter().any(|a| a == "--remove-service") {
        match usbav_log_lib::service::remove_service() {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("remove-service failed: {e:#}"),
        }
        return;
    }

    // 看护进程：usbav-log.exe --watchdog [主程序路径]
    if let Some(pos) = args.iter().position(|a| a == "--watchdog") {
        let exe = args
            .get(pos + 1)
            .cloned()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::current_exe().unwrap_or_default());
        usbav_log_lib::guard::run_watchdog(exe);
        return;
    }

    // 注册/卸载看护计划任务
    if args.iter().any(|a| a == "--install-guardian") {
        let exe = std::env::current_exe().unwrap_or_default();
        match usbav_log_lib::guard::install_guardian(&exe) {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("install-guardian failed: {e}"),
        }
        return;
    }
    if args.iter().any(|a| a == "--remove-guardian") {
        match usbav_log_lib::guard::remove_guardian() {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("remove-guardian failed: {e}"),
        }
        return;
    }

    // 关闭/恢复任务管理器：usbav-log.exe --kiosk-lock on|off
    if let Some(pos) = args.iter().position(|a| a == "--kiosk-lock") {
        let on = args
            .get(pos + 1)
            .map(|v| v.eq_ignore_ascii_case("on"))
            .unwrap_or(true);
        match usbav_log_lib::guard::set_task_manager_disabled(on) {
            Ok(msg) => println!("{msg}"),
            Err(e) => eprintln!("kiosk-lock failed: {e}"),
        }
        return;
    }

    // 隔离区维护（保留期/配额）：usbav-log.exe --quarantine-maintain
    if args.iter().any(|a| a == "--quarantine-maintain") {
        usbav_log_lib::cli_export::run_quarantine_maintain();
        return;
    }

    // 交给 Defender 处置：usbav-log.exe --defender-clean <盘符/目录>
    if let Some(pos) = args.iter().position(|a| a == "--defender-clean") {
        let root = args.get(pos + 1).cloned().unwrap_or_default();
        usbav_log_lib::cli_export::run_defender_clean(root);
        return;
    }

    // 历史查询：usbav-log.exe --query [关键词]
    if let Some(pos) = args.iter().position(|a| a == "--query") {
        let kw = args.get(pos + 1).cloned().unwrap_or_default();
        usbav_log_lib::cli_export::run_query(kw, 200);
        return;
    }

    // 一键命名：usbav-log.exe --rename <event_id>
    if let Some(pos) = args.iter().position(|a| a == "--rename") {
        match args.get(pos + 1).and_then(|v| v.parse::<i64>().ok()) {
            Some(id) => usbav_log_lib::cli_export::run_rename(id),
            None => eprintln!("用法: usbav-log.exe --rename <event_id>"),
        }
        return;
    }

    // 无界面拔插监听（真实 U 盘验收）：usbav-log.exe --watch [秒]
    if let Some(pos) = args.iter().position(|a| a == "--watch") {
        let secs = args
            .get(pos + 1)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300);
        usbav_log_lib::probe::run_watch(secs);
        return;
    }

    // 无界面扫描：usbav-log.exe --scan <目录>
    // 扫描工作进程：usbav-log.exe --scan-worker <event_id> <root> <usb_no> <db_path> [simulated]
    if let Some(pos) = args.iter().position(|a| a == "--scan-worker") {
        usbav_log_lib::init_tracing();
        let get = |i: usize| args.get(pos + i).cloned().unwrap_or_default();
        let event_id: i64 = get(1).parse().unwrap_or(0);
        let root = get(2);
        let usb_no = get(3);
        let db_path = get(4);
        let simulated = get(5) == "1";
        let code = usbav_log_lib::scan_worker::run(event_id, root, usb_no, db_path, simulated);
        std::process::exit(code);
    }

    if let Some(pos) = args.iter().position(|a| a == "--scan") {
        let root = args
            .get(pos + 1)
            .cloned()
            .unwrap_or_else(|| ".devdata/demo-usb".to_string());
        usbav_log_lib::scan::run_headless(std::path::PathBuf::from(root));
        return;
    }

    // 运维导出：usbav-log.exe --export-xlsx <输出路径>
    if let Some(pos) = args.iter().position(|a| a == "--export-xlsx") {
        let out = args
            .get(pos + 1)
            .cloned()
            .unwrap_or_else(|| "exports.xlsx".to_string());
        usbav_log_lib::cli_export::run_export_xlsx(std::path::PathBuf::from(out));
        return;
    }

    // 证据包：usbav-log.exe --evidence <event_id>
    if let Some(pos) = args.iter().position(|a| a == "--evidence") {
        match args.get(pos + 1).and_then(|v| v.parse::<i64>().ok()) {
            Some(id) => usbav_log_lib::cli_export::run_evidence(id),
            None => eprintln!("用法: usbav-log.exe --evidence <event_id>"),
        }
        return;
    }

    usbav_log_lib::run()
}
/// 单实例保护：已有一个界面实例在运行时，激活它并退出本进程。
/// 避免两个实例争用同一个 WebView2 数据目录（会报 0x800700AA「资源在使用中」并直接崩溃）。
#[cfg(windows)]
fn single_instance_guard() -> bool {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    unsafe extern "system" {
        fn CreateMutexW(attrs: *mut c_void, initial: i32, name: *const u16) -> Handle;
        fn GetLastError() -> u32;
        fn FindWindowW(class: *const u16, title: *const u16) -> Handle;
        fn ShowWindow(h: Handle, cmd: i32) -> i32;
        fn SetForegroundWindow(h: Handle) -> i32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;

    let name: Vec<u16> = "Global\\USBAV-Log-GUI-SingleInstance"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let m = CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr());
        if m.is_null() {
            return true;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // 已有实例：尝试把它叫到前台
            let title: Vec<u16> = "USBAV-Log · U盘安全归档与追溯系统"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, 9); // SW_RESTORE
                SetForegroundWindow(hwnd);
            }
            return false;
        }
        true
    }
}

#[cfg(not(windows))]
fn single_instance_guard() -> bool {
    true
}
/// 启动期致命错误弹窗（黑屏/崩溃时给出人能看懂的提示）
#[cfg(windows)]
fn show_error_box(text: &str) {
    use std::ffi::c_void;
    unsafe extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    let w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let c: Vec<u16> = "USBAV-Log".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(std::ptr::null_mut(), w.as_ptr(), c.as_ptr(), 0x10);
    }
}

#[cfg(not(windows))]
fn show_error_box(_text: &str) {}