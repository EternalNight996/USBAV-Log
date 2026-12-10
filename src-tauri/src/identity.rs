//! 卷/磁盘身份采集（纯 Win32 FFI，无第三方绑定层，避免版本漂移）
//!
//! 关键点：
//! - `GetDriveTypeW` 判断可移动卷（DRIVE_REMOVABLE = 2）
//! - `GetVolumeInformationW` 取卷标/卷序列号/文件系统/只读位
//! - `GetDiskFreeSpaceExW` 取容量
//! - `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` 取磁盘序列号、厂商、型号、总线类型

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use serde::Serialize;
use sha2::{Digest, Sha256};

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

pub const DRIVE_UNKNOWN: u32 = 0;
pub const DRIVE_NO_ROOT_DIR: u32 = 1;
pub const DRIVE_REMOVABLE: u32 = 2;
pub const DRIVE_FIXED: u32 = 3;
pub const DRIVE_REMOTE: u32 = 4;
pub const DRIVE_CDROM: u32 = 5;
pub const DRIVE_RAMDISK: u32 = 6;

const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
const STORAGE_DEVICE_PROPERTY: u32 = 0;
const BUS_TYPE_USB: u32 = 0x07;
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn SetVolumeLabelW(root: *const u16, label: *const u16) -> i32;
    fn GetVolumeInformationW(
        root: *const u16,
        volume_name: *mut u16,
        volume_name_size: u32,
        volume_serial: *mut u32,
        max_component_len: *mut u32,
        fs_flags: *mut u32,
        fs_name: *mut u16,
        fs_name_size: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        free_bytes_available: *mut u64,
        total_bytes: *mut u64,
        total_free_bytes: *mut u64,
    ) -> i32;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: Handle,
    ) -> Handle;
    fn DeviceIoControl(
        device: Handle,
        io_control_code: u32,
        in_buffer: *mut c_void,
        in_buffer_size: u32,
        out_buffer: *mut c_void,
        out_buffer_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(object: Handle) -> i32;
}

#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional: [u8; 1],
}

#[derive(Debug, Clone, Serialize)]
pub struct DriveInfo {
    /// "E:"
    pub drive: String,
    pub drive_type: u32,
    /// 卷根路径：真实盘为 E:\，演示/文件夹模式为目录路径
    pub root: String,
    pub volume_label: String,
    pub volume_serial: String,
    pub fs_type: String,
    pub read_only: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub disk_serial: String,
    pub bus_type: u32,
    pub is_usb: bool,
    pub fingerprint: String,
    /// 是否为模拟盘（演示/无硬件自检），真实硬件一律 false
    pub simulated: bool,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win_str(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn ansi_at(b: &[u8], off: u32) -> String {
    if off == 0 {
        return String::new();
    }
    let off = off as usize;
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..]
        .iter()
        .position(|&x| x == 0)
        .map(|p| off + p)
        .unwrap_or(b.len());
    String::from_utf8_lossy(&b[off..end]).trim().to_string()
}

#[derive(Debug, Default, Clone)]
struct Descriptor {
    vendor: String,
    product: String,
    revision: String,
    serial: String,
    bus_type: u32,
}

/// 打开设备：依次尝试「读写」「只读属性」「零访问」。
/// 很多存储卷（尤其 exFAT 的 U 盘/移动硬盘）会拒绝 GENERIC_READ，
/// 而 0 访问又不足以通过 DeviceIoControl，所以要显式试 FILE_READ_ATTRIBUTES。
fn open_handle(path: &str) -> Option<Handle> {
    let wpath = wide(path);
    for access in [GENERIC_READ, FILE_READ_ATTRIBUTES, 0u32] {
        let handle = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Some(handle);
        }
    }
    None
}

/// 盘符规范化：`G` -> `G:`（设备路径必须是 `\\.\G:`，少了冒号 CreateFile 会失败）
fn normalize_drive(drive: &str) -> String {
    if drive.ends_with(':') {
        drive.to_ascii_uppercase()
    } else {
        format!("{}:", drive.to_ascii_uppercase())
    }
}

/// 对任意设备路径（`\\.\G:` 或 `\\.\PhysicalDrive2`）查询 STORAGE_DEVICE_DESCRIPTOR
fn descriptor_from_path(path: &str) -> Option<Descriptor> {
    let handle = open_handle(path)?;

    let mut query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_PROPERTY,
        query_type: 0,
        additional: [0],
    };
    let mut out = vec![0u8; 1024];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &mut query as *mut _ as *mut c_void,
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 || returned < 36 {
        return None;
    }

    let size = u32_at(&out, 4) as usize;
    let limit = if size >= 36 {
        size.min(out.len())
    } else {
        returned as usize
    };
    let body = &out[..limit];

    Some(Descriptor {
        vendor: ansi_at(body, u32_at(body, 12)),
        product: ansi_at(body, u32_at(body, 16)),
        revision: ansi_at(body, u32_at(body, 20)),
        serial: ansi_at(body, u32_at(body, 24)),
        bus_type: u32_at(body, 28),
    })
}

/// 通过 `IOCTL_STORAGE_GET_DEVICE_NUMBER` 找物理盘号，再去物理盘上查描述符。
/// 有些 U 盘在卷句柄上拿不到 BusType/序列号，这条路径能拿到真实身份。
fn descriptor_via_physical(drive: &str) -> Option<Descriptor> {
    let vol = format!("\\\\.\\{}", normalize_drive(drive));
    let handle = open_handle(&vol)?;
    let mut buf = [0u8; 12];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null_mut(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 || returned < 12 {
        return None;
    }
    let device_number = u32_at(&buf, 4);
    descriptor_from_path(&format!("\\\\.\\PhysicalDrive{}", device_number))
}

/// 卷描述符优先；拿不到 BusType/序列号时退到物理盘描述符
fn query_descriptor(drive: &str) -> Option<Descriptor> {
    let primary = descriptor_from_path(&format!("\\\\.\\{}", normalize_drive(drive)));
    let needs_fallback = match &primary {
        Some(d) => d.bus_type == 0 || d.serial.is_empty(),
        None => true,
    };
    if needs_fallback {
        if let Some(physical) = descriptor_via_physical(drive) {
            return Some(physical);
        }
    }
    primary
}

fn volume_info(root_w: &[u16]) -> (String, String, String, bool) {
    let mut name = [0u16; 261];
    let mut serial: u32 = 0;
    let mut max_len: u32 = 0;
    let mut flags: u32 = 0;
    let mut fs = [0u16; 261];
    let ok = unsafe {
        GetVolumeInformationW(
            root_w.as_ptr(),
            name.as_mut_ptr(),
            name.len() as u32,
            &mut serial,
            &mut max_len,
            &mut flags,
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    };
    if ok == 0 {
        return (String::new(), String::new(), String::new(), false);
    }
    (
        win_str(&name),
        format!("{:08X}", serial),
        win_str(&fs),
        flags & FILE_READ_ONLY_VOLUME != 0,
    )
}

fn capacity(root_w: &[u16]) -> (u64, u64) {
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            root_w.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };
    if ok == 0 {
        (0, 0)
    } else {
        (total, free_avail)
    }
}

/// 设备指纹：sha256(磁盘序列号|厂商|型号|容量)[:16]
/// 序列号为空时退化为卷序列号，避免全部落到同一指纹
pub fn make_fingerprint(
    serial: &str,
    vendor: &str,
    product: &str,
    capacity: u64,
    volume_serial: &str,
) -> String {
    let mut h = Sha256::new();
    let s = serial.trim().to_ascii_uppercase();
    if s.is_empty() {
        h.update(b"VOL:");
        h.update(volume_serial.trim().to_ascii_uppercase().as_bytes());
    } else {
        h.update(s.as_bytes());
    }
    h.update(b"|");
    h.update(vendor.trim().to_ascii_uppercase().as_bytes());
    h.update(b"|");
    h.update(product.trim().to_ascii_uppercase().as_bytes());
    h.update(b"|");
    h.update(capacity.to_le_bytes());
    let digest = h.finalize();
    format!("{:x}", digest)[..16].to_string()
}

fn probe(letter: &str, drive_type: u32) -> DriveInfo {
    let root = format!("{}:\\", letter);
    let root_w = wide(&root);
    let (label, vol_serial, fs, read_only) = volume_info(&root_w);
    let (total, free) = capacity(&root_w);
    let desc = query_descriptor(letter).unwrap_or_default();
    let fingerprint = make_fingerprint(&desc.serial, &desc.vendor, &desc.product, total, &vol_serial);

    DriveInfo {
        drive: format!("{}:", letter),
        root: root.clone(),
        drive_type,
        volume_label: label,
        volume_serial: vol_serial,
        fs_type: fs,
        read_only,
        total_bytes: total,
        free_bytes: free,
        vendor: desc.vendor,
        product: desc.product,
        revision: desc.revision,
        disk_serial: desc.serial,
        bus_type: desc.bus_type,
        is_usb: desc.bus_type == BUS_TYPE_USB,
        fingerprint,
        simulated: false,
    }
}

/// 当前所有可移动卷（U 盘/移动硬盘中标识为 removable 的部分）
pub fn list_removable() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root_w = wide(&format!("{}:\\", letter));
        let ty = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if ty != DRIVE_REMOVABLE {
            continue;
        }
        out.push(probe(&letter.to_string(), ty));
    }
    out.sort_by(|a, b| a.drive.cmp(&b.drive));
    out
}

/// 待检卷：可移动卷 + 「上报为本地磁盘但总线是 USB」的卷
///
/// 现实中有相当一部分 U 盘/移动硬盘在 `GetDriveTypeW` 里返回 DRIVE_FIXED（尤其是
/// 带 UASP 的盘和部分量产主控），只按 DRIVE_REMOVABLE 判断会漏检。这里用
/// STORAGE_DEVICE_DESCRIPTOR 的 BusType 兜底，并排除系统盘所在卷。
pub fn list_candidates() -> Vec<DriveInfo> {
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let system_drive = system_drive.trim_end_matches('\\').to_uppercase();

    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root_w = wide(&format!("{}:\\", letter));
        let ty = unsafe { GetDriveTypeW(root_w.as_ptr()) };

        let is_removable = ty == DRIVE_REMOVABLE;
        let maybe_usb_fixed = ty == DRIVE_FIXED;
        if !is_removable && !maybe_usb_fixed {
            continue;
        }

        let info = probe(&letter.to_string(), ty);
        // 本地磁盘只有在总线为 USB 且不是系统盘/数据盘时才纳入
        if info.drive_type == DRIVE_FIXED {
            if !info.is_usb {
                continue;
            }
            if info.drive.eq_ignore_ascii_case(&system_drive) {
                continue;
            }
            // 容量为 0 的多半是未挂载/虚拟卷
            if info.total_bytes == 0 {
                continue;
            }
        }
        out.push(info);
    }
    out.sort_by(|a, b| a.drive.cmp(&b.drive));
    out
}

/// 诊断用：列出所有卷（含不可移动），用于「环境自检」页面
pub fn list_all() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root_w = wide(&format!("{}:\\", letter));
        let ty = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        out.push(probe(&letter.to_string(), ty));
    }
    out.sort_by(|a, b| a.drive.cmp(&b.drive));
    out
}

pub fn drive_type_name(ty: u32) -> &'static str {
    match ty {
        DRIVE_UNKNOWN => "未知",
        DRIVE_NO_ROOT_DIR => "无根目录",
        DRIVE_REMOVABLE => "可移动磁盘",
        DRIVE_FIXED => "本地磁盘",
        DRIVE_REMOTE => "网络驱动器",
        DRIVE_CDROM => "光驱",
        DRIVE_RAMDISK => "内存盘",
        _ => "其他",
    }
}

/// 只针对一个文件夹构造「盘」信息
///
/// 用途：无 U 盘硬件时的演示、以及 `--scan <目录>` 无界面验证。
/// 指纹基于目录绝对路径，因此同一个演示目录重复使用会复用同一编号。
pub fn folder_drive_info(root: &Path) -> DriveInfo {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    // canonicalize 在 Windows 上会加 `\\?\` 前缀；对外路径与指纹都去掉，避免 ClamAV/MpCmdRun 不认
    let mut path_str = canonical.to_string_lossy().to_string();
    if let Some(stripped) = path_str.strip_prefix(r"\\?\") {
        path_str = stripped.to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"PATH:");
    hasher.update(path_str.as_bytes());
    let fingerprint = format!("{:x}", hasher.finalize())[..16].to_string();

    let mut total: u64 = 0;
    if let Ok(entries) = std::fs::read_dir(&canonical) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total += meta.len();
                }
            }
        }
    }
    let name = canonical
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "DEMO".to_string());

    DriveInfo {
        drive: "Z:".to_string(),
        drive_type: DRIVE_REMOVABLE,
        root: path_str.clone(),
        volume_label: "DEMO-USB".to_string(),
        volume_serial: "DEMO0001".to_string(),
        fs_type: "exFAT".to_string(),
        read_only: false,
        total_bytes: total,
        free_bytes: 0,
        vendor: "DEMO".to_string(),
        product: name,
        revision: "1.0".to_string(),
        disk_serial: format!("DEMO-{fingerprint}"),
        bus_type: BUS_TYPE_USB,
        is_usb: true,
        fingerprint,
        simulated: true,
    }
}

/// 演示用模拟盘根目录：`USBAV_FAKE_USB_ROOT` > `<cwd>/.devdata/demo-usb`
#[cfg(debug_assertions)]
pub fn fake_root() -> PathBuf {
    if let Ok(p) = std::env::var("USBAV_FAKE_USB_ROOT") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    let mut p = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    p.push(".devdata");
    p.push("demo-usb");
    p
}

/// 仅调试构建可用：构造一个「模拟 U 盘」，便于没有硬件时联调 UI / 落库 / 扫描
#[cfg(debug_assertions)]
pub fn fake_drive_for_debug() -> DriveInfo {
    let root = fake_root();
    let _ = std::fs::create_dir_all(&root);
    folder_drive_info(&root)
}
/// 按盘符取真实设备信息（供 `--scan G:\` 这类真机验收用）。
/// 传入 "G" 或 "G:" 均可；不存在返回 None。
pub fn drive_info_by_letter(letter: &str) -> Option<DriveInfo> {
    let letter = letter.trim_end_matches([':', '\\', '/']).to_ascii_uppercase();
    if letter.len() != 1 {
        return None;
    }
    let ch = letter.chars().next()?;
    if !ch.is_ascii_alphabetic() {
        return None;
    }
    let root_w = wide(&format!("{}:\\", ch));
    let ty = unsafe { GetDriveTypeW(root_w.as_ptr()) };
    if ty == DRIVE_NO_ROOT_DIR || ty == DRIVE_UNKNOWN {
        return None;
    }
    Some(probe(&ch.to_string(), ty))
}

/// 判断路径是否是「盘符根」（`G:` / `G:\`）
pub fn is_drive_root(path: &str) -> bool {
    let p = path.trim();
    let bytes = p.as_bytes();
    (bytes.len() == 2 && bytes[1] == b':')
        || (bytes.len() == 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/'))
}
/// 给盘写卷标（Windows「重命名」）。
/// 注意：FAT32/exFAT 卷标最多 11 个字符，调用方需自行截断。
pub fn set_volume_label(root: &str, label: &str) -> anyhow::Result<()> {
    let root_w = wide(root);
    let label_w = wide(label);
    let ok = unsafe { SetVolumeLabelW(root_w.as_ptr(), label_w.as_ptr()) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("设置卷标失败（{root} → {label}）：{err}");
    }
    Ok(())
}

/// 卷标命名：默认「工站-编号」，例如 `GEN-0001`（FAT32/exFAT 上限 11 字符）。
/// 模板占位符：{station} / {seq} / {usb} / {date}
pub fn volume_label_for(usb_no: &str, station: &str, template: &str) -> String {
    let parts: Vec<&str> = usb_no.split('-').collect();
    let seq = parts.last().copied().unwrap_or("0001");
    let date = parts.get(parts.len().saturating_sub(2)).copied().unwrap_or("");
    let code = if station.trim().is_empty() { "USB" } else { station.trim() };

    let mut label = template.to_string();
    label = label.replace("{station}", &code.to_ascii_uppercase());
    label = label.replace("{seq}", seq);
    label = label.replace("{usb}", usb_no);
    label = label.replace("{date}", date);
    // 只保留卷标合法字符，并截到 11 个字符
    label.retain(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    label.chars().take(11).collect()
}

/// 兼容旧调用：无工站时按「U-工站-序号」生成，再压到 11 字符
pub fn short_volume_label(usb_no: &str) -> String {
    let parts: Vec<&str> = usb_no.split('-').collect();
    if parts.len() >= 4 {
        volume_label_for(usb_no, parts[1], "{station}-{seq}")
    } else {
        usb_no.chars().take(11).collect()
    }
}
/// 改名（容错版）：先试 Win32 SetVolumeLabelW；失败再走 Windows Storage 模块。
/// 实测：部分 exFAT U 盘上 Win32 返回「拒绝访问(os error 5)」，Set-Volume 却能成功。
pub fn set_volume_label_auto(root: &str, label: &str) -> anyhow::Result<String> {
    if set_volume_label(root, label).is_ok() {
        return Ok(format!("win32:{label}"));
    }
    let letter = root
        .chars()
        .next()
        .ok_or_else(|| anyhow::anyhow!("无法从路径解析盘符: {root}"))?;
    let safe_label = label.replace('\'', "");
    let script = format!("Set-Volume -DriveLetter {letter} -NewFileSystemLabel '{safe_label}'");
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .output()
        .map_err(|e| anyhow::anyhow!("调用 PowerShell 失败: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("改名失败（Win32 与 Storage 模块均失败）：{}", err.trim());
    }
    Ok(format!("storage:{label}"))
}
#[cfg(test)]
mod naming_tests {
    use super::volume_label_for;

    #[test]
    fn station_seq_label() {
        let usb = "USBAV-MOD-20261209-0001";
        assert_eq!(volume_label_for(usb, "MOD", "{station}-{seq}"), "MOD-0001");
    }

    #[test]
    fn label_is_clamped_to_11_chars() {
        let usb = "USBAV-LONGSTATION-20261209-1234";
        let label = volume_label_for(usb, "LONGSTATION", "{station}-{seq}");
        assert!(label.len() <= 11, "label={label}");
        assert_eq!(label, "LONGSTATION");
    }

    #[test]
    fn only_legal_chars() {
        let usb = "USBAV-GEN-20261209-0002";
        let label = volume_label_for(usb, "G/N", "{station}-{seq}");
        assert_eq!(label, "GN-0002");
    }
}