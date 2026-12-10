//! 临时诊断：G: 上 IOCTL 到底哪一步失败
//! cargo run --example drive_probe

use std::ffi::c_void;
use std::ptr::null_mut;

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeviceIoControl(
        h: Handle,
        code: u32,
        inbuf: *mut c_void,
        insize: u32,
        outbuf: *mut c_void,
        outsize: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn try_open(path: &str, access: u32) -> Option<Handle> {
    let w = wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        println!("  open {path} access=0x{access:X} -> FAIL err={err}");
        None
    } else {
        println!("  open {path} access=0x{access:X} -> OK");
        Some(h)
    }
}

fn main() {
    for path in [r"\\.\G:", r"\\.\PhysicalDrive2"] {
        println!("== {path}");
        let mut opened = None;
        for access in [GENERIC_READ, FILE_READ_ATTRIBUTES, 0u32] {
            if let Some(h) = try_open(path, access) {
                opened = Some((h, access));
                break;
            }
        }
        let Some((h, access)) = opened else { continue };

        // QUERY_PROPERTY
        #[repr(C)]
        struct Q {
            id: u32,
            ty: u32,
            add: [u8; 1],
        }
        let mut q = Q { id: 0, ty: 0, add: [0] };
        let mut out = vec![0u8; 1024];
        let mut ret: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &mut q as *mut _ as *mut c_void,
                std::mem::size_of::<Q>() as u32,
                out.as_mut_ptr() as *mut c_void,
                out.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        println!("  QUERY(access=0x{access:X}) ok={ok} ret={ret} err={}", unsafe { GetLastError() });
        if ok != 0 && ret >= 36 {
            let bus = u32::from_le_bytes([out[28], out[29], out[30], out[31]]);
            let serial_off = u32::from_le_bytes([out[24], out[25], out[26], out[27]]) as usize;
            let s = if serial_off > 0 && serial_off < out.len() {
                let end = out[serial_off..].iter().position(|&b| b == 0).map(|p| serial_off + p).unwrap_or(out.len());
                String::from_utf8_lossy(&out[serial_off..end]).trim().to_string()
            } else {
                String::new()
            };
            println!("    bus_type=0x{bus:X} serial={s:?}");
        }

        // GET_DEVICE_NUMBER
        let mut num = [0u8; 12];
        let ok2 = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                null_mut(),
                0,
                num.as_mut_ptr() as *mut c_void,
                12,
                &mut ret,
                null_mut(),
            )
        };
        let dev = u32::from_le_bytes([num[4], num[5], num[6], num[7]]);
        println!("  GET_DEVICE_NUMBER ok={ok2} ret={ret} dev={dev} err={}", unsafe { GetLastError() });
        unsafe { CloseHandle(h) };
    }
}
