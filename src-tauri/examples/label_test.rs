//! 诊断 v2：先启用 SeManageVolumePrivilege / SeRestorePrivilege，再改名
//! cargo run --example label_test -- G:\ TESTLABEL

use std::ffi::c_void;
use std::ptr::null_mut;

type Handle = *mut c_void;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_QUERY: u32 = 0x08;
const SE_PRIVILEGE_ENABLED: u32 = 0x2;

#[repr(C)]
struct Luid {
    low: u32,
    high: i32,
}
#[repr(C)]
struct TokenPrivileges {
    count: u32,
    luid: Luid,
    attributes: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn SetVolumeLabelW(root: *const u16, label: *const u16) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(h: Handle) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut Luid) -> i32;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: i32,
        new_state: *const TokenPrivileges,
        len: u32,
        prev: *mut c_void,
        ret_len: *mut u32,
    ) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn enable(name: &str) -> bool {
    unsafe {
        let mut token: Handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            println!("OpenProcessToken failed err={}", GetLastError());
            return false;
        }
        let mut luid = Luid { low: 0, high: 0 };
        let wname = wide(name);
        if LookupPrivilegeValueW(null_mut(), wname.as_ptr(), &mut luid) == 0 {
            println!("Lookup {name} failed err={}", GetLastError());
            CloseHandle(token);
            return false;
        }
        let tp = TokenPrivileges {
            count: 1,
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        };
        let ok = AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
        let err = GetLastError();
        CloseHandle(token);
        println!("enable {name}: ok={ok} err={err}");
        ok != 0 && err == 0
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = args.next().unwrap_or_else(|| "G:\\".to_string());
    let label = args.next().unwrap_or_else(|| "TESTLABEL".to_string());

    enable("SeManageVolumePrivilege");
    enable("SeRestorePrivilege");

    let (r, l) = (wide(&root), wide(&label));
    let ok = unsafe { SetVolumeLabelW(r.as_ptr(), l.as_ptr()) };
    println!(
        "SetVolumeLabelW({root:?}, {label:?}) -> ok={ok} err={}",
        unsafe { GetLastError() }
    );
}
