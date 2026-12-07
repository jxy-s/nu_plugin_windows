use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, FixedOffset, Utc};
use nu_protocol::{LabeledError, Span, Value};
use windows::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

/// RAII wrapper for Win32 `HANDLE` values closed with `CloseHandle`.
#[allow(dead_code)]
pub struct WinHandle(pub HANDLE);

// SAFETY: kernel handles are process-wide and not tied to the thread that opened them.
unsafe impl Send for WinHandle {}

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for `LocalAlloc`-allocated pointers freed with `LocalFree`.
#[allow(dead_code)]
pub struct LocalGuard(pub *mut c_void);

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

/// 8-byte-aligned byte buffer backed by `Vec<u64>`, safe for casting to Win32/NT structs.
#[allow(dead_code)]
pub struct AlignedBuf {
    words: Vec<u64>,
    byte_len: usize,
}

#[allow(dead_code)]
impl AlignedBuf {
    pub fn new_bytes(byte_len: usize) -> Self {
        Self {
            words: vec![0u64; byte_len.div_ceil(8)],
            byte_len,
        }
    }

    pub fn resize_bytes(&mut self, byte_len: usize) {
        self.words.resize(byte_len.div_ceil(8), 0);
        self.byte_len = byte_len;
    }

    pub fn len(&self) -> usize {
        self.byte_len
    }

    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.words.as_ptr().cast::<u8>()
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast::<u8>()
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.byte_len) }
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), self.byte_len) }
    }
}

/// NT `UNICODE_STRING` layout shared across NT syscall wrappers.
#[repr(C)]
#[allow(dead_code)]
pub struct UnicodeString {
    pub length: u16,
    pub max_length: u16,
    pub buffer: *mut u16,
}

#[allow(dead_code)]
pub fn unicode_string_to_string(us: &UnicodeString) -> String {
    if us.buffer.is_null() || us.length < 2 {
        return String::new();
    }
    let units = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    from_wide_slice(units)
}

#[cfg(any(feature = "proc", feature = "winobj", feature = "pipe"))]
#[repr(C)]
#[allow(dead_code)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: HANDLE,
    pub object_name: *const UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *const c_void,
    pub security_quality_of_service: *const c_void,
}

#[cfg(any(feature = "proc", feature = "winobj", feature = "pipe"))]
#[repr(C)]
#[allow(dead_code)]
pub struct IoStatusBlock {
    pub status: isize,
    pub information: usize,
}

#[cfg(any(feature = "proc", feature = "winobj", feature = "pipe"))]
#[link(name = "ntdll")]
#[allow(dead_code)]
unsafe extern "system" {
    pub fn NtQueryObject(
        handle: HANDLE,
        object_information_class: u32,
        object_information: *mut c_void,
        object_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    pub fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    pub fn NtOpenDirectoryObject(
        directory_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
    ) -> i32;

    pub fn NtQueryDirectoryObject(
        directory_handle: HANDLE,
        buffer: *mut c_void,
        length: u32,
        return_single_entry: u8,
        restart_scan: u8,
        context: *mut u32,
        return_length: *mut u32,
    ) -> i32;

    pub fn NtOpenSymbolicLinkObject(
        link_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
    ) -> i32;

    pub fn NtQuerySymbolicLinkObject(
        link_handle: HANDLE,
        link_target: *mut UnicodeString,
        returned_length: *mut u32,
    ) -> i32;

    pub fn NtQueryDirectoryFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        return_single_entry: u8,
        file_name: *const UnicodeString,
        restart_scan: u8,
    ) -> i32;
}

#[link(name = "ntdll")]
#[allow(dead_code)]
unsafe extern "system" {
    pub fn RtlNtStatusToDosError(status: i32) -> u32;
}

type ParentExitHook = Box<dyn Fn() + Send>;

static PARENT_EXIT_HOOKS: Mutex<Vec<(u64, ParentExitHook)>> = Mutex::new(Vec::new());

/// Keeps a hook registered with `on_parent_exit`; dropping it unregisters the hook.
#[allow(dead_code)]
pub struct ParentExitGuard(u64);

impl Drop for ParentExitGuard {
    fn drop(&mut self) {
        let mut hooks = PARENT_EXIT_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
        hooks.retain(|(id, _)| *id != self.0);
    }
}

/// Registers cleanup for state that outlives this process (such as an ETW session). The hook
/// runs on the watchdog thread started by `exit_when_parent_exits`, just before the process
/// exits; it never runs if that watchdog was not started.
#[allow(dead_code)]
pub fn on_parent_exit(hook: impl Fn() + Send + 'static) -> ParentExitGuard {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut hooks = PARENT_EXIT_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    hooks.push((id, Box::new(hook)));
    ParentExitGuard(id)
}

fn current_parent_pid() -> Option<u32> {
    let self_pid = std::process::id();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let _snap_guard = WinHandle(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry) }.is_err() {
        return None;
    }
    loop {
        if entry.th32ProcessID == self_pid {
            return Some(entry.th32ParentProcessID);
        }
        if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
            return None;
        }
    }
}

/// Starts a watchdog thread that exits this process once its parent exits, after running the
/// hooks registered with `on_parent_exit`. Without it, a command blocked on an idle stream keeps
/// the plugin alive after nu is gone, because nu-plugin only notices a dropped stream when the
/// iterator yields. Does nothing if the parent process cannot be found or opened.
pub fn exit_when_parent_exits() {
    let Some(ppid) = current_parent_pid() else {
        return;
    };
    let Ok(parent) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, ppid) }) else {
        return;
    };
    let parent = WinHandle(parent);
    let _ = std::thread::Builder::new()
        .name("parent-exit-watchdog".into())
        .spawn(move || {
            // Capture the whole guard: the bare `HANDLE` field is not `Send`.
            let parent = parent;
            if unsafe { WaitForSingleObject(parent.0, INFINITE) } != WAIT_OBJECT_0 {
                return;
            }
            let hooks = PARENT_EXIT_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
            for (_, hook) in hooks.iter() {
                hook();
            }
            std::process::exit(0);
        });
}

/// Reads the optional `--duration` flag of a streaming command.
#[cfg(any(feature = "etw", feature = "evtx"))]
pub fn duration_flag(
    call: &nu_plugin::EvaluatedCall,
) -> Result<Option<std::time::Duration>, LabeledError> {
    let Some(value) = call.get_flag_value("duration") else {
        return Ok(None);
    };
    let nanos = value.as_duration()?;
    let nanos = u64::try_from(nanos).map_err(|_| {
        LabeledError::new("--duration must be non-negative")
            .with_label("invalid duration", value.span())
    })?;
    Ok(Some(std::time::Duration::from_nanos(nanos)))
}

/// Convert a Win32 `PSID` to its `S-1-5-...` string form.
#[cfg(any(feature = "acl", feature = "proc"))]
pub fn sid_to_string(sid: windows::Win32::Security::PSID) -> Option<String> {
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::core::PWSTR;

    if sid.is_invalid() {
        return None;
    }
    let mut ptr = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(sid, &mut ptr).ok()?;
    }
    let _guard = LocalGuard(ptr.0.cast::<c_void>());
    unsafe { ptr.to_string().ok() }
}

/// Resolve a Win32 `PSID` to `DOMAIN\Account` (or `Account` when domain is empty).
#[cfg(any(feature = "acl", feature = "proc"))]
pub fn lookup_sid_account(sid: windows::Win32::Security::PSID) -> Option<String> {
    use windows::Win32::Security::{LookupAccountSidW, SID_NAME_USE};
    use windows::core::{PCWSTR, PWSTR};

    if sid.is_invalid() {
        return None;
    }
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_type = SID_NAME_USE::default();

    let _ = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut use_type,
        )
    };
    if name_len == 0 {
        return None;
    }

    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut use_type,
        )
        .ok()?;
    }

    let name = from_wide_slice(&name_buf[..name_len as usize]);
    let domain = from_wide_slice(&domain_buf[..domain_len as usize]);
    if domain.is_empty() {
        Some(name)
    } else {
        Some(format!("{domain}\\{name}"))
    }
}

/// Seconds between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const FILETIME_UNIX_EPOCH_DIFF_SECS: i64 = 11_644_473_600;
const TICKS_PER_SEC: i64 = 10_000_000;

/// Read `GetLastError()` as a `WIN32_ERROR`.
pub fn last_win32_error() -> WIN32_ERROR {
    unsafe { GetLastError() }
}

/// Build a `LabeledError` from a `windows::core::Error` with context and span.
pub fn win32_error(
    err: &windows::core::Error,
    context: impl Into<String>,
    span: Span,
) -> LabeledError {
    let msg = format!(
        "{} (HRESULT {:#010x}: {})",
        context.into(),
        err.code().0,
        err.message()
    );
    LabeledError::new(msg).with_label("Windows API call failed", span)
}

/// Build a `LabeledError` from a `WIN32_ERROR` with a message and span.
pub fn win32_code_error(code: WIN32_ERROR, context: impl Into<String>, span: Span) -> LabeledError {
    let err = windows::core::Error::from(code);
    let msg = format!(
        "{} (Win32 error {}: {})",
        context.into(),
        code.0,
        err.message()
    );
    LabeledError::new(msg).with_label("Windows API call failed", span)
}

/// Convert a Win32 `FILETIME` (UTC) into a Nushell `Value::date`.
/// Returns `Value::nothing` if the timestamp is zero or out of range.
pub fn filetime_to_value(ft: FILETIME, span: Span) -> Value {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    if ticks == 0 {
        return Value::nothing(span);
    }

    let total_secs = (ticks / TICKS_PER_SEC as u64) as i64 - FILETIME_UNIX_EPOCH_DIFF_SECS;
    let nanos = ((ticks % TICKS_PER_SEC as u64) * 100) as u32;

    match DateTime::<Utc>::from_timestamp(total_secs, nanos) {
        Some(dt) => Value::date(dt.with_timezone(&FixedOffset::east_opt(0).unwrap()), span),
        None => Value::nothing(span),
    }
}

/// Encode a Rust `&str` as a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decode a UTF-16 slice, trimming any trailing NUL code units.
pub fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Cached kernel object type table (`TypeIndex -> TypeName`) from `NtQueryObject(NULL, ObjectTypesInformation)`.
#[cfg(any(feature = "proc", feature = "winobj"))]
pub fn kernel_object_types() -> &'static std::collections::HashMap<u16, String> {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    static CACHE: OnceLock<HashMap<u16, String>> = OnceLock::new();
    CACHE.get_or_init(|| {
        #[repr(C)]
        struct ObjectTypeInformation {
            type_name: UnicodeString,
            total_number_of_objects: u32,
            total_number_of_handles: u32,
            total_paged_pool_usage: u32,
            total_non_paged_pool_usage: u32,
            total_name_pool_usage: u32,
            total_handle_table_usage: u32,
            high_water_number_of_objects: u32,
            high_water_number_of_handles: u32,
            high_water_paged_pool_usage: u32,
            high_water_non_paged_pool_usage: u32,
            high_water_name_pool_usage: u32,
            high_water_handle_table_usage: u32,
            invalid_attributes: u32,
            generic_mapping: [u32; 4],
            valid_access_mask: u32,
            security_required: u8,
            maintain_handle_count: u8,
            type_index: u8,
            reserved_byte: u8,
            pool_type: u32,
            default_paged_pool_charge: u32,
            default_non_paged_pool_charge: u32,
        }

        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
        const OBJECT_TYPES_INFORMATION: u32 = 3;

        let mut map = HashMap::new();
        let mut buf = AlignedBuf::new_bytes(64 * 1024);
        let mut needed = 0u32;
        loop {
            let status = unsafe {
                NtQueryObject(
                    HANDLE::default(),
                    OBJECT_TYPES_INFORMATION,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut needed,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                buf.resize_bytes((needed as usize).max(buf.len() * 2) + 4096);
                continue;
            }
            if status < 0 {
                return map;
            }
            break;
        }

        let align = std::mem::size_of::<usize>();
        let align_up = |v: usize| (v + align - 1) & !(align - 1);
        let base = buf.as_ptr() as usize;
        let end = base + buf.len();
        let count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;

        let mut cur = base + align;
        for _ in 0..count {
            if cur + std::mem::size_of::<ObjectTypeInformation>() > end {
                break;
            }
            let info = unsafe { &*(cur as *const ObjectTypeInformation) };
            let name_buf = info.type_name.buffer as usize;
            let name_bytes = info.type_name.length as usize;
            let max_bytes = info.type_name.max_length as usize;

            if name_buf >= base && name_buf + name_bytes <= end && name_bytes >= 2 {
                let units =
                    unsafe { std::slice::from_raw_parts(info.type_name.buffer, name_bytes / 2) };
                let name = from_wide_slice(units);
                if !name.is_empty() && info.type_index != 0 {
                    map.insert(info.type_index as u16, name);
                }
            }

            let next = if name_buf >= cur && name_buf + max_bytes <= end {
                align_up(name_buf + max_bytes)
            } else {
                break;
            };
            if next <= cur {
                break;
            }
            cur = next;
        }

        map
    })
}

/// Tab-completion suggestions for all live kernel object types (sorted alphabetically).
#[cfg(any(feature = "proc", feature = "winobj"))]
pub fn complete_kernel_object_types() -> Option<Vec<nu_protocol::DynamicSuggestion>> {
    let mut names: Vec<&String> = kernel_object_types().values().collect();
    names.sort_by_key(|a| a.to_lowercase());
    Some(
        names
            .into_iter()
            .map(|name| {
                crate::complete::suggestion(crate::complete::quote_if_needed(name), None, true)
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_exit_guard_unregisters_its_hook() {
        let registered = |id: u64| {
            PARENT_EXIT_HOOKS
                .lock()
                .unwrap()
                .iter()
                .any(|(hook_id, _)| *hook_id == id)
        };
        let guard = on_parent_exit(|| {});
        let id = guard.0;
        assert!(registered(id));
        drop(guard);
        assert!(!registered(id));
    }

    #[test]
    fn filetime_zero_is_nothing() {
        let ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        assert!(filetime_to_value(ft, Span::test_data()).is_nothing());
    }

    #[test]
    fn filetime_unix_epoch_converts() {
        let ticks = (FILETIME_UNIX_EPOCH_DIFF_SECS as u64) * (TICKS_PER_SEC as u64);
        let ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let val = filetime_to_value(ft, Span::test_data());
        let dt = val.as_date().expect("expected date value");
        assert_eq!(dt.timestamp(), 0);
    }

    #[test]
    fn wide_roundtrip() {
        let wide = to_wide("Hello\\World");
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(from_wide_slice(&wide), "Hello\\World");
    }
}
