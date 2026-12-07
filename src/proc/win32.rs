use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_HANDLE_OPTIONS, DuplicateHandle, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW,
    LookupPrivilegeNameW, PSID, SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_ENABLED_BY_DEFAULT,
    SE_PRIVILEGE_REMOVED, SID_NAME_USE, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenElevationType, TokenGroups, TokenIntegrityLevel, TokenIsAppContainer,
    TokenPrivileges, TokenSessionId, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    VOLUME_NAME_DOS,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
    Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    CreateEventW, CreateThread, GetCurrentProcess, INFINITE, IsWow64Process, OpenProcess,
    OpenProcessToken, PROCESS_DUP_HANDLE, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW, ResetEvent, SetEvent, TerminateThread, WaitForSingleObject,
};
use windows::core::{BOOL, PCSTR, PCWSTR, PWSTR};

use crate::win_util::{from_wide_slice, last_win32_error, to_wide};

struct WinHandle(HANDLE);

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalGuard(*mut c_void);

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessSummary {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub threads: u32,
    pub session_id: Option<u32>,
    pub user: Option<String>,
    pub integrity: Option<&'static str>,
    pub elevated: Option<bool>,
    pub wow64: Option<bool>,
    pub path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PrivilegeInfo {
    pub name: String,
    pub enabled: bool,
    pub enabled_by_default: bool,
    pub removed: bool,
}

#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub account: String,
    pub sid: String,
    pub attributes: Vec<&'static str>,
}

#[derive(Debug, Clone)]
pub struct TokenDetail {
    pub pid: u32,
    pub user: Option<String>,
    pub user_sid: Option<String>,
    pub integrity: Option<&'static str>,
    pub integrity_rid: Option<u32>,
    pub elevated: Option<bool>,
    pub elevation_type: Option<&'static str>,
    pub session_id: Option<u32>,
    pub app_container: Option<bool>,
    pub privileges: Vec<PrivilegeInfo>,
    pub groups: Vec<GroupInfo>,
}

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct HandleInfo {
    pub pid: u32,
    pub process: String,
    pub handle: u64,
    pub obj_type: String,
    pub access: u32,
    pub object: u64,
    pub name: Option<String>,
}

fn sid_to_string(sid: PSID) -> Option<String> {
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

fn lookup_sid_account(sid: PSID) -> Option<String> {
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

fn get_token_info_buf(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u8>> {
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        )
        .ok()?;
    }
    Some(buf)
}

fn integrity_rid_to_str(rid: u32) -> &'static str {
    match rid {
        0x0000 => "untrusted",
        0x1000 => "low",
        0x2000 => "medium",
        0x2100 => "medium_plus",
        0x3000 => "high",
        0x4000 => "system",
        0x5000 => "protected",
        _ if rid < 0x1000 => "untrusted",
        _ if rid < 0x2000 => "low",
        _ if rid < 0x3000 => "medium",
        _ if rid < 0x4000 => "high",
        _ if rid < 0x5000 => "system",
        _ => "protected",
    }
}

fn read_token_integrity(token: HANDLE) -> Option<(&'static str, u32)> {
    let buf = get_token_info_buf(token, TokenIntegrityLevel)?;
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    if sid.is_invalid() {
        return None;
    }
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    if count == 0 {
        return None;
    }
    let rid = unsafe { *GetSidSubAuthority(sid, (count - 1) as u32) };
    Some((integrity_rid_to_str(rid), rid))
}

fn read_token_user(token: HANDLE) -> (Option<String>, Option<String>) {
    let Some(buf) = get_token_info_buf(token, TokenUser) else {
        return (None, None);
    };
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let sid_str = sid_to_string(user.User.Sid);
    let account = lookup_sid_account(user.User.Sid).or_else(|| sid_str.clone());
    (account, sid_str)
}

fn read_token_elevated(token: HANDLE) -> Option<bool> {
    let buf = get_token_info_buf(token, TokenElevation)?;
    let elev = unsafe { &*buf.as_ptr().cast::<TOKEN_ELEVATION>() };
    Some(elev.TokenIsElevated != 0)
}

fn query_process_path(proc_handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
    }
    Some(from_wide_slice(&buf[..len as usize]))
}

pub struct ProcessEnrichment {
    pub session_id: Option<u32>,
    pub user: Option<String>,
    pub integrity: Option<&'static str>,
    pub elevated: Option<bool>,
    pub wow64: Option<bool>,
    pub path: Option<String>,
}

pub fn inspect_process_basic(pid: u32) -> ProcessEnrichment {
    let Ok(proc_raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return ProcessEnrichment {
            session_id: None,
            user: None,
            integrity: None,
            elevated: None,
            wow64: None,
            path: None,
        };
    };
    let proc_guard = WinHandle(proc_raw);

    let path = query_process_path(proc_guard.0);
    let mut is_wow = BOOL(0);
    let wow64 = if unsafe { IsWow64Process(proc_guard.0, &mut is_wow) }.is_ok() {
        Some(is_wow.as_bool())
    } else {
        None
    };

    let mut tok_raw = HANDLE::default();
    let (session_id, user, integrity, elevated) =
        if unsafe { OpenProcessToken(proc_guard.0, TOKEN_QUERY, &mut tok_raw) }.is_ok() {
            let tok = WinHandle(tok_raw);
            let sid = get_token_info_buf(tok.0, TokenSessionId)
                .filter(|b| b.len() >= 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let (u, _) = read_token_user(tok.0);
            let integ = read_token_integrity(tok.0).map(|(s, _)| s);
            let elev = read_token_elevated(tok.0);
            (sid, u, integ, elev)
        } else {
            (None, None, None, None)
        };

    ProcessEnrichment {
        session_id,
        user,
        integrity,
        elevated,
        wow64,
        path,
    }
}

pub fn list_processes() -> Result<Vec<ProcessSummary>, WIN32_ERROR> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|_| last_win32_error())?;
    let snap_guard = WinHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap_guard.0, &mut entry) }.is_err() {
        return Err(last_win32_error());
    }

    let mut out = Vec::new();
    loop {
        let pid = entry.th32ProcessID;
        let name = from_wide_slice(&entry.szExeFile);
        let extra = inspect_process_basic(pid);
        out.push(ProcessSummary {
            pid,
            ppid: entry.th32ParentProcessID,
            name,
            threads: entry.cntThreads,
            session_id: extra.session_id,
            user: extra.user,
            integrity: extra.integrity,
            elevated: extra.elevated,
            wow64: extra.wow64,
            path: extra.path,
        });

        if unsafe { Process32NextW(snap_guard.0, &mut entry) }.is_err() {
            break;
        }
    }

    Ok(out)
}

/// Fast PID + process name snapshot without opening per-process handles (for tab completion).
pub fn list_process_ids_fast() -> Result<Vec<(u32, String)>, WIN32_ERROR> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|_| last_win32_error())?;
    let snap_guard = WinHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap_guard.0, &mut entry) }.is_err() {
        return Err(last_win32_error());
    }

    let mut out = Vec::new();
    loop {
        out.push((entry.th32ProcessID, from_wide_slice(&entry.szExeFile)));
        if unsafe { Process32NextW(snap_guard.0, &mut entry) }.is_err() {
            break;
        }
    }
    Ok(out)
}

pub fn get_token_detail(pid: u32) -> Result<TokenDetail, WIN32_ERROR> {
    let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|_| last_win32_error())?;
    let proc_guard = WinHandle(proc_raw);

    let mut tok_raw = HANDLE::default();
    unsafe { OpenProcessToken(proc_guard.0, TOKEN_QUERY, &mut tok_raw) }
        .map_err(|_| last_win32_error())?;
    let tok = WinHandle(tok_raw);

    let (user, user_sid) = read_token_user(tok.0);
    let (integrity, integrity_rid) = match read_token_integrity(tok.0) {
        Some((name, rid)) => (Some(name), Some(rid)),
        None => (None, None),
    };
    let elevated = read_token_elevated(tok.0);

    let elevation_type = get_token_info_buf(tok.0, TokenElevationType).map(|buf| {
        let et = unsafe { *buf.as_ptr().cast::<TOKEN_ELEVATION_TYPE>() };
        match et.0 {
            1 => "default",
            2 => "full",
            3 => "limited",
            _ => "unknown",
        }
    });

    let session_id = get_token_info_buf(tok.0, TokenSessionId)
        .filter(|b| b.len() >= 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));

    let app_container = get_token_info_buf(tok.0, TokenIsAppContainer)
        .filter(|b| b.len() >= 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != 0);

    let mut privileges = Vec::new();
    if let Some(buf) = get_token_info_buf(tok.0, TokenPrivileges) {
        let tp = unsafe { &*buf.as_ptr().cast::<TOKEN_PRIVILEGES>() };
        let count = tp.PrivilegeCount as usize;
        let ptr = tp.Privileges.as_ptr();
        for i in 0..count {
            let la = unsafe { &*ptr.add(i) };
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let name = if unsafe {
                LookupPrivilegeNameW(
                    PCWSTR::null(),
                    &la.Luid,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                )
            }
            .is_ok()
            {
                from_wide_slice(&name_buf[..name_len as usize])
            } else {
                format!("LUID({}:{})", la.Luid.HighPart, la.Luid.LowPart)
            };
            let attrs = la.Attributes;
            privileges.push(PrivilegeInfo {
                name,
                enabled: (attrs.0 & SE_PRIVILEGE_ENABLED.0) != 0,
                enabled_by_default: (attrs.0 & SE_PRIVILEGE_ENABLED_BY_DEFAULT.0) != 0,
                removed: (attrs.0 & SE_PRIVILEGE_REMOVED.0) != 0,
            });
        }
    }

    let mut groups = Vec::new();
    if let Some(buf) = get_token_info_buf(tok.0, TokenGroups) {
        let tg = unsafe { &*buf.as_ptr().cast::<TOKEN_GROUPS>() };
        let count = tg.GroupCount as usize;
        let ptr = tg.Groups.as_ptr();
        for i in 0..count {
            let g = unsafe { &*ptr.add(i) };
            let sid = sid_to_string(g.Sid).unwrap_or_default();
            let account = lookup_sid_account(g.Sid).unwrap_or_else(|| sid.clone());
            let mut attrs = Vec::new();
            if (g.Attributes & 0x0000_0004) != 0 {
                attrs.push("enabled");
            }
            if (g.Attributes & 0x0000_0001) != 0 {
                attrs.push("mandatory");
            }
            if (g.Attributes & 0x0000_0008) != 0 {
                attrs.push("owner");
            }
            if (g.Attributes & 0xC000_0000) == 0xC000_0000 {
                attrs.push("logon_id");
            }
            if (g.Attributes & 0x0000_0010) != 0 {
                attrs.push("deny_only");
            }
            groups.push(GroupInfo {
                account,
                sid,
                attributes: attrs,
            });
        }
    }

    Ok(TokenDetail {
        pid,
        user,
        user_sid,
        integrity,
        integrity_rid,
        elevated,
        elevation_type,
        session_id,
        app_container,
        privileges,
        groups,
    })
}

pub fn list_modules(pid: u32) -> Result<Vec<ModuleInfo>, WIN32_ERROR> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }
        .map_err(|_| last_win32_error())?;
    let snap_guard = WinHandle(snap);

    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Module32FirstW(snap_guard.0, &mut entry) }.is_err() {
        return Err(last_win32_error());
    }

    let mut modules = Vec::new();
    loop {
        modules.push(ModuleInfo {
            name: from_wide_slice(&entry.szModule),
            base: entry.modBaseAddr as u64,
            size: entry.modBaseSize,
            path: from_wide_slice(&entry.szExePath),
        });
        if unsafe { Module32NextW(snap_guard.0, &mut entry) }.is_err() {
            break;
        }
    }

    Ok(modules)
}

// ---------------------------------------------------------------------------
// Kernel handle enumeration via ntdll!NtQuerySystemInformation + NtQueryObject
// ---------------------------------------------------------------------------

#[repr(C)]
struct UnicodeString {
    length: u16,
    max_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationEx {
    number_of_handles: usize,
    reserved: usize,
    handles: [SystemHandleTableEntryInfoEx; 1],
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
type NtQueryObjectFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const OBJECT_NAME_INFORMATION: u32 = 1;
const OBJECT_TYPE_INFORMATION: u32 = 2;

fn query_unicode_object_info(
    nt_query_object: NtQueryObjectFn,
    handle: HANDLE,
    info_class: u32,
) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let mut ret_len = 0u32;
    loop {
        let status = unsafe {
            nt_query_object(
                handle,
                info_class,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH
            && (ret_len as usize) > buf.len()
            && ret_len <= 65536
        {
            buf.resize((ret_len as usize) + 64, 0);
            continue;
        }
        if status < 0 {
            return None;
        }
        break;
    }
    let us = unsafe { &*buf.as_ptr().cast::<UnicodeString>() };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    let s = from_wide_slice(units);
    if s.is_empty() { None } else { Some(s) }
}

/// Fixed-size context shared with the raw Win32 worker thread.
/// Inside the request window, the worker performs only Win32 calls into `buf` (no Rust heap
/// allocations or locks), so `TerminateThread` on timeout cannot corrupt Rust allocator state.
struct FilePathWorkerCtx {
    start_event: HANDLE,
    done_event: HANDLE,
    target_handle: usize,
    out_len: u32,
    buf: [u16; 4096],
}

unsafe extern "system" fn file_path_worker_proc(param: *mut c_void) -> u32 {
    let ctx = unsafe { &mut *param.cast::<FilePathWorkerCtx>() };
    // Signal initialization complete.
    unsafe {
        let _ = SetEvent(ctx.done_event);
    }
    loop {
        let wait = unsafe { WaitForSingleObject(ctx.start_event, INFINITE) };
        if wait != WAIT_OBJECT_0 {
            break;
        }
        let h = HANDLE(ctx.target_handle as *mut c_void);
        let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0);
        ctx.out_len = unsafe { GetFinalPathNameByHandleW(h, &mut ctx.buf, flags) };
        unsafe {
            let _ = SetEvent(ctx.done_event);
        }
    }
    0
}

struct FilePathWorker {
    ctx: *mut FilePathWorkerCtx,
    thread: Option<HANDLE>,
}

// SAFETY: Access to `FilePathWorker` is serialized behind a static `Mutex`.
unsafe impl Send for FilePathWorker {}

impl FilePathWorker {
    fn new() -> Option<Self> {
        let start_event = unsafe { CreateEventW(None, false, false, PCWSTR::null()).ok()? };
        let done_event = unsafe { CreateEventW(None, false, false, PCWSTR::null()).ok()? };
        let ctx = Box::into_raw(Box::new(FilePathWorkerCtx {
            start_event,
            done_event,
            target_handle: 0,
            out_len: 0,
            buf: [0u16; 4096],
        }));
        Some(Self { ctx, thread: None })
    }

    fn ensure_thread(&mut self) -> bool {
        if self.thread.is_some() {
            return true;
        }
        let ctx = unsafe { &mut *self.ctx };
        unsafe {
            let _ = ResetEvent(ctx.start_event);
            let _ = ResetEvent(ctx.done_event);
        }
        let Ok(th) = (unsafe {
            CreateThread(
                None,
                32 * 1024,
                Some(file_path_worker_proc),
                Some(self.ctx.cast::<c_void>()),
                windows::Win32::System::Threading::THREAD_CREATION_FLAGS(0),
                None,
            )
        }) else {
            return false;
        };
        let init_wait = unsafe { WaitForSingleObject(ctx.done_event, 1000) };
        if init_wait != WAIT_OBJECT_0 {
            unsafe {
                let _ = TerminateThread(th, 1);
                let _ = WaitForSingleObject(th, INFINITE);
                let _ = CloseHandle(th);
            }
            return false;
        }
        self.thread = Some(th);
        true
    }

    fn query(&mut self, handle: HANDLE) -> Option<String> {
        if !self.ensure_thread() {
            return None;
        }
        let ctx = unsafe { &mut *self.ctx };
        ctx.target_handle = handle.0 as usize;
        ctx.out_len = 0;

        unsafe {
            let _ = SetEvent(ctx.start_event);
        }
        let wait = unsafe { WaitForSingleObject(ctx.done_event, 50) };
        if wait != WAIT_OBJECT_0 {
            if let Some(th) = self.thread.take() {
                unsafe {
                    let _ = TerminateThread(th, 1);
                    let _ = WaitForSingleObject(th, INFINITE);
                    let _ = CloseHandle(th);
                }
            }
            return None;
        }

        let len = ctx.out_len as usize;
        if len > 0 && len < ctx.buf.len() {
            let s = from_wide_slice(&ctx.buf[..len]);
            Some(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
        } else {
            None
        }
    }
}

/// Resolve a `File` handle path using a raw Win32 worker thread terminated on timeout (System Informer pattern).
fn resolve_file_handle_name(handle: HANDLE, granted_access: u32) -> Option<String> {
    if matches!(
        granted_access,
        0x0012_019F | 0x001A_019F | 0x0012_0189 | 0x0016_019F | 0x0010_0000
    ) {
        return None;
    }

    static WORKER: OnceLock<Mutex<Option<FilePathWorker>>> = OnceLock::new();
    let lock = WORKER.get_or_init(|| Mutex::new(FilePathWorker::new()));
    let mut guard = lock.lock().ok()?;
    guard.as_mut()?.query(handle)
}

/// Query a raw `SystemExtendedHandleInformation` snapshot buffer.
fn query_system_handles_raw() -> Result<Vec<u8>, String> {
    let ntdll_wide = to_wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }
        .map_err(|e| format!("failed to load ntdll.dll: {e}"))?;
    let qsi_ptr =
        unsafe { GetProcAddress(ntdll, PCSTR(c"NtQuerySystemInformation".as_ptr().cast())) }
            .ok_or_else(|| "NtQuerySystemInformation not found".to_string())?;
    let nt_qsi: NtQuerySystemInformationFn = unsafe { std::mem::transmute(qsi_ptr) };

    let mut buf = vec![0u8; 2 * 1024 * 1024];
    loop {
        let mut needed = 0u32;
        let status = unsafe {
            nt_qsi(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let next_len = (needed as usize).max(buf.len() * 2) + 65536;
            buf.resize(next_len, 0);
            continue;
        }
        if status < 0 {
            return Err(format!(
                "NtQuerySystemInformation failed (NTSTATUS {:#010X})",
                status as u32
            ));
        }
        return Ok(buf);
    }
}

pub struct HandleQueryOptions {
    pub pid: Option<u32>,
    pub type_filter: Option<String>,
    pub name_filter: Option<String>,
    pub resolve_files: bool,
}

pub fn list_handles(opts: &HandleQueryOptions) -> Result<Vec<HandleInfo>, String> {
    let ntdll_wide = to_wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }
        .map_err(|e| format!("failed to load ntdll.dll: {e}"))?;
    let qo_ptr = unsafe { GetProcAddress(ntdll, PCSTR(c"NtQueryObject".as_ptr().cast())) }
        .ok_or_else(|| "NtQueryObject not found".to_string())?;
    let nt_qo: NtQueryObjectFn = unsafe { std::mem::transmute(qo_ptr) };

    let buf = query_system_handles_raw()?;

    let proc_names: HashMap<u32, String> = list_process_ids_fast()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let self_pid = std::process::id();
    let current_proc = unsafe { GetCurrentProcess() };
    let mut proc_cache: HashMap<u32, Option<WinHandle>> = HashMap::new();
    // Pre-populate ObjectTypeIndex -> TypeName for all kernel object types without DuplicateHandle.
    let mut type_cache: HashMap<u16, String> = crate::win_util::kernel_object_types().clone();

    let type_needle = opts.type_filter.as_ref().map(|s| s.to_ascii_lowercase());
    let name_needle = opts.name_filter.as_ref().map(|s| s.to_ascii_lowercase());
    let resolve_files =
        opts.resolve_files || name_needle.is_some() || type_needle.as_deref() == Some("file");

    let header = unsafe { &*buf.as_ptr().cast::<SystemHandleInformationEx>() };
    let count = header.number_of_handles;
    let base_ptr = header.handles.as_ptr();

    let mut out = Vec::new();
    for i in 0..count {
        let entry = unsafe { &*base_ptr.add(i) };
        let entry_pid = entry.unique_process_id as u32;
        if let Some(want_pid) = opts.pid {
            if entry_pid != want_pid {
                continue;
            }
        }

        // Fast-path skip when type index is already known not to match `--type`.
        if let Some(ref want_type) = type_needle {
            if let Some(cached_ty) = type_cache.get(&entry.object_type_index) {
                if !cached_ty.eq_ignore_ascii_case(want_type) {
                    continue;
                }
            }
        }

        let is_self = entry_pid == self_pid;
        let mut dup_guard: Option<WinHandle> = None;
        let inspect_handle = if is_self {
            Some(HANDLE(entry.handle_value as *mut c_void))
        } else {
            let src = proc_cache.entry(entry_pid).or_insert_with(|| {
                unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, entry_pid) }
                    .ok()
                    .map(WinHandle)
            });
            if let Some(src_proc) = src.as_ref() {
                let mut dup = HANDLE::default();
                let ok = unsafe {
                    DuplicateHandle(
                        src_proc.0,
                        HANDLE(entry.handle_value as *mut c_void),
                        current_proc,
                        &mut dup,
                        0,
                        false,
                        DUPLICATE_HANDLE_OPTIONS(0),
                    )
                };
                if ok.is_ok() {
                    dup_guard = Some(WinHandle(dup));
                    Some(dup)
                } else {
                    None
                }
            } else {
                None
            }
        };

        let obj_type = if let Some(cached) = type_cache.get(&entry.object_type_index) {
            cached.clone()
        } else if let Some(h) = inspect_handle {
            if let Some(ty) = query_unicode_object_info(nt_qo, h, OBJECT_TYPE_INFORMATION) {
                type_cache.insert(entry.object_type_index, ty.clone());
                ty
            } else {
                format!("Type({})", entry.object_type_index)
            }
        } else {
            format!("Type({})", entry.object_type_index)
        };

        if let Some(ref want_type) = type_needle {
            if !obj_type.eq_ignore_ascii_case(want_type) {
                drop(dup_guard);
                continue;
            }
        }

        let name = match inspect_handle {
            Some(h) if obj_type == "File" => {
                if resolve_files {
                    resolve_file_handle_name(h, entry.granted_access)
                } else {
                    None
                }
            }
            Some(h) => query_unicode_object_info(nt_qo, h, OBJECT_NAME_INFORMATION),
            None => None,
        };
        drop(dup_guard);

        if let Some(ref needle) = name_needle {
            let matched = name
                .as_ref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(needle));
            if !matched {
                continue;
            }
        }

        let process = proc_names.get(&entry_pid).cloned().unwrap_or_default();

        out.push(HandleInfo {
            pid: entry_pid,
            process,
            handle: entry.handle_value as u64,
            obj_type,
            access: entry.granted_access,
            object: entry.object as u64,
            name,
        });
    }

    Ok(out)
}

/// Verify `(pid, handle_val)` still exists in a fresh kernel snapshot and matches any expected
/// object address, type, and (when unelevated / object address is 0) live handle name before
/// closing it with `DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)`.
pub fn close_remote_handle(
    pid: u32,
    handle_val: u64,
    expected_object: Option<u64>,
    expected_type: Option<&str>,
    expected_name: Option<&str>,
) -> Result<(), String> {
    if pid == std::process::id() {
        return Err("refusing to close a handle in the plugin's own process".into());
    }

    let snap = query_system_handles_raw()?;
    let header = unsafe { &*snap.as_ptr().cast::<SystemHandleInformationEx>() };
    let count = header.number_of_handles;
    let base_ptr = header.handles.as_ptr();
    let types = crate::win_util::kernel_object_types();

    let mut found = None;
    for i in 0..count {
        let entry = unsafe { &*base_ptr.add(i) };
        if entry.unique_process_id == pid as usize && entry.handle_value == handle_val as usize {
            found = Some((
                entry.object as u64,
                entry.object_type_index,
                entry.granted_access,
            ));
            break;
        }
    }

    let Some((live_obj, live_type_idx, granted_access)) = found else {
        return Err(format!(
            "handle {handle_val:#X} no longer exists in PID {pid}"
        ));
    };

    let obj_verified = match expected_object {
        Some(want_obj) if want_obj != 0 && live_obj != 0 => {
            if live_obj != want_obj {
                return Err(format!(
                    "handle {handle_val:#X} in PID {pid} was reused (expected object {want_obj:#018X}, found {live_obj:#018X})"
                ));
            }
            true
        }
        _ => false,
    };

    let live_type = types.get(&live_type_idx).map(String::as_str);
    if let Some(want_type) = expected_type {
        if let Some(lt) = live_type {
            if !lt.eq_ignore_ascii_case(want_type) {
                return Err(format!(
                    "handle {handle_val:#X} in PID {pid} type changed (expected '{want_type}', found '{lt}')"
                ));
            }
        }
    }

    let proc_raw = unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }
        .map_err(|e| format!("failed to open PID {pid} with PROCESS_DUP_HANDLE: {e}"))?;
    let proc_guard = WinHandle(proc_raw);

    // Unelevated, the kernel zeros `entry.object`. Re-resolve and compare the live name when available.
    if !obj_verified {
        if let Some(want_name) = expected_name {
            let current_proc = unsafe { GetCurrentProcess() };
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_guard.0,
                    HANDLE(handle_val as *mut c_void),
                    current_proc,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_HANDLE_OPTIONS(0),
                )
            };
            if dup_ok.is_ok() {
                let dup_guard = WinHandle(dup);
                let live_name = if live_type == Some("File") {
                    resolve_file_handle_name(dup_guard.0, granted_access)
                } else {
                    let ntdll_wide = to_wide("ntdll.dll");
                    unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }
                        .ok()
                        .and_then(|ntdll| unsafe {
                            GetProcAddress(ntdll, PCSTR(c"NtQueryObject".as_ptr().cast()))
                        })
                        .and_then(|p| {
                            let nt_qo: NtQueryObjectFn = unsafe { std::mem::transmute(p) };
                            query_unicode_object_info(nt_qo, dup_guard.0, OBJECT_NAME_INFORMATION)
                        })
                };
                if live_name.as_deref() != Some(want_name) {
                    return Err(format!(
                        "handle {handle_val:#X} in PID {pid} name changed (expected '{want_name}', found '{}')",
                        live_name.as_deref().unwrap_or("<none>")
                    ));
                }
            }
        }
    }

    let ok = unsafe {
        DuplicateHandle(
            proc_guard.0,
            HANDLE(handle_val as *mut c_void),
            HANDLE::default(),
            std::ptr::null_mut(),
            0,
            false,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
    if ok.is_err() {
        let code = last_win32_error();
        let err = windows::core::Error::from(code);
        return Err(format!(
            "DuplicateHandle(DUPLICATE_CLOSE_SOURCE) failed (Win32 error {}: {})",
            code.0,
            err.message()
        ));
    }
    Ok(())
}
