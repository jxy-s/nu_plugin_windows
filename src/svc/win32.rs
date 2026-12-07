use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATE, ENUM_SERVICE_STATUS_PROCESSW,
    ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatusEx, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO,
    SERVICE_ACCEPT_HARDWAREPROFILECHANGE, SERVICE_ACCEPT_NETBINDCHANGE, SERVICE_ACCEPT_PARAMCHANGE,
    SERVICE_ACCEPT_PAUSE_CONTINUE, SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_PRESHUTDOWN,
    SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ACTIVE,
    SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_DISABLED,
    SERVICE_DRIVER, SERVICE_ERROR_CRITICAL, SERVICE_ERROR_IGNORE, SERVICE_ERROR_NORMAL,
    SERVICE_ERROR_SEVERE, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_INACTIVE, SERVICE_KERNEL_DRIVER,
    SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_START_TYPE, SERVICE_STATE_ALL,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_SYSTEM_START, SERVICE_WIN32,
    SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS, StartServiceW,
};
use windows::core::{PCWSTR, PWSTR, Result};

use crate::win_util::{AlignedBuf, to_wide};

/// RAII wrapper around a Win32 `SC_HANDLE`.
pub struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ServiceFilter {
    Win32,
    Drivers,
    All,
}

impl ServiceFilter {
    fn to_raw(self) -> ENUM_SERVICE_TYPE {
        match self {
            Self::Win32 => SERVICE_WIN32,
            Self::Drivers => SERVICE_DRIVER,
            Self::All => SERVICE_WIN32 | SERVICE_DRIVER,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum StateFilter {
    Active,
    Inactive,
    All,
}

impl StateFilter {
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "active" | "running" => Ok(Self::Active),
            "inactive" | "stopped" => Ok(Self::Inactive),
            "all" => Ok(Self::All),
            other => Err(format!(
                "invalid --state '{other}'; expected 'active', 'inactive', or 'all'"
            )),
        }
    }

    fn to_raw(self) -> ENUM_SERVICE_STATE {
        match self {
            Self::Active => SERVICE_ACTIVE,
            Self::Inactive => SERVICE_INACTIVE,
            Self::All => SERVICE_STATE_ALL,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceSummary {
    pub name: String,
    pub display_name: String,
    pub state: &'static str,
    pub start_type: Option<&'static str>,
    pub pid: Option<u32>,
    pub service_type: String,
    pub account: Option<String>,
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServiceDetail {
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub state: &'static str,
    pub start_type: Option<&'static str>,
    pub delayed_auto_start: Option<bool>,
    pub error_control: Option<&'static str>,
    pub service_type: String,
    pub pid: Option<u32>,
    pub account: Option<String>,
    pub binary_path: Option<String>,
    pub load_order_group: Option<String>,
    pub dependencies: Vec<String>,
    pub controls_accepted: Vec<&'static str>,
    pub win32_exit_code: u32,
    pub service_exit_code: u32,
}

fn open_scm(access: u32) -> Result<ScHandle> {
    let handle = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access)? };
    Ok(ScHandle(handle))
}

fn open_service(scm: &ScHandle, name: &str, access: u32) -> Result<ScHandle> {
    let wide = to_wide(name);
    let handle = unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), access)? };
    Ok(ScHandle(handle))
}

unsafe fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { ptr.to_string().unwrap_or_default() }
}

unsafe fn pwstr_to_opt_string(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { ptr.to_string().unwrap_or_default() };
    if s.is_empty() { None } else { Some(s) }
}

unsafe fn decode_double_nul_wide(ptr: PWSTR) -> Vec<String> {
    if ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = ptr.0;
    loop {
        let mut len = 0usize;
        while unsafe { *cur.add(len) } != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        let slice = unsafe { std::slice::from_raw_parts(cur, len) };
        out.push(String::from_utf16_lossy(slice));
        cur = unsafe { cur.add(len + 1) };
    }
    out
}

pub fn state_to_str(state: SERVICE_STATUS_CURRENT_STATE) -> &'static str {
    match state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "start_pending",
        SERVICE_STOP_PENDING => "stop_pending",
        SERVICE_RUNNING => "running",
        SERVICE_CONTINUE_PENDING => "continue_pending",
        SERVICE_PAUSE_PENDING => "pause_pending",
        SERVICE_PAUSED => "paused",
        _ => "unknown",
    }
}

fn start_type_to_str(st: SERVICE_START_TYPE) -> &'static str {
    match st {
        SERVICE_BOOT_START => "boot",
        SERVICE_SYSTEM_START => "system",
        SERVICE_AUTO_START => "auto",
        SERVICE_DEMAND_START => "manual",
        SERVICE_DISABLED => "disabled",
        _ => "unknown",
    }
}

fn error_control_to_str(ec: u32) -> &'static str {
    if ec == SERVICE_ERROR_IGNORE.0 {
        "ignore"
    } else if ec == SERVICE_ERROR_NORMAL.0 {
        "normal"
    } else if ec == SERVICE_ERROR_SEVERE.0 {
        "severe"
    } else if ec == SERVICE_ERROR_CRITICAL.0 {
        "critical"
    } else {
        "unknown"
    }
}

fn service_type_to_string(flags: ENUM_SERVICE_TYPE) -> String {
    let mut parts = Vec::new();
    let raw = flags.0;
    if raw & SERVICE_KERNEL_DRIVER.0 != 0 {
        parts.push("kernel_driver");
    }
    if raw & SERVICE_FILE_SYSTEM_DRIVER.0 != 0 {
        parts.push("file_system_driver");
    }
    if raw & SERVICE_WIN32_OWN_PROCESS.0 != 0 {
        parts.push("win32_own_process");
    }
    if raw & SERVICE_WIN32_SHARE_PROCESS.0 != 0 {
        parts.push("win32_share_process");
    }
    const SERVICE_INTERACTIVE_PROCESS_FLAG: u32 = 0x0000_0100;
    if raw & SERVICE_INTERACTIVE_PROCESS_FLAG != 0 {
        parts.push("interactive");
    }
    if parts.is_empty() {
        format!("other({raw:#x})")
    } else {
        parts.join("|")
    }
}

fn controls_accepted_list(mask: u32) -> Vec<&'static str> {
    let table: &[(u32, &str)] = &[
        (SERVICE_ACCEPT_STOP, "stop"),
        (SERVICE_ACCEPT_PAUSE_CONTINUE, "pause_continue"),
        (SERVICE_ACCEPT_SHUTDOWN, "shutdown"),
        (SERVICE_ACCEPT_PARAMCHANGE, "param_change"),
        (SERVICE_ACCEPT_NETBINDCHANGE, "netbind_change"),
        (
            SERVICE_ACCEPT_HARDWAREPROFILECHANGE,
            "hardware_profile_change",
        ),
        (SERVICE_ACCEPT_POWEREVENT, "power_event"),
        (SERVICE_ACCEPT_SESSIONCHANGE, "session_change"),
        (SERVICE_ACCEPT_PRESHUTDOWN, "preshutdown"),
    ];
    table
        .iter()
        .filter_map(|&(bit, name)| if mask & bit != 0 { Some(name) } else { None })
        .collect()
}

struct RawConfig {
    display_name: Option<String>,
    start_type: &'static str,
    error_control: &'static str,
    binary_path: Option<String>,
    account: Option<String>,
    load_order_group: Option<String>,
    dependencies: Vec<String>,
}

fn query_config(svc: &ScHandle) -> Result<RawConfig> {
    let mut needed = 0u32;
    let first = unsafe { QueryServiceConfigW(svc.0, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(err);
    }

    let mut buf = AlignedBuf::new_bytes(needed as usize);
    unsafe {
        QueryServiceConfigW(
            svc.0,
            Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
            needed,
            &mut needed,
        )?;
    }

    let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    Ok(RawConfig {
        display_name: unsafe { pwstr_to_opt_string(cfg.lpDisplayName) },
        start_type: start_type_to_str(cfg.dwStartType),
        error_control: error_control_to_str(cfg.dwErrorControl.0),
        binary_path: unsafe { pwstr_to_opt_string(cfg.lpBinaryPathName) },
        account: unsafe { pwstr_to_opt_string(cfg.lpServiceStartName) },
        load_order_group: unsafe { pwstr_to_opt_string(cfg.lpLoadOrderGroup) },
        dependencies: unsafe { decode_double_nul_wide(cfg.lpDependencies) },
    })
}

fn query_description(svc: &ScHandle) -> Option<String> {
    let mut needed = 0u32;
    let first =
        unsafe { QueryServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, None, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return None;
    }
    if needed == 0 {
        return None;
    }
    let mut buf = AlignedBuf::new_bytes(needed as usize);
    unsafe {
        QueryServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some(buf.as_bytes_mut()),
            &mut needed,
        )
        .ok()?;
    }
    let desc = unsafe { &*buf.as_ptr().cast::<SERVICE_DESCRIPTIONW>() };
    unsafe { pwstr_to_opt_string(desc.lpDescription) }
}

fn query_delayed_auto_start(svc: &ScHandle) -> Option<bool> {
    let mut needed = 0u32;
    let mut buf = AlignedBuf::new_bytes(std::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>());
    unsafe {
        QueryServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(buf.as_bytes_mut()),
            &mut needed,
        )
        .ok()?;
    }
    let info = unsafe { &*buf.as_ptr().cast::<SERVICE_DELAYED_AUTO_START_INFO>() };
    Some(info.fDelayedAutostart.as_bool())
}

fn query_status_process(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS> {
    let mut needed = 0u32;
    let mut buf = AlignedBuf::new_bytes(std::mem::size_of::<SERVICE_STATUS_PROCESS>());
    unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            Some(buf.as_bytes_mut()),
            &mut needed,
        )?;
    }
    let status = unsafe { *buf.as_ptr().cast::<SERVICE_STATUS_PROCESS>() };
    Ok(status)
}

pub fn list_services(filter: ServiceFilter, state: StateFilter) -> Result<Vec<ServiceSummary>> {
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;

    let first = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            filter.to_raw(),
            state.to_raw(),
            None,
            &mut needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if let Err(err) = first
        && err.code() != ERROR_MORE_DATA.to_hresult()
    {
        return Err(err);
    }

    let mut buf = AlignedBuf::new_bytes((needed as usize).max(4096));
    let mut entries = Vec::new();
    resume = 0;

    loop {
        returned = 0;
        needed = 0;
        let res = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                filter.to_raw(),
                state.to_raw(),
                Some(buf.as_bytes_mut()),
                &mut needed,
                &mut returned,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };

        let more = match res {
            Ok(()) => false,
            Err(err) if err.code() == ERROR_MORE_DATA.to_hresult() => true,
            Err(err) => return Err(err),
        };

        let slice = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                returned as usize,
            )
        };

        for item in slice {
            let name = unsafe { pwstr_to_string(item.lpServiceName) };
            let display_name = unsafe { pwstr_to_string(item.lpDisplayName) };
            let st = item.ServiceStatusProcess;
            let pid = if st.dwProcessId == 0 {
                None
            } else {
                Some(st.dwProcessId)
            };

            let cfg = open_service(&scm, &name, SERVICE_QUERY_CONFIG)
                .ok()
                .and_then(|h| query_config(&h).ok());

            let (start_type, account, binary_path) = match cfg {
                Some(c) => (Some(c.start_type), c.account, c.binary_path),
                None => (None, None, None),
            };

            entries.push(ServiceSummary {
                name,
                display_name,
                state: state_to_str(st.dwCurrentState),
                start_type,
                pid,
                service_type: service_type_to_string(st.dwServiceType),
                account,
                binary_path,
            });
        }

        if !more {
            break;
        }
    }

    Ok(entries)
}

/// Fast service name + display name + state enumeration without opening per-service configs (for tab completion).
pub fn list_service_names_fast() -> Result<Vec<(String, String, &'static str)>> {
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;

    let first = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if let Err(err) = first
        && err.code() != ERROR_MORE_DATA.to_hresult()
    {
        return Err(err);
    }

    let mut buf = AlignedBuf::new_bytes((needed as usize).max(4096));
    let mut out = Vec::new();
    resume = 0;

    loop {
        returned = 0;
        needed = 0;
        let res = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(buf.as_bytes_mut()),
                &mut needed,
                &mut returned,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        let more = match res {
            Ok(()) => false,
            Err(err) if err.code() == ERROR_MORE_DATA.to_hresult() => true,
            Err(err) => return Err(err),
        };
        let slice = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                returned as usize,
            )
        };
        for item in slice {
            let name = unsafe { pwstr_to_string(item.lpServiceName) };
            let display = unsafe { pwstr_to_string(item.lpDisplayName) };
            let state = state_to_str(item.ServiceStatusProcess.dwCurrentState);
            out.push((name, display, state));
        }
        if !more {
            break;
        }
    }

    Ok(out)
}

pub fn get_service(name: &str) -> Result<ServiceDetail> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(&scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?;
    let status = query_status_process(&svc)?;
    let cfg = query_config(&svc).ok();
    let description = query_description(&svc);
    let delayed_auto_start = query_delayed_auto_start(&svc);

    let pid = if status.dwProcessId == 0 {
        None
    } else {
        Some(status.dwProcessId)
    };

    let (
        display_name,
        start_type,
        error_control,
        binary_path,
        account,
        load_order_group,
        dependencies,
    ) = match cfg {
        Some(c) => (
            c.display_name.unwrap_or_else(|| name.to_string()),
            Some(c.start_type),
            Some(c.error_control),
            c.binary_path,
            c.account,
            c.load_order_group,
            c.dependencies,
        ),
        None => (name.to_string(), None, None, None, None, None, Vec::new()),
    };

    Ok(ServiceDetail {
        name: name.to_string(),
        display_name,
        description,
        state: state_to_str(status.dwCurrentState),
        start_type,
        delayed_auto_start,
        error_control,
        service_type: service_type_to_string(status.dwServiceType),
        pid,
        account,
        binary_path,
        load_order_group,
        dependencies,
        controls_accepted: controls_accepted_list(status.dwControlsAccepted),
        win32_exit_code: status.dwWin32ExitCode,
        service_exit_code: status.dwServiceSpecificExitCode,
    })
}

fn check_wait_transition(
    current: SERVICE_STATUS_CURRENT_STATE,
    target: SERVICE_STATUS_CURRENT_STATE,
    saw_pending: bool,
) -> std::result::Result<bool, String> {
    if current == target {
        return Ok(true);
    }
    if saw_pending {
        if target == SERVICE_RUNNING && current == SERVICE_STOPPED {
            return Err("service transitioned to 'stopped' while waiting for 'running'".into());
        }
        if target == SERVICE_STOPPED && current == SERVICE_RUNNING {
            return Err("service returned to 'running' while waiting for 'stopped'".into());
        }
    }
    Ok(false)
}

fn wait_for_state(
    svc: &ScHandle,
    target: SERVICE_STATUS_CURRENT_STATE,
    timeout: Duration,
) -> std::result::Result<SERVICE_STATUS_PROCESS, String> {
    let deadline = Instant::now() + timeout;
    let mut saw_pending = false;
    loop {
        let st = query_status_process(svc).map_err(|e| e.to_string())?;
        if matches!(
            st.dwCurrentState,
            SERVICE_START_PENDING
                | SERVICE_STOP_PENDING
                | SERVICE_CONTINUE_PENDING
                | SERVICE_PAUSE_PENDING
        ) {
            saw_pending = true;
        }
        if check_wait_transition(st.dwCurrentState, target, saw_pending)? {
            return Ok(st);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for state '{}' (current state: '{}')",
                state_to_str(target),
                state_to_str(st.dwCurrentState)
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn start_service(
    name: &str,
    args: &[String],
    wait: bool,
    timeout: Duration,
) -> std::result::Result<ServiceDetail, String> {
    let scm = open_scm(SC_MANAGER_CONNECT).map_err(|e| e.to_string())?;
    let svc = open_service(
        &scm,
        name,
        SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
    )
    .map_err(|e| e.to_string())?;

    let wide_args: Vec<Vec<u16>> = args.iter().map(|s| to_wide(s)).collect();
    let ptrs: Vec<PCWSTR> = wide_args.iter().map(|w| PCWSTR(w.as_ptr())).collect();
    let arg_slice = if ptrs.is_empty() {
        None
    } else {
        Some(ptrs.as_slice())
    };

    unsafe {
        StartServiceW(svc.0, arg_slice).map_err(|e| e.to_string())?;
    }

    if wait {
        wait_for_state(&svc, SERVICE_RUNNING, timeout)?;
    }

    get_service(name).map_err(|e| e.to_string())
}

pub fn stop_service(
    name: &str,
    wait: bool,
    timeout: Duration,
) -> std::result::Result<ServiceDetail, String> {
    let scm = open_scm(SC_MANAGER_CONNECT).map_err(|e| e.to_string())?;
    let svc = open_service(
        &scm,
        name,
        SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
    )
    .map_err(|e| e.to_string())?;

    let mut status = SERVICE_STATUS::default();
    unsafe {
        ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status).map_err(|e| e.to_string())?;
    }

    if wait {
        wait_for_state(&svc, SERVICE_STOPPED, timeout)?;
    }

    get_service(name).map_err(|e| e.to_string())
}

pub fn restart_service(
    name: &str,
    timeout: Duration,
) -> std::result::Result<ServiceDetail, String> {
    let scm = open_scm(SC_MANAGER_CONNECT).map_err(|e| e.to_string())?;
    let svc = open_service(
        &scm,
        name,
        SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
    )
    .map_err(|e| e.to_string())?;

    let st = query_status_process(&svc).map_err(|e| e.to_string())?;
    if st.dwCurrentState == SERVICE_STOP_PENDING {
        wait_for_state(&svc, SERVICE_STOPPED, timeout)?;
    } else if st.dwCurrentState != SERVICE_STOPPED {
        if st.dwCurrentState == SERVICE_START_PENDING {
            wait_for_state(&svc, SERVICE_RUNNING, timeout)?;
        }
        let mut out = SERVICE_STATUS::default();
        unsafe {
            ControlService(svc.0, SERVICE_CONTROL_STOP, &mut out).map_err(|e| e.to_string())?;
        }
        wait_for_state(&svc, SERVICE_STOPPED, timeout)?;
    }

    unsafe {
        StartServiceW(svc.0, None).map_err(|e| e.to_string())?;
    }
    wait_for_state(&svc, SERVICE_RUNNING, timeout)?;

    get_service(name).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_transition_detects_target_and_failure() {
        assert_eq!(
            check_wait_transition(SERVICE_RUNNING, SERVICE_RUNNING, false),
            Ok(true)
        );
        assert_eq!(
            check_wait_transition(SERVICE_START_PENDING, SERVICE_RUNNING, true),
            Ok(false)
        );
        assert!(check_wait_transition(SERVICE_STOPPED, SERVICE_RUNNING, true).is_err());
        assert!(check_wait_transition(SERVICE_RUNNING, SERVICE_STOPPED, true).is_err());
    }
}
