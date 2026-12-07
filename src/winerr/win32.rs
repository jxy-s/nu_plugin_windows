use std::ffi::c_void;

use windows::Win32::Foundation::{ERROR_MR_MID_NOT_FOUND, FreeLibrary, HMODULE};
use windows::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_FROM_HMODULE, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
    FormatMessageW,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_AS_DATAFILE, LoadLibraryExW,
};
use windows::core::{PCSTR, PCWSTR, PWSTR};

use crate::win_util::to_wide;

/// RAII wrapper around a dynamically loaded datafile `HMODULE`.
struct LoadedModule(HMODULE);

impl Drop for LoadedModule {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

fn load_datafile_module(name: &str) -> Option<LoadedModule> {
    let wide = to_wide(name);
    let handle =
        unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_AS_DATAFILE).ok()? };
    Some(LoadedModule(handle))
}

fn get_ntdll_handle() -> Option<HMODULE> {
    let wide = to_wide("ntdll.dll");
    unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())).ok() }
}

/// Call `ntdll!RtlNtStatusToDosError` dynamically to map an NTSTATUS to its Win32 equivalent.
pub fn ntstatus_to_win32(status: u32) -> Option<u32> {
    let ntdll = get_ntdll_handle()?;
    let proc = unsafe { GetProcAddress(ntdll, PCSTR(c"RtlNtStatusToDosError".as_ptr().cast()))? };
    let func: unsafe extern "system" fn(i32) -> u32 = unsafe { std::mem::transmute(proc) };
    let dos = unsafe { func(status as i32) };
    if dos == ERROR_MR_MID_NOT_FOUND.0 {
        None
    } else {
        Some(dos)
    }
}

fn format_message(
    flags: windows::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_OPTIONS,
    source: Option<*const c_void>,
    code: u32,
) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let len = unsafe {
        FormatMessageW(
            flags,
            source,
            code,
            0,
            PWSTR(buf.as_mut_ptr()),
            buf.len() as u32,
            None,
        )
    };
    if len == 0 {
        return None;
    }
    let msg = String::from_utf16_lossy(&buf[..len as usize]);
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn format_system(code: u32) -> Option<String> {
    format_message(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        None,
        code,
    )
}

fn format_from_hmodule(module: HMODULE, code: u32) -> Option<String> {
    format_message(
        FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
        Some(module.0 as *const c_void),
        code,
    )
}

fn format_from_dll(dll_name: &str, code: u32) -> Option<String> {
    let loaded = load_datafile_module(dll_name)?;
    format_from_hmodule(loaded.0, code)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Win32,
    HResult,
    NtStatus,
}

impl ErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::HResult => "hresult",
            Self::NtStatus => "ntstatus",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecodedError {
    pub raw: u32,
    pub kind: ErrorKind,
    pub severity: &'static str,
    pub facility: Option<u32>,
    pub facility_name: Option<&'static str>,
    pub code: u32,
    pub win32_equiv: Option<u32>,
    pub source: Option<String>,
    pub message: Option<String>,
}

pub fn load_custom_module(name: &str) -> Result<(), String> {
    if load_datafile_module(name).is_some() {
        Ok(())
    } else {
        Err(format!("failed to load module '{name}'"))
    }
}

/// Parse an error code string in hex (`0x...`, or 8-digit hex HRESULT/NTSTATUS like `80070005`/`C0000022`),
/// signed decimal, or unsigned decimal.
pub fn parse_code_str(raw: &str) -> Result<u32, String> {
    let s = raw.trim().replace('_', "");
    if s.is_empty() {
        return Err("error code cannot be empty".into());
    }

    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex error code '{raw}'"));
    }

    if let Some(rest) = s.strip_prefix('-') {
        let signed = format!("-{rest}")
            .parse::<i32>()
            .map_err(|_| format!("invalid signed error code '{raw}'"))?;
        return Ok(signed as u32);
    }

    // 8-digit hex strings starting with 8/9/A-F (e.g. "80070005", "C0000022") are HRESULT/NTSTATUS hex.
    if s.len() == 8
        && s.chars().all(|c| c.is_ascii_hexdigit())
        && matches!(s.as_bytes()[0], b'8' | b'9' | b'a'..=b'f' | b'A'..=b'F')
        && let Ok(val) = u32::from_str_radix(&s, 16)
    {
        return Ok(val);
    }

    if let Ok(val) = s.parse::<u32>() {
        return Ok(val);
    }

    if s.chars().all(|c| c.is_ascii_hexdigit())
        && let Ok(val) = u32::from_str_radix(&s, 16)
    {
        return Ok(val);
    }

    Err(format!(
        "could not parse '{raw}' as a 32-bit error code (expected decimal, signed int, or 0x hex)"
    ))
}

pub fn decode_win32(raw: u32, custom_module: Option<&str>) -> DecodedError {
    let (source, message) = if let Some(dll) = custom_module {
        match format_from_dll(dll, raw) {
            Some(msg) => (Some(dll.to_string()), Some(msg)),
            None => (None, None),
        }
    } else if let Some(msg) = format_system(raw) {
        (Some("system".into()), Some(msg))
    } else if (12000..=12199).contains(&raw) {
        match format_from_dll("winhttp.dll", raw) {
            Some(msg) => (Some("winhttp.dll".into()), Some(msg)),
            None => (None, None),
        }
    } else if (2100..=2999).contains(&raw) {
        match format_from_dll("netmsg.dll", raw) {
            Some(msg) => (Some("netmsg.dll".into()), Some(msg)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let severity = if raw == 0 { "success" } else { "error" };

    DecodedError {
        raw,
        kind: ErrorKind::Win32,
        severity,
        facility: None,
        facility_name: None,
        code: raw,
        win32_equiv: Some(raw),
        source,
        message,
    }
}

pub fn decode_hresult(raw: u32, custom_module: Option<&str>) -> DecodedError {
    let is_error = (raw & 0x8000_0000) != 0;
    let is_nt_wrapped = (raw & 0x1000_0000) != 0;
    let facility = (raw >> 16) & 0x07FF;
    let code = raw & 0xFFFF;
    let severity = if is_error { "error" } else { "success" };

    let win32_equiv = if facility == 7 {
        Some(code)
    } else if is_nt_wrapped {
        ntstatus_to_win32(raw & !0x1000_0000)
    } else {
        None
    };

    let (source, message) = if let Some(dll) = custom_module {
        match format_from_dll(dll, raw) {
            Some(msg) => (Some(dll.to_string()), Some(msg)),
            None => (None, None),
        }
    } else if let Some(msg) = format_system(raw) {
        (Some("system".into()), Some(msg))
    } else if facility == 7 {
        // Fallback for FACILITY_WIN32 HRESULTs wrapping WinHTTP (12000..=12199) or NetMsg (2100..=2999).
        let w = decode_win32(code, None);
        (w.source, w.message)
    } else if is_nt_wrapped {
        let unwrapped = raw & !0x1000_0000;
        match get_ntdll_handle().and_then(|h| format_from_hmodule(h, unwrapped)) {
            Some(msg) => (Some("ntdll.dll".into()), Some(msg)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let facility_name = if is_nt_wrapped {
        Some("FACILITY_NT_BIT")
    } else {
        hresult_facility_name(facility)
    };

    DecodedError {
        raw,
        kind: ErrorKind::HResult,
        severity,
        facility: Some(facility),
        facility_name,
        code,
        win32_equiv,
        source,
        message,
    }
}

pub fn decode_ntstatus(raw: u32, custom_module: Option<&str>) -> DecodedError {
    let sev_bits = (raw >> 30) & 0x3;
    let severity = match sev_bits {
        0 => "success",
        1 => "info",
        2 => "warning",
        3 => "error",
        _ => unreachable!(),
    };
    let facility = (raw >> 16) & 0x0FFF;
    let code = raw & 0xFFFF;
    let win32_equiv = ntstatus_to_win32(raw);

    let (source, message) = if let Some(dll) = custom_module {
        match format_from_dll(dll, raw) {
            Some(msg) => (Some(dll.to_string()), Some(msg)),
            None => (None, None),
        }
    } else if let Some(msg) = get_ntdll_handle().and_then(|h| format_from_hmodule(h, raw)) {
        (Some("ntdll.dll".into()), Some(msg))
    } else {
        (None, None)
    };

    DecodedError {
        raw,
        kind: ErrorKind::NtStatus,
        severity,
        facility: Some(facility),
        facility_name: ntstatus_facility_name(facility),
        code,
        win32_equiv,
        source,
        message,
    }
}

/// Auto-detect whether `raw` is Win32, HRESULT, or NTSTATUS and decode it.
pub fn decode_auto(raw: u32, custom_module: Option<&str>) -> DecodedError {
    if raw <= 0xFFFF {
        let w = decode_win32(raw, custom_module);
        if w.message.is_some() {
            return w;
        }
        return w;
    }

    let top_nibble = raw & 0xF000_0000;

    // 0xCxxxxxxx (NTSTATUS error) and 0x4xxxxxxx (NTSTATUS info)
    if top_nibble == 0xC000_0000 || top_nibble == 0x4000_0000 {
        let nt = decode_ntstatus(raw, custom_module);
        if nt.message.is_some() {
            return nt;
        }
        let hr = decode_hresult(raw, custom_module);
        if hr.message.is_some() {
            return hr;
        }
        return nt;
    }

    // 0xDxxxxxxx / 0x9xxxxxxx (HRESULT with FACILITY_NT_BIT set)
    if (raw & 0x8000_0000) != 0 && (raw & 0x1000_0000) != 0 {
        return decode_hresult(raw, custom_module);
    }

    // 0x8xxxxxxx (HRESULT error or NTSTATUS warning like STATUS_BUFFER_OVERFLOW 0x80000005)
    if (raw & 0x8000_0000) != 0 {
        let facility = (raw >> 16) & 0x07FF;
        if facility == 7 {
            return decode_hresult(raw, custom_module);
        }
        // 0x8000_0000..=0x8000_0FFF are standard NTSTATUS warnings (e.g. STATUS_BUFFER_OVERFLOW 0x80000005).
        if (raw & 0xFFFF_F000) == 0x8000_0000 {
            let nt = decode_ntstatus(raw, custom_module);
            if nt.message.is_some() {
                return nt;
            }
        }
        let hr = decode_hresult(raw, custom_module);
        if hr.message.is_some() {
            return hr;
        }
        let nt = decode_ntstatus(raw, custom_module);
        if nt.message.is_some() {
            return nt;
        }
        return hr;
    }

    // Fallback for other values: try system Win32, then HRESULT, then NTSTATUS.
    let w = decode_win32(raw, custom_module);
    if w.message.is_some() {
        return w;
    }
    let hr = decode_hresult(raw, custom_module);
    if hr.message.is_some() {
        return hr;
    }
    let nt = decode_ntstatus(raw, custom_module);
    if nt.message.is_some() {
        return nt;
    }
    w
}

fn hresult_facility_name(facility: u32) -> Option<&'static str> {
    match facility {
        0 => Some("FACILITY_NULL"),
        1 => Some("FACILITY_RPC"),
        2 => Some("FACILITY_DISPATCH"),
        3 => Some("FACILITY_STORAGE"),
        4 => Some("FACILITY_ITF"),
        7 => Some("FACILITY_WIN32"),
        8 => Some("FACILITY_WINDOWS"),
        9 => Some("FACILITY_SECURITY"),
        10 => Some("FACILITY_CONTROL"),
        11 => Some("FACILITY_CERT"),
        12 => Some("FACILITY_INTERNET"),
        13 => Some("FACILITY_MEDIASERVER"),
        14 => Some("FACILITY_MSMQ"),
        15 => Some("FACILITY_SETUPAPI"),
        16 => Some("FACILITY_SCARD"),
        17 => Some("FACILITY_COMPLUS"),
        19 => Some("FACILITY_URT"),
        25 => Some("FACILITY_HTTP"),
        26 => Some("FACILITY_USERMODE_COMMONLOG"),
        27 => Some("FACILITY_WER"),
        31 => Some("FACILITY_USERMODE_FILTER_MANAGER"),
        32 => Some("FACILITY_BACKGROUNDCOPY"),
        33 => Some("FACILITY_CONFIGURATION"),
        36 => Some("FACILITY_WINDOWSUPDATE"),
        37 => Some("FACILITY_DIRECTORYSERVICE"),
        38 => Some("FACILITY_GRAPHICS"),
        39 => Some("FACILITY_SHELL"),
        40 => Some("FACILITY_TPM_SERVICES"),
        41 => Some("FACILITY_TPM_SOFTWARE"),
        42 => Some("FACILITY_UI"),
        43 => Some("FACILITY_XAML"),
        44 => Some("FACILITY_ACTION_QUEUE"),
        48 => Some("FACILITY_PLA"),
        49 => Some("FACILITY_FVE"),
        50 => Some("FACILITY_FWP"),
        51 => Some("FACILITY_WINRM"),
        52 => Some("FACILITY_NDIS"),
        53 => Some("FACILITY_USERMODE_HYPERVISOR"),
        54 => Some("FACILITY_CMI"),
        55 => Some("FACILITY_USERMODE_VIRTUALIZATION"),
        56 => Some("FACILITY_USERMODE_VOLMGR"),
        57 => Some("FACILITY_BCD"),
        58 => Some("FACILITY_USERMODE_VHD"),
        59 => Some("FACILITY_USERMODE_HNS"),
        60 => Some("FACILITY_SDIAG"),
        61 => Some("FACILITY_WEBSERVICES"),
        62 => Some("FACILITY_WPN"),
        63 => Some("FACILITY_WINDOWS_STORE"),
        64 => Some("FACILITY_INPUT"),
        65 => Some("FACILITY_QUIC"),
        66 => Some("FACILITY_EAP"),
        70 => Some("FACILITY_IORING"),
        80 => Some("FACILITY_WINDOWS_DEFENDER"),
        _ => None,
    }
}

fn ntstatus_facility_name(facility: u32) -> Option<&'static str> {
    // Verified against Windows SDK 10.0.26100.0 shared/ntstatus.h.
    match facility {
        0x00 => Some("FACILITY_NT_DEFAULT"),
        0x01 => Some("FACILITY_DEBUGGER"),
        0x02 => Some("FACILITY_RPC_RUNTIME"),
        0x03 => Some("FACILITY_RPC_STUBS"),
        0x04 => Some("FACILITY_IO_ERROR_CODE"),
        0x06 => Some("FACILITY_CODCLASS_ERROR_CODE"),
        0x07 => Some("FACILITY_NTWIN32"),
        0x08 => Some("FACILITY_NTCERT"),
        0x09 => Some("FACILITY_NTSSPI"),
        0x0A => Some("FACILITY_TERMINAL_SERVER"),
        0x10 => Some("FACILITY_USB_ERROR_CODE"),
        0x11 => Some("FACILITY_HID_ERROR_CODE"),
        0x12 => Some("FACILITY_FIREWIRE_ERROR_CODE"),
        0x13 => Some("FACILITY_CLUSTER_ERROR_CODE"),
        0x14 => Some("FACILITY_ACPI_ERROR_CODE"),
        0x15 => Some("FACILITY_SXS_ERROR_CODE"),
        0x19 => Some("FACILITY_TRANSACTION"),
        0x1A => Some("FACILITY_COMMONLOG"),
        0x1B => Some("FACILITY_VIDEO"),
        0x1C => Some("FACILITY_FILTER_MANAGER"),
        0x1D => Some("FACILITY_MONITOR"),
        0x1E => Some("FACILITY_GRAPHICS_KERNEL"),
        0x1F => Some("FACILITY_CAMERA"),
        0x20 => Some("FACILITY_DRIVER_FRAMEWORK"),
        0x21 => Some("FACILITY_FVE_ERROR_CODE"),
        0x22 => Some("FACILITY_FWP_ERROR_CODE"),
        0x23 => Some("FACILITY_NDIS_ERROR_CODE"),
        0x24 => Some("FACILITY_QUIC_ERROR_CODE"),
        0x29 => Some("FACILITY_TPM"),
        0x2A => Some("FACILITY_RTPM"),
        0x35 => Some("FACILITY_HYPERVISOR"),
        0x36 => Some("FACILITY_IPSEC"),
        0x37 => Some("FACILITY_VIRTUALIZATION"),
        0x38 => Some("FACILITY_VOLMGR"),
        0x39 => Some("FACILITY_BCD_ERROR_CODE"),
        0x3E => Some("FACILITY_WIN32K_NTUSER"),
        0x3F => Some("FACILITY_WIN32K_NTGDI"),
        0x40 => Some("FACILITY_RESUME_KEY_FILTER"),
        0x41 => Some("FACILITY_RDBSS"),
        0x42 => Some("FACILITY_BTH_ATT"),
        0x43 => Some("FACILITY_SECUREBOOT"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_code_str_formats() {
        assert_eq!(parse_code_str("5").unwrap(), 5);
        assert_eq!(parse_code_str("0xC0000022").unwrap(), 0xC000_0022);
        assert_eq!(parse_code_str("0x8007_0005").unwrap(), 0x8007_0005);
        assert_eq!(parse_code_str("80070005").unwrap(), 0x8007_0005);
        assert_eq!(parse_code_str("C0000022").unwrap(), 0xC000_0022);
        assert_eq!(parse_code_str("-1073741790").unwrap(), 0xC000_0022);
        assert_eq!(parse_code_str("-2147024891").unwrap(), 0x8007_0005);
        assert!(parse_code_str("not_a_code").is_err());
    }

    #[test]
    fn auto_detect_common_codes() {
        let w = decode_auto(5, None);
        assert_eq!(w.kind, ErrorKind::Win32);
        assert!(w.message.is_some());

        let nt = decode_auto(0xC000_0022, None);
        assert_eq!(nt.kind, ErrorKind::NtStatus);
        assert_eq!(nt.win32_equiv, Some(5));
        assert!(nt.message.is_some());

        let overflow = decode_auto(0x8000_0005, None);
        assert_eq!(overflow.kind, ErrorKind::NtStatus);
        assert!(overflow.message.unwrap().contains("Buffer Overflow"));

        let hr = decode_auto(0x8007_0005, None);
        assert_eq!(hr.kind, ErrorKind::HResult);
        assert_eq!(hr.facility, Some(7));
        assert_eq!(hr.win32_equiv, Some(5));
        assert_eq!(hresult_facility_name(7), Some("FACILITY_WIN32"));
        assert_eq!(
            ntstatus_facility_name(0x1C),
            Some("FACILITY_FILTER_MANAGER")
        );
        assert_eq!(
            ntstatus_facility_name(0x23),
            Some("FACILITY_NDIS_ERROR_CODE")
        );
        assert!(hr.message.is_some());

        let winhttp_hr = decode_auto(0x8007_2EE2, None);
        assert_eq!(winhttp_hr.kind, ErrorKind::HResult);
        assert_eq!(winhttp_hr.source.as_deref(), Some("winhttp.dll"));
        assert!(winhttp_hr.message.is_some());
    }
}
