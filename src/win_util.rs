use chrono::{DateTime, FixedOffset, Utc};
use nu_protocol::{LabeledError, Span, Value};
use windows::Win32::Foundation::{FILETIME, GetLastError, WIN32_ERROR};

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
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::core::{PCSTR, PCWSTR};

    static CACHE: OnceLock<HashMap<u16, String>> = OnceLock::new();
    CACHE.get_or_init(|| {
        #[repr(C)]
        struct UnicodeString {
            length: u16,
            max_length: u16,
            buffer: *const u16,
        }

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

        type NtQueryObjectFn =
            unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
        const OBJECT_TYPES_INFORMATION: u32 = 3;

        let mut map = HashMap::new();
        let ntdll_wide = to_wide("ntdll.dll");
        let Ok(ntdll) = (unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }) else {
            return map;
        };
        let Some(proc) =
            (unsafe { GetProcAddress(ntdll, PCSTR(c"NtQueryObject".as_ptr().cast())) })
        else {
            return map;
        };
        let nt_qo: NtQueryObjectFn = unsafe { std::mem::transmute(proc) };

        let mut buf = vec![0u8; 64 * 1024];
        let mut needed = 0u32;
        loop {
            let status = unsafe {
                nt_qo(
                    HANDLE::default(),
                    OBJECT_TYPES_INFORMATION,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut needed,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                buf.resize((needed as usize).max(buf.len() * 2) + 4096, 0);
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
    names.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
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
