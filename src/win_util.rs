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
pub fn win32_error(err: &windows::core::Error, context: impl Into<String>, span: Span) -> LabeledError {
    let msg = format!("{} (HRESULT {:#010x}: {})", context.into(), err.code().0, err.message());
    LabeledError::new(msg).with_label("Windows API call failed", span)
}

/// Build a `LabeledError` from a `WIN32_ERROR` with a message and span.
pub fn win32_code_error(code: WIN32_ERROR, context: impl Into<String>, span: Span) -> LabeledError {
    let err = windows::core::Error::from(code);
    let msg = format!("{} (Win32 error {}: {})", context.into(), code.0, err.message());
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
