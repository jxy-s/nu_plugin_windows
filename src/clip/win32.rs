use std::ffi::c_void;
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, WIN32_ERROR};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
    GetClipboardFormatNameW, IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::System::Ole::{CF_HDROP, CF_UNICODETEXT};
use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};

use crate::win_util::{from_wide_slice, last_win32_error, to_wide};

/// RAII guard for `OpenClipboard` / `CloseClipboard`.
struct ClipboardGuard;

impl ClipboardGuard {
    fn open() -> Result<Self, WIN32_ERROR> {
        // Retry briefly in case another app (e.g. clipboard manager) momentarily holds the lock.
        for attempt in 0..5 {
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Ok(Self);
            }
            if attempt < 4 {
                thread::sleep(Duration::from_millis(10));
            }
        }
        Err(last_win32_error())
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

struct GlobalLockGuard {
    handle: HGLOBAL,
    ptr: *mut c_void,
}

impl GlobalLockGuard {
    fn lock(handle: HGLOBAL) -> Option<Self> {
        let ptr = unsafe { GlobalLock(handle) };
        if ptr.is_null() {
            None
        } else {
            Some(Self { handle, ptr })
        }
    }
}

impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = GlobalUnlock(self.handle);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClipboardFormatInfo {
    pub id: u32,
    pub name: String,
}

pub fn standard_format_name(id: u32) -> Option<&'static str> {
    match id {
        1 => Some("CF_TEXT"),
        2 => Some("CF_BITMAP"),
        3 => Some("CF_METAFILEPICT"),
        4 => Some("CF_SYLK"),
        5 => Some("CF_DIF"),
        6 => Some("CF_TIFF"),
        7 => Some("CF_OEMTEXT"),
        8 => Some("CF_DIB"),
        9 => Some("CF_PALETTE"),
        10 => Some("CF_PENDATA"),
        11 => Some("CF_RIFF"),
        12 => Some("CF_WAVE"),
        13 => Some("CF_UNICODETEXT"),
        14 => Some("CF_ENHMETAFILE"),
        15 => Some("CF_HDROP"),
        16 => Some("CF_LOCALE"),
        17 => Some("CF_DIBV5"),
        _ => None,
    }
}

pub fn list_formats() -> Result<Vec<ClipboardFormatInfo>, WIN32_ERROR> {
    let _clip = ClipboardGuard::open()?;
    let mut out = Vec::new();
    let mut fmt = 0u32;

    loop {
        fmt = unsafe { EnumClipboardFormats(fmt) };
        if fmt == 0 {
            break;
        }
        let name = if let Some(std_name) = standard_format_name(fmt) {
            std_name.to_string()
        } else {
            let mut buf = [0u16; 256];
            let len = unsafe { GetClipboardFormatNameW(fmt, &mut buf) };
            if len > 0 {
                from_wide_slice(&buf[..len as usize])
            } else {
                format!("FORMAT_{fmt}")
            }
        };
        out.push(ClipboardFormatInfo { id: fmt, name });
    }

    Ok(out)
}

pub fn has_format(fmt: u32) -> bool {
    unsafe { IsClipboardFormatAvailable(fmt).is_ok() }
}

pub fn get_text() -> Result<Option<String>, WIN32_ERROR> {
    let _clip = ClipboardGuard::open()?;
    let fmt = CF_UNICODETEXT.0 as u32;
    if !has_format(fmt) {
        return Ok(None);
    }

    let handle = unsafe { GetClipboardData(fmt) }.map_err(|_| last_win32_error())?;
    let hglobal = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(hglobal) };
    if size < 2 {
        return Ok(Some(String::new()));
    }

    let Some(lock) = GlobalLockGuard::lock(hglobal) else {
        return Err(last_win32_error());
    };
    let units = unsafe { std::slice::from_raw_parts(lock.ptr.cast::<u16>(), size / 2) };
    Ok(Some(from_wide_slice(units)))
}

pub fn get_files() -> Result<Option<Vec<String>>, WIN32_ERROR> {
    let _clip = ClipboardGuard::open()?;
    let fmt = CF_HDROP.0 as u32;
    if !has_format(fmt) {
        return Ok(None);
    }

    let handle = unsafe { GetClipboardData(fmt) }.map_err(|_| last_win32_error())?;
    let hglobal = HGLOBAL(handle.0);
    let Some(lock) = GlobalLockGuard::lock(hglobal) else {
        return Err(last_win32_error());
    };

    let hdrop = HDROP(lock.ptr);
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) };
    let mut files = Vec::with_capacity(count as usize);

    for i in 0..count {
        let len = unsafe { DragQueryFileW(hdrop, i, None) };
        if len == 0 {
            continue;
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let written = unsafe { DragQueryFileW(hdrop, i, Some(&mut buf)) };
        files.push(from_wide_slice(&buf[..written as usize]));
    }

    Ok(Some(files))
}

pub fn get_raw_format(fmt: u32) -> Result<Option<Vec<u8>>, WIN32_ERROR> {
    // Reject GDI object handle formats (HBITMAP, HMETAFILEPICT, HPALETTE, HENHMETAFILE)
    // which are not HGLOBAL memory blocks and cannot be passed to GlobalLock/GlobalSize.
    if matches!(fmt, 2 | 3 | 9 | 14) {
        return Err(windows::Win32::Foundation::ERROR_NOT_SUPPORTED);
    }
    let _clip = ClipboardGuard::open()?;
    if !has_format(fmt) {
        return Ok(None);
    }

    let handle = unsafe { GetClipboardData(fmt) }.map_err(|_| last_win32_error())?;
    let hglobal = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(hglobal) };
    if size == 0 {
        return Ok(Some(Vec::new()));
    }

    let Some(lock) = GlobalLockGuard::lock(hglobal) else {
        return Err(last_win32_error());
    };
    let bytes = unsafe { std::slice::from_raw_parts(lock.ptr.cast::<u8>(), size) };
    Ok(Some(bytes.to_vec()))
}

pub fn set_text(text: &str) -> Result<(), WIN32_ERROR> {
    let _clip = ClipboardGuard::open()?;
    unsafe { EmptyClipboard() }.map_err(|_| last_win32_error())?;

    let wide = to_wide(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }.map_err(|_| last_win32_error())?;
    {
        let Some(lock) = GlobalLockGuard::lock(hmem) else {
            unsafe {
                let _ = GlobalFree(Some(hmem));
            }
            return Err(last_win32_error());
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                wide.as_ptr().cast::<u8>(),
                lock.ptr.cast::<u8>(),
                byte_len,
            );
        }
    }

    // Ownership of `hmem` transfers to the system on success; only free on failure.
    let res = unsafe { SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(hmem.0))) };
    if res.is_err() {
        let err = last_win32_error();
        unsafe {
            let _ = GlobalFree(Some(hmem));
        }
        return Err(err);
    }
    Ok(())
}

pub fn clear() -> Result<(), WIN32_ERROR> {
    let _clip = ClipboardGuard::open()?;
    unsafe { EmptyClipboard() }.map_err(|_| last_win32_error())?;
    Ok(())
}
