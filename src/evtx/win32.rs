use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nu_protocol::{Signals, Span, Value};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, WAIT_OBJECT_0};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtFormatMessage, EvtFormatMessageEvent, EvtNext, EvtNextChannelPath,
    EvtOpenChannelEnum, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryFilePath,
    EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EvtSubscribe,
    EvtSubscribeToFutureEvents,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::core::{PCWSTR, Result};

use crate::win_util::{WinHandle, to_wide};

use super::xml::parse_event_xml;

/// RAII wrapper around a Win32 `EVT_HANDLE`.
pub struct EvtHandle(pub EVT_HANDLE);

// Win32 EVT_HANDLEs are safe to move between threads when owned exclusively.
unsafe impl Send for EvtHandle {}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

/// RAII temporary file guard deleted when the streaming query finishes or is dropped.
pub struct TempEvtxFile {
    path: PathBuf,
}

impl TempEvtxFile {
    pub fn create(bytes: &[u8]) -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("nu_plugin_windows_{pid}_{id}.evtx"));
        std::fs::write(&path, bytes)?;
        Ok(Self { path })
    }

    pub fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempEvtxFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn list_channels() -> Result<Vec<String>> {
    let handle = unsafe { EvtOpenChannelEnum(None, 0)? };
    let _guard = EvtHandle(handle);

    let mut channels = Vec::new();
    let mut buf = vec![0u16; 512];

    loop {
        let mut used = 0u32;
        let res = unsafe { EvtNextChannelPath(handle, Some(&mut buf), &mut used) };
        match res {
            Ok(()) => {
                let len = (used as usize).saturating_sub(1).min(buf.len());
                channels.push(String::from_utf16_lossy(&buf[..len]));
            }
            Err(err) if err.code() == ERROR_NO_MORE_ITEMS.to_hresult() => break,
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                buf.resize((used as usize).max(buf.len() * 2), 0);
            }
            Err(err) => return Err(err),
        }
    }

    channels.sort_unstable();
    Ok(channels)
}

fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut prop_count = 0u32;

    let first = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut prop_count,
        )
    };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return None;
    }
    if used == 0 {
        return None;
    }

    let u16_len = (used as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut prop_count,
        )
        .ok()?;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub struct PublisherCache {
    cache: HashMap<String, Option<EvtHandle>>,
}

impl PublisherCache {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn format_message(&mut self, provider: &str, event: EVT_HANDLE) -> Option<String> {
        if provider.is_empty() {
            return None;
        }
        let meta = self.cache.entry(provider.to_string()).or_insert_with(|| {
            let wide = to_wide(provider);
            unsafe {
                EvtOpenPublisherMetadata(None, PCWSTR(wide.as_ptr()), PCWSTR::null(), 0, 0)
                    .ok()
                    .map(EvtHandle)
            }
        });
        let pub_handle = meta.as_ref()?;

        let mut used = 0u32;
        let first = unsafe {
            EvtFormatMessage(
                Some(pub_handle.0),
                Some(event),
                0,
                None,
                EvtFormatMessageEvent.0,
                None,
                &mut used,
            )
        };
        if let Err(err) = first
            && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
        {
            return None;
        }
        if used == 0 {
            return None;
        }

        let mut buf = vec![0u16; used as usize];
        unsafe {
            EvtFormatMessage(
                Some(pub_handle.0),
                Some(event),
                0,
                None,
                EvtFormatMessageEvent.0,
                Some(&mut buf),
                &mut used,
            )
            .ok()?;
        }

        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let msg = String::from_utf16_lossy(&buf[..end]);
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }
}

pub struct QueryOptions {
    pub is_file: bool,
    pub oldest_first: bool,
    pub include_message: bool,
    pub include_xml: bool,
    pub limit: Option<usize>,
    pub span: Span,
}

/// Streaming iterator over `EvtQuery` results. Closes all Win32 handles (and optional temp file) on drop.
pub struct EvtQueryIter {
    query: EvtHandle,
    pending: std::vec::IntoIter<EvtHandle>,
    publishers: PublisherCache,
    include_message: bool,
    include_xml: bool,
    remaining: Option<usize>,
    span: Span,
    signals: Signals,
    _temp_file: Option<TempEvtxFile>,
}

impl EvtQueryIter {
    pub fn open(
        source: &str,
        xpath: &str,
        opts: QueryOptions,
        signals: Signals,
        temp_file: Option<TempEvtxFile>,
    ) -> Result<Self> {
        let path_wide = to_wide(source);
        let query_wide = to_wide(xpath);
        let source_flag = if opts.is_file {
            EvtQueryFilePath.0
        } else {
            EvtQueryChannelPath.0
        };
        let dir_flag = if opts.oldest_first {
            EvtQueryForwardDirection.0
        } else {
            EvtQueryReverseDirection.0
        };

        let handle = unsafe {
            EvtQuery(
                None,
                PCWSTR(path_wide.as_ptr()),
                PCWSTR(query_wide.as_ptr()),
                source_flag | dir_flag,
            )?
        };

        Ok(Self {
            query: EvtHandle(handle),
            pending: Vec::new().into_iter(),
            publishers: PublisherCache::new(),
            include_message: opts.include_message,
            include_xml: opts.include_xml,
            remaining: opts.limit,
            span: opts.span,
            signals,
            _temp_file: temp_file,
        })
    }

    fn fetch_batch(&mut self) -> windows::core::Result<bool> {
        loop {
            if self.signals.interrupted() {
                return Ok(false);
            }
            let mut raw = [0isize; 16];
            let mut returned = 0u32;
            let res = unsafe { EvtNext(self.query.0, &mut raw, 1000, 0, &mut returned) };
            match res {
                Ok(()) if returned > 0 => {
                    let handles: Vec<EvtHandle> = raw[..returned as usize]
                        .iter()
                        .map(|&h| EvtHandle(EVT_HANDLE(h)))
                        .collect();
                    self.pending = handles.into_iter();
                    return Ok(true);
                }
                Ok(()) => return Ok(false),
                Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => return Ok(false),
                Err(e) if e.code() == windows::Win32::Foundation::ERROR_TIMEOUT.to_hresult() => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Iterator for EvtQueryIter {
    type Item = Value;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.signals.interrupted() {
                return None;
            }
            if let Some(rem) = self.remaining
                && rem == 0
            {
                return None;
            }

            let event = match self.pending.next() {
                Some(e) => e,
                None => match self.fetch_batch() {
                    Ok(true) => self.pending.next()?,
                    Ok(false) => return None,
                    Err(e) => {
                        self.remaining = Some(0);
                        let err = nu_protocol::LabeledError::new(format!("EvtNext failed: {e}"))
                            .with_label("event log enumeration error", self.span);
                        return Some(Value::error(err.into(), self.span));
                    }
                },
            };

            let Some(xml) = render_event_xml(event.0) else {
                continue;
            };
            let parsed = parse_event_xml(&xml);
            let message = if self.include_message {
                self.publishers.format_message(&parsed.provider, event.0)
            } else {
                None
            };
            let raw_xml = if self.include_xml { Some(xml) } else { None };

            if let Some(rem) = self.remaining.as_mut() {
                *rem = rem.saturating_sub(1);
            }

            return Some(parsed.into_nu_value(message, self.include_message, raw_xml, self.span));
        }
    }
}

/// Streaming iterator over live `EvtSubscribe` events. Tears down subscription on drop or Ctrl-C.
pub struct EvtTailIter {
    subscription: EvtHandle,
    signal_event: WinHandle,
    pending: std::vec::IntoIter<EvtHandle>,
    publishers: PublisherCache,
    include_message: bool,
    include_xml: bool,
    deadline: Option<Instant>,
    span: Span,
    signals: Signals,
}

impl EvtTailIter {
    pub fn open(
        channel: &str,
        xpath: &str,
        include_message: bool,
        include_xml: bool,
        duration: Option<Duration>,
        span: Span,
        signals: Signals,
    ) -> Result<Self> {
        let signal_event = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };
        let signal_guard = WinHandle(signal_event);

        let channel_wide = to_wide(channel);
        let query_wide = to_wide(xpath);

        let sub = unsafe {
            EvtSubscribe(
                None,
                Some(signal_guard.0),
                PCWSTR(channel_wide.as_ptr()),
                PCWSTR(query_wide.as_ptr()),
                None,
                None,
                None,
                EvtSubscribeToFutureEvents.0,
            )?
        };

        Ok(Self {
            subscription: EvtHandle(sub),
            signal_event: signal_guard,
            pending: Vec::new().into_iter(),
            publishers: PublisherCache::new(),
            include_message,
            include_xml,
            deadline: duration.map(|d| Instant::now() + d),
            span,
            signals,
        })
    }

    fn fetch_batch(&mut self) -> bool {
        let mut raw = [0isize; 16];
        let mut returned = 0u32;
        let res = unsafe { EvtNext(self.subscription.0, &mut raw, 0, 0, &mut returned) };
        match res {
            Ok(()) if returned > 0 => {
                let handles: Vec<EvtHandle> = raw[..returned as usize]
                    .iter()
                    .map(|&h| EvtHandle(EVT_HANDLE(h)))
                    .collect();
                self.pending = handles.into_iter();
                true
            }
            _ => false,
        }
    }
}

impl Iterator for EvtTailIter {
    type Item = Value;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.signals.interrupted() {
                return None;
            }
            let mut wait_ms = 250;
            if let Some(deadline) = self.deadline {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return None;
                }
                wait_ms = wait_ms.min(left.as_millis().max(1) as u32);
            }

            if let Some(event) = self.pending.next() {
                let Some(xml) = render_event_xml(event.0) else {
                    continue;
                };
                let parsed = parse_event_xml(&xml);
                let message = if self.include_message {
                    self.publishers.format_message(&parsed.provider, event.0)
                } else {
                    None
                };
                let raw_xml = if self.include_xml { Some(xml) } else { None };
                return Some(parsed.into_nu_value(
                    message,
                    self.include_message,
                    raw_xml,
                    self.span,
                ));
            }

            if self.fetch_batch() {
                continue;
            }

            // Reset and wait in 250ms slices so Ctrl-C / pipeline drop terminates promptly.
            unsafe {
                let _ = ResetEvent(self.signal_event.0);
                let wait = WaitForSingleObject(self.signal_event.0, wait_ms);
                if wait == WAIT_OBJECT_0 {
                    let _ = self.fetch_batch();
                }
            }
        }
    }
}
