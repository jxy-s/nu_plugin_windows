use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nu_protocol::{Record, Signals, Span, Value, record};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME, HANDLE, STILL_ACTIVE,
    WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, PROVIDER_ENUMERATION_INFO,
    PropertyParamCount, PropertyParamLength, PropertyStruct, QueryAllTracesW, StartTraceW,
    TDH_OUTTYPE_NULL, TRACE_EVENT_INFO, TdhEnumerateProviders, TdhFormatProperty,
    TdhGetEventInformation, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    WaitForSingleObject,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::win_util::{AlignedBuf, filetime_to_value, from_wide_slice, to_wide};

#[derive(Debug, Clone)]
pub struct ProviderInfo {
    pub name: String,
    pub guid: GUID,
    pub guid_str: String,
    pub schema_source: &'static str,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub name: String,
    pub logger_id: u64,
    pub guid: String,
    pub buffers_written: u32,
    pub events_lost: u32,
    pub log_file: Option<String>,
}

pub fn format_guid(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

pub fn parse_guid(raw: &str) -> Result<GUID, String> {
    let s = raw.trim().trim_start_matches('{').trim_end_matches('}');
    if !s.is_ascii() {
        return Err(format!("invalid GUID '{raw}'"));
    }
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return Err(format!("invalid GUID '{raw}'"));
    }
    let d1 = u32::from_str_radix(parts[0], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let d2 = u16::from_str_radix(parts[1], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let d3 = u16::from_str_radix(parts[2], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    if parts[3].len() != 4 || parts[4].len() != 12 {
        return Err(format!("invalid GUID '{raw}'"));
    }
    let mut d4 = [0u8; 8];
    d4[0] = u8::from_str_radix(&parts[3][0..2], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    d4[1] = u8::from_str_radix(&parts[3][2..4], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    for i in 0..6 {
        d4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid GUID '{raw}'"))?;
    }
    Ok(GUID::from_values(d1, d2, d3, d4))
}

pub fn list_providers() -> Result<Vec<ProviderInfo>, WIN32_ERROR> {
    let mut size = 0u32;
    let first = unsafe { TdhEnumerateProviders(None, &mut size) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return Err(WIN32_ERROR(first));
    }

    let mut buf = AlignedBuf::new_bytes((size as usize).max(64));
    let status = unsafe {
        TdhEnumerateProviders(
            Some(buf.as_mut_ptr().cast::<PROVIDER_ENUMERATION_INFO>()),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS.0 {
        return Err(WIN32_ERROR(status));
    }

    let info = unsafe { &*buf.as_ptr().cast::<PROVIDER_ENUMERATION_INFO>() };
    let count = info.NumberOfProviders as usize;
    let items_ptr = info.TraceProviderInfoArray.as_ptr();

    let mut providers = Vec::with_capacity(count);
    for i in 0..count {
        let item = unsafe { &*items_ptr.add(i) };
        let offset = item.ProviderNameOffset as usize;
        let name = if offset > 0 && offset < buf.len() {
            let wide_ptr = unsafe { buf.as_ptr().add(offset).cast::<u16>() };
            unsafe { PCWSTR(wide_ptr).to_string().unwrap_or_default() }
        } else {
            String::new()
        };
        let schema_source = match item.SchemaSource {
            0 => "manifest",
            1 => "mof",
            _ => "other",
        };
        providers.push(ProviderInfo {
            name,
            guid: item.ProviderGuid,
            guid_str: format_guid(&item.ProviderGuid),
            schema_source,
        });
    }

    providers.sort_by_key(|a| a.name.to_lowercase());
    Ok(providers)
}

pub fn resolve_provider(input: &str) -> Result<(String, GUID), String> {
    if let Ok(guid) = parse_guid(input) {
        let name = list_providers()
            .ok()
            .and_then(|list| list.into_iter().find(|p| p.guid == guid))
            .map(|p| p.name)
            .unwrap_or_else(|| format_guid(&guid));
        return Ok((name, guid));
    }

    let providers = list_providers()
        .map_err(|e| format!("failed to enumerate ETW providers (Win32 error {})", e.0))?;
    if let Some(p) = providers
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(input))
    {
        return Ok((p.name, p.guid));
    }

    Err(format!(
        "ETW provider '{input}' not found (use `etw providers <filter>` to search)"
    ))
}

const PROPS_STR_BYTES: usize = 1024;
const PROPS_TOTAL_BYTES: usize =
    std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + PROPS_STR_BYTES * 2;

fn alloc_trace_properties() -> Vec<u64> {
    let words = PROPS_TOTAL_BYTES.div_ceil(8);
    let mut buf = vec![0u64; words];
    let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
    props.Wnode.BufferSize = (words * 8) as u32;
    props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    props.LogFileNameOffset =
        (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + PROPS_STR_BYTES) as u32;
    buf
}

fn read_wide_at_offset(buf: &[u64], offset: u32) -> Option<String> {
    let off = offset as usize;
    let total = buf.len() * 8;
    if off == 0 || off >= total {
        return None;
    }
    let ptr = unsafe { buf.as_ptr().cast::<u8>().add(off).cast::<u16>() };
    let s = unsafe { PCWSTR(ptr).to_string().ok()? };
    if s.is_empty() { None } else { Some(s) }
}

pub fn list_sessions() -> Result<Vec<SessionInfo>, WIN32_ERROR> {
    let mut max_sessions = 64usize;
    let (backing, count) = loop {
        let mut backing: Vec<Vec<u64>> = (0..max_sessions)
            .map(|_| alloc_trace_properties())
            .collect();
        let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = backing
            .iter_mut()
            .map(|b| b.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>())
            .collect();

        let mut count = 0u32;
        let status = unsafe { QueryAllTracesW(&mut ptrs, &mut count) };
        if status == windows::Win32::Foundation::ERROR_MORE_DATA && max_sessions < 4096 {
            max_sessions *= 2;
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        break (backing, count);
    };

    let mut sessions = Vec::with_capacity(count as usize);
    for buf in backing.iter().take(count as usize) {
        let props = unsafe { &*buf.as_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
        let name = read_wide_at_offset(buf, props.LoggerNameOffset).unwrap_or_default();
        let log_file = read_wide_at_offset(buf, props.LogFileNameOffset);
        sessions.push(SessionInfo {
            name,
            logger_id: unsafe { props.Wnode.Anonymous1.HistoricalContext },
            guid: format_guid(&props.Wnode.Guid),
            buffers_written: props.BuffersWritten,
            events_lost: props.EventsLost,
            log_file,
        });
    }

    sessions.sort_by_key(|a| a.name.to_lowercase());
    Ok(sessions)
}

pub fn level_to_str(level: u8) -> &'static str {
    match level {
        0 => "log_always",
        1 => "critical",
        2 => "error",
        3 => "warning",
        4 => "info",
        5 => "verbose",
        _ => "unknown",
    }
}

pub fn parse_level(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "critical" | "crit" | "1" => Ok(1),
        "error" | "err" | "2" => Ok(2),
        "warning" | "warn" | "3" => Ok(3),
        "info" | "information" | "4" => Ok(4),
        "verbose" | "all" | "5" => Ok(5),
        other => Err(format!(
            "invalid --level '{other}'; expected critical, error, warning, info, or verbose"
        )),
    }
}

struct TraceContext {
    provider_name: String,
    event_id_filter: Option<u16>,
    raw_only: bool,
    span: Span,
    stop: Arc<AtomicBool>,
    tx: SyncSender<Value>,
}

unsafe extern "system" fn buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 1;
    }
    let ctx_ptr = unsafe { (*logfile).Context as *const TraceContext };
    if ctx_ptr.is_null() {
        return 1;
    }
    let ctx = unsafe { &*ctx_ptr };
    if ctx.stop.load(Ordering::Relaxed) {
        0
    } else {
        1
    }
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = unsafe { &*record };
    let ctx_ptr = rec.UserContext as *const TraceContext;
    if ctx_ptr.is_null() {
        return;
    }
    let ctx = unsafe { &*ctx_ptr };
    if ctx.stop.load(Ordering::Relaxed) {
        return;
    }

    let event_id = rec.EventHeader.EventDescriptor.Id;
    if let Some(want_id) = ctx.event_id_filter
        && event_id != want_id
    {
        return;
    }

    let val = decode_event_record(rec, &ctx.provider_name, ctx.raw_only, ctx.span);
    // Non-blocking send prevents stalling the ETW consumer thread if downstream pauses.
    let _ = ctx.tx.try_send(val);
}

fn decode_event_record(
    rec: &EVENT_RECORD,
    provider_name: &str,
    raw_only: bool,
    span: Span,
) -> Value {
    let hdr = &rec.EventHeader;
    let desc = &hdr.EventDescriptor;
    let ts = hdr.TimeStamp as u64;
    let ft = FILETIME {
        dwLowDateTime: ts as u32,
        dwHighDateTime: (ts >> 32) as u32,
    };

    let (task_name, opcode_name, data_rec) = if raw_only {
        (None, None, Record::new())
    } else {
        decode_tdh_properties(rec, span)
    };

    let task_val = match task_name {
        Some(t) => Value::string(t, span),
        None => Value::nothing(span),
    };
    let opcode_val = match opcode_name {
        Some(o) => Value::string(o, span),
        None => Value::int(desc.Opcode as i64, span),
    };

    Value::record(
        record! {
            "time" => filetime_to_value(ft, span),
            "provider" => Value::string(provider_name, span),
            "event_id" => Value::int(desc.Id as i64, span),
            "level" => Value::string(level_to_str(desc.Level), span),
            "task" => task_val,
            "opcode" => opcode_val,
            "pid" => Value::int(hdr.ProcessId as i64, span),
            "tid" => Value::int(hdr.ThreadId as i64, span),
            "data" => Value::record(data_rec, span),
        },
        span,
    )
}

fn read_tei_string(tei_buf: &[u8], offset: u32) -> Option<String> {
    let off = offset as usize;
    if off == 0 || off >= tei_buf.len() {
        return None;
    }
    let ptr = unsafe { tei_buf.as_ptr().add(off).cast::<u16>() };
    let s = unsafe { PCWSTR(ptr).to_string().ok()? };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn decode_tdh_properties(
    rec: &EVENT_RECORD,
    span: Span,
) -> (Option<String>, Option<String>, Record) {
    let mut size = 0u32;
    let first = unsafe { TdhGetEventInformation(rec, None, None, &mut size) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return (None, None, Record::new());
    }
    if size == 0 {
        return (None, None, Record::new());
    }

    let mut tei_buf = AlignedBuf::new_bytes(size as usize);
    let status = unsafe {
        TdhGetEventInformation(
            rec,
            None,
            Some(tei_buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>()),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS.0 {
        return (None, None, Record::new());
    }

    let tei = unsafe { &*tei_buf.as_ptr().cast::<TRACE_EVENT_INFO>() };
    let tei_bytes = tei_buf.as_bytes();
    let task_name = read_tei_string(tei_bytes, tei.TaskNameOffset);
    let opcode_name = read_tei_string(tei_bytes, tei.OpcodeNameOffset);

    let ptr_size: u32 = if (rec.EventHeader.Flags & (EVENT_HEADER_FLAG_32_BIT_HEADER as u16)) != 0 {
        4
    } else {
        8
    };

    let mut data_ptr = rec.UserData as *const u8;
    let mut data_rem = rec.UserDataLength as usize;
    let mut prop_rec = Record::new();
    let mut fmt_buf = vec![0u16; 512];

    let top_count = tei.TopLevelPropertyCount as usize;
    let total_count = (tei.PropertyCount as usize).max(top_count);
    let props_base = tei.EventPropertyInfoArray.as_ptr();
    // Track decoded integer values by property index for `PropertyParamLength` / `PropertyParamCount`.
    let mut prop_ints: Vec<Option<u64>> = vec![None; total_count];

    for i in 0..top_count {
        if data_rem == 0 || data_ptr.is_null() {
            break;
        }
        let Some((prop_name, final_val)) = decode_property_at(
            tei,
            tei_bytes,
            props_base,
            total_count,
            i,
            ptr_size,
            &mut data_ptr,
            &mut data_rem,
            &mut prop_ints,
            &mut fmt_buf,
            span,
            0,
        ) else {
            break;
        };
        insert_or_promote(&mut prop_rec, prop_name, final_val, span);
    }

    (task_name, opcode_name, prop_rec)
}

fn insert_or_promote(rec: &mut Record, name: String, val: Value, span: Span) {
    if let Some(existing) = rec.get_mut(&name) {
        match existing {
            Value::List { vals, .. } => {
                let mut v = vals.to_vec();
                v.push(val);
                *vals = v.into();
            }
            other => {
                let prev = std::mem::replace(other, Value::nothing(span));
                *other = Value::list(vec![prev, val], span);
            }
        }
    } else {
        rec.insert(name, val);
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_property_at(
    tei: &TRACE_EVENT_INFO,
    tei_buf: &[u8],
    props_base: *const EVENT_PROPERTY_INFO,
    total_count: usize,
    idx: usize,
    ptr_size: u32,
    data_ptr: &mut *const u8,
    data_rem: &mut usize,
    prop_ints: &mut [Option<u64>],
    fmt_buf: &mut Vec<u16>,
    span: Span,
    depth: usize,
) -> Option<(String, Value)> {
    if idx >= total_count || depth > 8 {
        return None;
    }
    let prop = unsafe { &*props_base.add(idx) };
    let prop_name =
        read_tei_string(tei_buf, prop.NameOffset).unwrap_or_else(|| format!("prop_{idx}"));

    let elem_count: usize = if (prop.Flags.0 & PropertyParamCount.0) != 0 {
        let count_idx = (unsafe { prop.Anonymous2.countPropertyIndex }) as usize;
        prop_ints.get(count_idx).and_then(|v| *v).unwrap_or(0) as usize
    } else {
        (unsafe { prop.Anonymous2.count }) as usize
    };

    if (prop.Flags.0 & PropertyStruct.0) != 0 {
        let start_idx = unsafe { prop.Anonymous1.structType.StructStartIndex } as usize;
        let num_members = unsafe { prop.Anonymous1.structType.NumOfStructMembers } as usize;
        let end_idx = start_idx.saturating_add(num_members).min(total_count);
        let mut instances = Vec::with_capacity(elem_count.max(1));
        for _ in 0..elem_count {
            let mut srec = Record::new();
            for m in start_idx..end_idx {
                if *data_rem == 0 {
                    break;
                }
                let (mname, mval) = decode_property_at(
                    tei,
                    tei_buf,
                    props_base,
                    total_count,
                    m,
                    ptr_size,
                    data_ptr,
                    data_rem,
                    prop_ints,
                    fmt_buf,
                    span,
                    depth + 1,
                )?;
                insert_or_promote(&mut srec, mname, mval, span);
            }
            instances.push(Value::record(srec, span));
        }
        let val = if elem_count == 1 {
            instances
                .into_iter()
                .next()
                .unwrap_or_else(|| Value::record(Record::new(), span))
        } else {
            Value::list(instances, span)
        };
        return Some((prop_name, val));
    }

    let in_type = unsafe { prop.Anonymous1.nonStructType.InType };
    let out_type = unsafe { prop.Anonymous1.nonStructType.OutType };
    let prop_len: u16 = if (prop.Flags.0 & PropertyParamLength.0) != 0 {
        let len_idx = (unsafe { prop.Anonymous3.lengthPropertyIndex }) as usize;
        prop_ints.get(len_idx).and_then(|v| *v).unwrap_or(0) as u16
    } else {
        unsafe { prop.Anonymous3.length }
    };
    let actual_out = if out_type == 0 {
        TDH_OUTTYPE_NULL.0 as u16
    } else {
        out_type
    };

    let mut decoded_elems: Vec<Value> = Vec::with_capacity(elem_count.max(1));
    for _ in 0..elem_count {
        if *data_rem == 0 {
            return None;
        }
        let data_slice = unsafe { std::slice::from_raw_parts(*data_ptr, *data_rem) };
        let mut buf_size = (fmt_buf.len() * 2) as u32;
        let mut consumed = 0u16;
        let mut res = unsafe {
            TdhFormatProperty(
                tei,
                None,
                ptr_size,
                in_type,
                actual_out,
                prop_len,
                data_slice,
                &mut buf_size,
                Some(PWSTR(fmt_buf.as_mut_ptr())),
                &mut consumed,
            )
        };
        if res == ERROR_INSUFFICIENT_BUFFER.0 {
            fmt_buf.resize((buf_size as usize).div_ceil(2), 0);
            res = unsafe {
                TdhFormatProperty(
                    tei,
                    None,
                    ptr_size,
                    in_type,
                    actual_out,
                    prop_len,
                    data_slice,
                    &mut buf_size,
                    Some(PWSTR(fmt_buf.as_mut_ptr())),
                    &mut consumed,
                )
            };
        }
        if res != ERROR_SUCCESS.0 {
            return None;
        }

        let raw_str = from_wide_slice(fmt_buf).trim().to_string();
        let nu_val = tdh_string_to_nu_value(in_type, &raw_str, span);
        if elem_count == 1 {
            if let Value::Int { val: n, .. } = &nu_val {
                prop_ints[idx] = Some(*n as u64);
            } else if let Ok(u) = raw_str.parse::<u64>() {
                prop_ints[idx] = Some(u);
            }
        }
        decoded_elems.push(nu_val);

        let step = (consumed as usize).min(*data_rem);
        *data_ptr = unsafe { (*data_ptr).add(step) };
        *data_rem -= step;
    }

    let final_val = if elem_count == 1 {
        decoded_elems
            .into_iter()
            .next()
            .unwrap_or_else(|| Value::nothing(span))
    } else {
        Value::list(decoded_elems, span)
    };
    Some((prop_name, final_val))
}

fn tdh_string_to_nu_value(in_type: u16, s: &str, span: Span) -> Value {
    // TDH_INTYPE_INT8 (3) .. TDH_INTYPE_UINT64 (10), TDH_INTYPE_BOOLEAN (13)
    match in_type {
        3..=10 => {
            if let Ok(n) = s.parse::<i64>() {
                return Value::int(n, span);
            }
            if let Ok(u) = s.parse::<u64>() {
                return Value::int(u as i64, span);
            }
        }
        13 => match s.to_ascii_lowercase().as_str() {
            "true" | "1" => return Value::bool(true, span),
            "false" | "0" => return Value::bool(false, span),
            _ => {}
        },
        _ => {}
    }
    Value::string(s.to_string(), span)
}

pub struct TraceOptions {
    pub provider_name: String,
    pub provider_guid: GUID,
    pub level: u8,
    pub keywords: u64,
    pub event_id: Option<u16>,
    pub session_name: Option<String>,
    pub replace_session: bool,
    pub limit: Option<usize>,
    pub raw_only: bool,
    pub span: Span,
}

/// Live streaming ETW iterator with guaranteed session teardown on Drop, limit, or Ctrl-C.
pub struct EtwTraceIter {
    session_name: String,
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    stop: Arc<AtomicBool>,
    rx: Receiver<Value>,
    remaining: Option<usize>,
    worker: Option<JoinHandle<()>>,
    signals: Signals,
}

const PLUGIN_ETW_SESSION_PREFIX: &str = "nu_plugin_windows_etw_";

fn parse_plugin_session_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PLUGIN_ETW_SESSION_PREFIX)?;
    let (pid_str, _seq) = rest.split_once('_')?;
    pid_str.parse::<u32>().ok()
}

fn is_process_alive(pid: u32) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
    let Ok(handle) = handle else {
        return false;
    };
    let mut exit_code = 0u32;
    let alive = unsafe { GetExitCodeProcess(handle, &mut exit_code).is_ok() }
        && exit_code == STILL_ACTIVE.0 as u32;
    unsafe {
        let _ = CloseHandle(handle);
    }
    alive
}

fn sweep_stale_plugin_sessions() {
    let self_pid = std::process::id();
    let Ok(sessions) = list_sessions() else {
        return;
    };
    for s in sessions {
        if let Some(pid) = parse_plugin_session_pid(&s.name)
            && pid != self_pid
            && !is_process_alive(pid)
        {
            stop_session_by_name(&s.name, CONTROLTRACE_HANDLE::default());
        }
    }
}

fn current_parent_pid() -> Option<u32> {
    let self_pid = std::process::id();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ppid = None;
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            if entry.th32ProcessID == self_pid {
                ppid = Some(entry.th32ParentProcessID);
                break;
            }
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    ppid
}

fn spawn_parent_watchdog(
    stop: Arc<AtomicBool>,
    session_name: String,
    session_handle: u64,
    trace_handle: u64,
) {
    let Some(ppid) = current_parent_pid() else {
        return;
    };
    let Ok(parent) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, ppid) }) else {
        return;
    };
    let parent_raw = parent.0 as usize;
    let _ = thread::Builder::new()
        .name("etw-parent-watchdog".into())
        .spawn(move || {
            let parent_handle = HANDLE(parent_raw as *mut c_void);
            while !stop.load(Ordering::Relaxed) {
                let wait = unsafe { WaitForSingleObject(parent_handle, 500) };
                if wait == WAIT_OBJECT_0 {
                    stop.store(true, Ordering::SeqCst);
                    unsafe {
                        let _ = CloseTrace(PROCESSTRACE_HANDLE {
                            Value: trace_handle,
                        });
                    }
                    stop_session_by_name(
                        &session_name,
                        CONTROLTRACE_HANDLE {
                            Value: session_handle,
                        },
                    );
                    break;
                }
            }
            unsafe {
                let _ = CloseHandle(parent_handle);
            }
        });
}

impl EtwTraceIter {
    pub fn start(opts: TraceOptions, signals: Signals) -> Result<Self, WIN32_ERROR> {
        sweep_stale_plugin_sessions();
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let session_name = opts.session_name.unwrap_or_else(|| {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            format!("{PLUGIN_ETW_SESSION_PREFIX}{}_{id}", std::process::id())
        });
        if opts.replace_session {
            stop_session_by_name(&session_name, CONTROLTRACE_HANDLE::default());
        }
        let session_wide = to_wide(&session_name);

        let mut props_buf = alloc_trace_properties();
        {
            let props = unsafe { &mut *props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
            props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props.Wnode.ClientContext = 1; // QPC
            props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            props.LogFileNameOffset = 0;
        }

        let mut session_handle = CONTROLTRACE_HANDLE::default();
        let status = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(session_wide.as_ptr()),
                props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }

        let enable_status = unsafe {
            EnableTraceEx2(
                session_handle,
                &opts.provider_guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                opts.level,
                opts.keywords,
                0,
                0,
                None,
            )
        };
        if enable_status != ERROR_SUCCESS {
            stop_session_by_name(&session_name, session_handle);
            return Err(enable_status);
        }

        let (tx, rx) = mpsc::sync_channel::<Value>(1024);
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = Box::new(TraceContext {
            provider_name: opts.provider_name,
            event_id_filter: opts.event_id,
            raw_only: opts.raw_only,
            span: opts.span,
            stop: stop.clone(),
            tx,
        });
        let ctx_raw = Box::into_raw(ctx);

        let mut logger_name_buf = session_wide;
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name_buf.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            BufferCallback: Some(buffer_callback),
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            Context: ctx_raw.cast::<c_void>(),
            ..Default::default()
        };

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            let err = crate::win_util::last_win32_error();
            unsafe {
                drop(Box::from_raw(ctx_raw));
            }
            stop_session_by_name(&session_name, session_handle);
            return Err(err);
        }

        let th_val = trace_handle.Value;
        let ctx_addr = ctx_raw as usize;
        let cleanup_name = session_name.clone();
        let cleanup_handle = session_handle.Value;
        let worker = thread::spawn(move || {
            struct PanicSessionGuard(String, u64);
            impl Drop for PanicSessionGuard {
                fn drop(&mut self) {
                    stop_session_by_name(&self.0, CONTROLTRACE_HANDLE { Value: self.1 });
                }
            }
            let _session_guard = PanicSessionGuard(cleanup_name, cleanup_handle);
            let handles = [PROCESSTRACE_HANDLE { Value: th_val }];
            unsafe {
                let _ =
                    windows::Win32::System::Diagnostics::Etw::ProcessTrace(&handles, None, None);
                drop(Box::from_raw(ctx_addr as *mut TraceContext));
            }
        });

        spawn_parent_watchdog(
            stop.clone(),
            session_name.clone(),
            session_handle.Value,
            trace_handle.Value,
        );

        Ok(Self {
            session_name,
            session_handle,
            trace_handle,
            stop,
            rx,
            remaining: opts.limit,
            worker: Some(worker),
            signals,
        })
    }
}

pub fn stop_session(name: &str) -> Result<(), WIN32_ERROR> {
    let wide = to_wide(name);
    let mut props_buf = alloc_trace_properties();
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(wide.as_ptr()),
            props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status != ERROR_SUCCESS {
        Err(status)
    } else {
        Ok(())
    }
}

fn stop_session_by_name(name: &str, handle: CONTROLTRACE_HANDLE) {
    let wide = to_wide(name);
    let mut props_buf = alloc_trace_properties();
    unsafe {
        let _ = ControlTraceW(
            handle,
            PCWSTR(wide.as_ptr()),
            props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

impl Drop for EtwTraceIter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        unsafe {
            let _ = CloseTrace(self.trace_handle);
        }
        stop_session_by_name(&self.session_name, self.session_handle);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Iterator for EtwTraceIter {
    type Item = Value;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(rem) = self.remaining
            && rem == 0
        {
            return None;
        }
        loop {
            if self.signals.interrupted() {
                return None;
            }
            match self.rx.recv_timeout(Duration::from_millis(200)) {
                Ok(val) => {
                    if let Some(rem) = self.remaining.as_mut() {
                        *rem = rem.saturating_sub(1);
                    }
                    return Some(val);
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_parse_roundtrip() {
        let s = "{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}";
        let g = parse_guid(s).unwrap();
        assert_eq!(format_guid(&g), s);
        assert!(parse_guid("not-a-guid").is_err());
        assert!(parse_guid("00000000-0000-0000-éé-000000000000").is_err());
    }

    #[test]
    fn parses_plugin_session_pid() {
        assert_eq!(
            parse_plugin_session_pid("nu_plugin_windows_etw_1234_0"),
            Some(1234)
        );
        assert_eq!(parse_plugin_session_pid("EventLog-System"), None);
        assert_eq!(
            parse_plugin_session_pid("nu_plugin_windows_etw_bad_0"),
            None
        );
    }

    #[test]
    fn tdh_scalar_type_conversion() {
        let span = Span::test_data();
        assert_eq!(tdh_string_to_nu_value(8, "42", span).as_int().unwrap(), 42);
        assert!(tdh_string_to_nu_value(13, "true", span).as_bool().unwrap());
        assert_eq!(
            tdh_string_to_nu_value(1, "hello", span).as_str().unwrap(),
            "hello"
        );
    }
}
