use std::ffi::c_void;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::{ArgType, ExperimentalMarker};
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Signature, SyntaxShape, Type, Value, record,
};
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{PCSTR, PCWSTR};

use crate::WindowsPlugin;
use crate::complete::{positional_prefix, quote_if_needed, suggestion};
use crate::win_util::{complete_kernel_object_types, from_wide_slice, to_wide};

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(WinObj)]
}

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

#[repr(C)]
struct UnicodeString {
    length: u16,
    max_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct ObjectDirectoryInformation {
    name: UnicodeString,
    type_name: UnicodeString,
}

type NtOpenDirectoryObjectFn =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes) -> i32;
type NtQueryDirectoryObjectFn =
    unsafe extern "system" fn(HANDLE, *mut c_void, u32, u8, u8, *mut u32, *mut u32) -> i32;
type NtOpenSymbolicLinkObjectFn =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes) -> i32;
type NtQuerySymbolicLinkObjectFn =
    unsafe extern "system" fn(HANDLE, *mut UnicodeString, *mut u32) -> i32;

const DIRECTORY_QUERY: u32 = 0x0001;
const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_MORE_ENTRIES: i32 = 0x0000_0105;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;

struct ObjEntry {
    name: String,
    obj_type: String,
    target: Option<String>,
    full_path: String,
}

fn normalize_nt_path(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if !s.starts_with('\\') {
        s.insert(0, '\\');
    }
    if s.len() > 1 {
        s = s.trim_end_matches('\\').to_string();
    }
    s
}

fn join_nt_path(dir: &str, name: &str) -> String {
    if dir == "\\" {
        format!("\\{name}")
    } else {
        format!("{dir}\\{name}")
    }
}

fn unicode_to_string(us: &UnicodeString) -> String {
    if us.buffer.is_null() || us.length == 0 {
        return String::new();
    }
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    from_wide_slice(slice)
}

fn resolve_symlink(
    open_sym: NtOpenSymbolicLinkObjectFn,
    query_sym: NtQuerySymbolicLinkObjectFn,
    root: HANDLE,
    name: &str,
) -> Option<String> {
    let mut wide = to_wide(name);
    let byte_len = ((wide.len().saturating_sub(1)) * 2) as u16;
    let us = UnicodeString {
        length: byte_len,
        max_length: (wide.len() * 2) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: root,
        object_name: &us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };

    let mut link_handle = HANDLE::default();
    let status = unsafe { open_sym(&mut link_handle, SYMBOLIC_LINK_QUERY, &oa) };
    if status < 0 {
        return None;
    }
    let _guard = WinHandle(link_handle);

    let mut target_buf = vec![0u16; 1024];
    let mut target_us = UnicodeString {
        length: 0,
        max_length: (target_buf.len() * 2) as u16,
        buffer: target_buf.as_mut_ptr(),
    };
    let mut returned = 0u32;
    let qstatus = unsafe { query_sym(link_handle, &mut target_us, &mut returned) };
    if qstatus < 0 {
        return None;
    }
    let s = unicode_to_string(&target_us);
    if s.is_empty() { None } else { Some(s) }
}

fn list_object_directory(dir_path: &str, resolve_links: bool) -> Result<Vec<ObjEntry>, i32> {
    let ntdll_wide = to_wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }.map_err(|_| -1)?;

    let open_dir: NtOpenDirectoryObjectFn = unsafe {
        std::mem::transmute(
            GetProcAddress(ntdll, PCSTR(c"NtOpenDirectoryObject".as_ptr().cast())).ok_or(-1)?,
        )
    };
    let query_dir: NtQueryDirectoryObjectFn = unsafe {
        std::mem::transmute(
            GetProcAddress(ntdll, PCSTR(c"NtQueryDirectoryObject".as_ptr().cast())).ok_or(-1)?,
        )
    };
    let open_sym: NtOpenSymbolicLinkObjectFn = unsafe {
        std::mem::transmute(
            GetProcAddress(ntdll, PCSTR(c"NtOpenSymbolicLinkObject".as_ptr().cast())).ok_or(-1)?,
        )
    };
    let query_sym: NtQuerySymbolicLinkObjectFn = unsafe {
        std::mem::transmute(
            GetProcAddress(ntdll, PCSTR(c"NtQuerySymbolicLinkObject".as_ptr().cast())).ok_or(-1)?,
        )
    };

    let norm = normalize_nt_path(dir_path);
    let mut wide = to_wide(&norm);
    let byte_len = ((wide.len().saturating_sub(1)) * 2) as u16;
    let us = UnicodeString {
        length: byte_len,
        max_length: (wide.len() * 2) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE::default(),
        object_name: &us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };

    let mut dir_handle = HANDLE::default();
    let status = unsafe { open_dir(&mut dir_handle, DIRECTORY_QUERY, &oa) };
    if status < 0 {
        return Err(status);
    }
    let dir_guard = WinHandle(dir_handle);

    let mut buf = vec![0u8; 64 * 1024];
    let mut context = 0u32;
    let mut restart: u8 = 1;
    let mut entries = Vec::new();

    loop {
        let mut ret_len = 0u32;
        let qstatus = unsafe {
            query_dir(
                dir_guard.0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                0,
                restart,
                &mut context,
                &mut ret_len,
            )
        };
        restart = 0;

        if qstatus == STATUS_NO_MORE_ENTRIES {
            break;
        }
        if qstatus < 0 {
            return Err(qstatus);
        }

        let mut ptr = buf.as_ptr().cast::<ObjectDirectoryInformation>();
        loop {
            let item = unsafe { &*ptr };
            if item.name.buffer.is_null() && item.type_name.buffer.is_null() {
                break;
            }
            let name = unicode_to_string(&item.name);
            let obj_type = unicode_to_string(&item.type_name);
            let target = if resolve_links && obj_type == "SymbolicLink" {
                resolve_symlink(open_sym, query_sym, dir_guard.0, &name)
            } else {
                None
            };
            let full_path = join_nt_path(&norm, &name);
            entries.push(ObjEntry {
                name,
                obj_type,
                target,
                full_path,
            });
            ptr = unsafe { ptr.add(1) };
        }

        if qstatus != STATUS_MORE_ENTRIES {
            break;
        }
    }

    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(entries)
}

fn complete_nt_path(prefix: &str) -> Option<Vec<DynamicSuggestion>> {
    let normalized = prefix.trim().replace('/', "\\");
    let (parent, child_prefix) = if normalized.is_empty() || normalized == "\\" {
        ("\\", "")
    } else if let Some((p, c)) = normalized.rsplit_once('\\') {
        let dir = if p.is_empty() { "\\" } else { p };
        (dir, c)
    } else {
        ("\\", normalized.as_str())
    };

    let entries = list_object_directory(parent, false).ok()?;
    let child_lower = child_prefix.to_lowercase();
    let matches: Vec<DynamicSuggestion> = entries
        .into_iter()
        .filter(|e| e.obj_type == "Directory" && e.name.to_lowercase().starts_with(&child_lower))
        .take(100)
        .map(|e| {
            let full = format!("{}\\", e.full_path);
            suggestion(quote_if_needed(&full), Some("Directory".into()), false)
        })
        .collect();
    Some(matches)
}

struct WinObj;

impl SimplePluginCommand for WinObj {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "winobj"
    }

    fn description(&self) -> &str {
        r"Browse the Windows NT Object Manager namespace (\, \Device, \BaseNamedObjects, \GLOBAL??, \KnownDlls)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::String,
                r"NT Object Manager directory path (default: '\').",
            )
            .named(
                "type",
                SyntaxShape::String,
                "Filter by NT object type (e.g. SymbolicLink, Directory, Device, Mutant).",
                Some('t'),
            )
            .input_output_type(Type::Nothing, Type::table())
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let path: String = call.opt(0)?.unwrap_or_else(|| "\\".into());
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let type_filter: Option<String> = call.get_flag("type")?;

        let entries = list_object_directory(&path, true).map_err(|status| {
            LabeledError::new(format!(
                "failed to open NT object directory '{path}' (NTSTATUS {:#010X})",
                status as u32
            ))
            .with_label("NtOpenDirectoryObject failed", path_span)
        })?;

        let rows: Vec<Value> = entries
            .into_iter()
            .filter(|e| match &type_filter {
                Some(want) => e.obj_type.eq_ignore_ascii_case(want),
                None => true,
            })
            .map(|e| {
                let target_val = match e.target {
                    Some(t) => Value::string(t, span),
                    None => Value::nothing(span),
                };
                Value::record(
                    record! {
                        "name" => Value::string(e.name, span),
                        "type" => Value::string(e.obj_type, span),
                        "target" => target_val,
                        "path" => Value::string(e.full_path, span),
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }

    fn get_dynamic_completion(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: ExperimentalMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Positional(0) => complete_nt_path(&positional_prefix(&call, 0)),
            ArgType::Flag(f) if f == "type" => complete_kernel_object_types(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn winobj_lists_root_and_global_symlinks() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let root = test
            .eval("winobj")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = root.as_list().unwrap();
        assert!(list.iter().any(|v| {
            v.as_record()
                .ok()
                .and_then(|r| r.get("name"))
                .and_then(|n| n.as_str().ok())
                == Some("Device")
        }));

        let global = test
            .eval(r"winobj \GLOBAL??")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(global.as_list().unwrap().iter().any(|v| {
            v.as_record()
                .ok()
                .and_then(|r| r.get("name"))
                .and_then(|n| n.as_str().ok())
                == Some("C:")
        }));
    }
}
