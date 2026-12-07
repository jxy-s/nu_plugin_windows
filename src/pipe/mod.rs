use std::ffi::c_void;

use nu_plugin::{EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand};
use nu_protocol::{Category, LabeledError, Signature, SyntaxShape, Type, Value, record};
use windows::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{PCSTR, PCWSTR};

use crate::WindowsPlugin;
use crate::win_util::{from_wide_slice, last_win32_error, to_wide, win32_code_error};

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(PipeList)]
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
struct IoStatusBlock {
    status: i32,
    information: usize,
}

#[repr(C)]
struct FileDirectoryInformation {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,     // Current instances on NPFS
    allocation_size: i64, // Max instances on NPFS (-1 = unlimited)
    file_attributes: u32,
    file_name_length: u32,
    file_name: [u16; 1],
}

type NtQueryDirectoryFileFn = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    u32,
    u8,
    *const c_void,
    u8,
) -> i32;

const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
const FILE_DIRECTORY_INFORMATION_CLASS: u32 = 1;

struct PipeEntry {
    name: String,
    instances: i64,
    max_instances: Option<i64>,
}

fn list_named_pipes() -> Result<Vec<PipeEntry>, WIN32_ERROR> {
    let pipe_dir = to_wide(r"\\.\pipe\");
    let handle = unsafe {
        CreateFileW(
            PCWSTR(pipe_dir.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|_| last_win32_error())?;
    let guard = WinHandle(handle);

    let ntdll_wide = to_wide("ntdll.dll");
    let ntdll =
        unsafe { GetModuleHandleW(PCWSTR(ntdll_wide.as_ptr())) }.map_err(|_| last_win32_error())?;
    let proc = unsafe { GetProcAddress(ntdll, PCSTR(c"NtQueryDirectoryFile".as_ptr().cast())) }
        .ok_or_else(last_win32_error)?;
    let nt_qdf: NtQueryDirectoryFileFn = unsafe { std::mem::transmute(proc) };

    let mut buf = vec![0u8; 64 * 1024];
    let mut entries = Vec::new();
    let mut restart: u8 = 1;

    loop {
        let mut iosb = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            nt_qdf(
                guard.0,
                HANDLE::default(),
                std::ptr::null(),
                std::ptr::null(),
                &mut iosb,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                FILE_DIRECTORY_INFORMATION_CLASS,
                0,
                std::ptr::null(),
                restart,
            )
        };
        restart = 0;

        if status == STATUS_NO_MORE_FILES {
            break;
        }
        if status < 0 {
            return Err(WIN32_ERROR(status as u32));
        }

        let mut offset = 0usize;
        loop {
            if offset + std::mem::size_of::<FileDirectoryInformation>() > buf.len() {
                break;
            }
            let info = unsafe { &*(buf.as_ptr().add(offset).cast::<FileDirectoryInformation>()) };
            let name_len = (info.file_name_length / 2) as usize;
            let name_slice =
                unsafe { std::slice::from_raw_parts(info.file_name.as_ptr(), name_len) };
            let name = from_wide_slice(name_slice);
            // NPFS stores unlimited max instances as 32-bit -1 (zero-extended to u32::MAX in i64).
            let max_inst = if info.allocation_size < 0 || info.allocation_size == u32::MAX as i64 {
                None
            } else {
                Some(info.allocation_size)
            };

            entries.push(PipeEntry {
                name,
                instances: info.end_of_file,
                max_instances: max_inst,
            });

            if info.next_entry_offset == 0 {
                break;
            }
            offset += info.next_entry_offset as usize;
        }
    }

    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(entries)
}

struct PipeList;

impl SimplePluginCommand for PipeList {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pipelist"
    }

    fn description(&self) -> &str {
        r"List active Windows named pipes (\\.\pipe\*) with current and maximum instance counts."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "filter",
                SyntaxShape::String,
                "Optional case-insensitive substring filter.",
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
        let filter: Option<String> = call.opt(0)?;
        let needle = filter.map(|s| s.to_lowercase());

        let pipes = list_named_pipes()
            .map_err(|c| win32_code_error(c, "failed to enumerate named pipes", span))?;

        let rows: Vec<Value> = pipes
            .into_iter()
            .filter(|p| match &needle {
                Some(n) => p.name.to_lowercase().contains(n),
                None => true,
            })
            .map(|p| {
                let max_val = match p.max_instances {
                    Some(m) => Value::int(m, span),
                    None => Value::nothing(span),
                };
                let full_path = format!(r"\\.\pipe\{}", p.name);
                Value::record(
                    record! {
                        "name" => Value::string(p.name, span),
                        "instances" => Value::int(p.instances, span),
                        "max_instances" => max_val,
                        "path" => Value::string(full_path, span),
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn pipelist_returns_pipes() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("pipelist")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!val.as_list().unwrap().is_empty());
    }
}
