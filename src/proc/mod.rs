mod win32;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Signature, Span, SyntaxShape, Type, Value, record,
};

use crate::WindowsPlugin;
use crate::complete::{positional_prefix, suggestion};
use crate::win_util::{complete_kernel_object_types, win32_code_error};

use win32::{
    HandleQueryOptions, close_remote_handle, get_token_detail, inspect_process_basic, list_handles,
    list_modules, list_process_ids_fast, list_processes,
};

fn complete_pid(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let prefix = positional_prefix(call, 0);
    let procs = list_process_ids_fast().ok()?;
    let items: Vec<DynamicSuggestion> = procs
        .into_iter()
        .filter(|(pid, name)| {
            let pid_str = pid.to_string();
            pid_str.starts_with(&prefix) || name.to_lowercase().contains(&prefix.to_lowercase())
        })
        .take(100)
        .map(|(pid, name)| suggestion(pid.to_string(), Some(name), true))
        .collect();
    Some(items)
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(ProcLs),
        Box::new(ProcTokens),
        Box::new(ProcModules),
        Box::new(ProcHandles),
        Box::new(ProcCloseHandle),
        Box::new(ProcEnrich),
    ]
}

fn opt_str(o: Option<&str>, span: Span) -> Value {
    match o {
        Some(s) => Value::string(s, span),
        None => Value::nothing(span),
    }
}

fn opt_string(o: Option<String>, span: Span) -> Value {
    match o {
        Some(s) => Value::string(s, span),
        None => Value::nothing(span),
    }
}

fn opt_u32(o: Option<u32>, span: Span) -> Value {
    match o {
        Some(v) => Value::int(v as i64, span),
        None => Value::nothing(span),
    }
}

fn opt_bool(o: Option<bool>, span: Span) -> Value {
    match o {
        Some(b) => Value::bool(b, span),
        None => Value::nothing(span),
    }
}

fn parse_pid_arg(call: &EvaluatedCall, span: Span) -> Result<u32, LabeledError> {
    let raw: i64 = call.req(0)?;
    let arg_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
    u32::try_from(raw).map_err(|_| {
        LabeledError::new("PID must be a non-negative 32-bit integer")
            .with_label("invalid pid", arg_span)
    })
}

// ---------------------------------------------------------------------------
// proc ls
// ---------------------------------------------------------------------------

struct ProcLs;

impl SimplePluginCommand for ProcLs {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc ls"
    }

    fn description(&self) -> &str {
        "List Windows processes with session ID, user, integrity level, elevation, WOW64, and image path."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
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
        let procs = list_processes()
            .map_err(|c| win32_code_error(c, "failed to enumerate processes", span))?;

        let rows: Vec<Value> = procs
            .into_iter()
            .map(|p| {
                Value::record(
                    record! {
                        "pid" => Value::int(p.pid as i64, span),
                        "ppid" => Value::int(p.ppid as i64, span),
                        "name" => Value::string(p.name, span),
                        "threads" => Value::int(p.threads as i64, span),
                        "session_id" => opt_u32(p.session_id, span),
                        "user" => opt_string(p.user, span),
                        "integrity" => opt_str(p.integrity, span),
                        "elevated" => opt_bool(p.elevated, span),
                        "wow64" => opt_bool(p.wow64, span),
                        "path" => opt_string(p.path, span),
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }
}

// ---------------------------------------------------------------------------
// proc tokens
// ---------------------------------------------------------------------------

struct ProcTokens;

impl SimplePluginCommand for ProcTokens {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc tokens"
    }

    fn description(&self) -> &str {
        "Inspect a process's access token (user, integrity, elevation, privileges, and groups)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("pid", SyntaxShape::Int, "Process ID.")
            .input_output_type(Type::Nothing, Type::record())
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
        let pid = parse_pid_arg(call, span)?;
        let pid_span = call.nth(0).map(|v| v.span()).unwrap_or(span);

        let detail = get_token_detail(pid).map_err(|c| {
            win32_code_error(
                c,
                format!("failed to inspect token for PID {pid}"),
                pid_span,
            )
        })?;

        let privs: Vec<Value> = detail
            .privileges
            .into_iter()
            .map(|p| {
                Value::record(
                    record! {
                        "name" => Value::string(p.name, span),
                        "enabled" => Value::bool(p.enabled, span),
                        "enabled_by_default" => Value::bool(p.enabled_by_default, span),
                        "removed" => Value::bool(p.removed, span),
                    },
                    span,
                )
            })
            .collect();

        let groups: Vec<Value> = detail
            .groups
            .into_iter()
            .map(|g| {
                let attrs: Vec<Value> = g
                    .attributes
                    .into_iter()
                    .map(|a| Value::string(a, span))
                    .collect();
                Value::record(
                    record! {
                        "account" => Value::string(g.account, span),
                        "sid" => Value::string(g.sid, span),
                        "attributes" => Value::list(attrs, span),
                    },
                    span,
                )
            })
            .collect();

        let rid_val = match detail.integrity_rid {
            Some(r) => Value::string(format!("{r:#06X}"), span),
            None => Value::nothing(span),
        };

        Ok(Value::record(
            record! {
                "pid" => Value::int(detail.pid as i64, span),
                "user" => opt_string(detail.user, span),
                "user_sid" => opt_string(detail.user_sid, span),
                "integrity" => opt_str(detail.integrity, span),
                "integrity_rid" => rid_val,
                "elevated" => opt_bool(detail.elevated, span),
                "elevation_type" => opt_str(detail.elevation_type, span),
                "session_id" => opt_u32(detail.session_id, span),
                "app_container" => opt_bool(detail.app_container, span),
                "privileges" => Value::list(privs, span),
                "groups" => Value::list(groups, span),
            },
            span,
        ))
    }

    fn get_dynamic_completion(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: crate::complete::CompletionMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Positional(0) => complete_pid(&call),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// proc modules
// ---------------------------------------------------------------------------

struct ProcModules;

impl SimplePluginCommand for ProcModules {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc modules"
    }

    fn description(&self) -> &str {
        "List loaded DLLs/modules for a process."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("pid", SyntaxShape::Int, "Process ID.")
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
        let pid = parse_pid_arg(call, span)?;
        let pid_span = call.nth(0).map(|v| v.span()).unwrap_or(span);

        let modules = list_modules(pid).map_err(|c| {
            win32_code_error(c, format!("failed to list modules for PID {pid}"), pid_span)
        })?;

        let rows: Vec<Value> = modules
            .into_iter()
            .map(|m| {
                Value::record(
                    record! {
                        "name" => Value::string(m.name, span),
                        "base" => Value::int(m.base as i64, span),
                        "size" => Value::filesize(m.size as i64, span),
                        "path" => Value::string(m.path, span),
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
        _experimental: crate::complete::CompletionMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Positional(0) => complete_pid(&call),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// proc handles
// ---------------------------------------------------------------------------

struct ProcHandles;

impl SimplePluginCommand for ProcHandles {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc handles"
    }

    fn description(&self) -> &str {
        "List or search open kernel handles for a process or across the entire system."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional("pid", SyntaxShape::Int, "Process ID (omit to search across all processes).")
            .named(
                "filter",
                SyntaxShape::String,
                "Case-insensitive substring match on handle name (e.g. a filename or mutex; enables file path resolution).",
                Some('f'),
            )
            .named(
                "type",
                SyntaxShape::String,
                "Filter by object type (e.g. File, Key, Mutant, Section).",
                Some('t'),
            )
            .switch(
                "files",
                "Resolve disk file paths for File handles (auto-enabled by --filter or --type File).",
                None,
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
        let pid: Option<u32> = match call.opt::<i64>(0)? {
            Some(raw) => {
                let arg_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
                let p = u32::try_from(raw).map_err(|_| {
                    LabeledError::new("PID must be a non-negative 32-bit integer")
                        .with_label("invalid pid", arg_span)
                })?;
                Some(p)
            }
            None => None,
        };

        let name_filter: Option<String> = call.get_flag("filter")?;
        let type_filter: Option<String> = call.get_flag("type")?;
        let resolve_files = call.has_flag("files")?;

        let opts = HandleQueryOptions {
            pid,
            type_filter,
            name_filter,
            resolve_files,
        };

        let handles = list_handles(&opts)
            .map_err(|msg| LabeledError::new(msg).with_label("handle enumeration failed", span))?;

        let rows: Vec<Value> = handles
            .into_iter()
            .map(|h| {
                Value::record(
                    record! {
                        "pid" => Value::int(h.pid as i64, span),
                        "process" => Value::string(h.process, span),
                        "handle" => Value::int(h.handle as i64, span),
                        "type" => Value::string(h.obj_type, span),
                        "access" => Value::int(h.access as i64, span),
                        "object" => Value::int(h.object as i64, span),
                        "name" => opt_string(h.name, span),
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
        _experimental: crate::complete::CompletionMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Positional(0) => complete_pid(&call),
            ArgType::Flag(f) if f == "type" => complete_kernel_object_types(),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// proc close-handle
// ---------------------------------------------------------------------------

struct ProcCloseHandle;

fn parse_handle_value(val: &Value) -> Result<u64, LabeledError> {
    let span = val.span();
    match val {
        Value::Int { val: n, .. } => Ok(*n as u64),
        Value::String { val: s, .. } => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).map_err(|_| {
                    LabeledError::new(format!("invalid hex handle '{s}'"))
                        .with_label("invalid handle", span)
                })
            } else {
                trimmed.parse::<u64>().map_err(|_| {
                    LabeledError::new(format!("invalid handle '{s}'"))
                        .with_label("invalid handle", span)
                })
            }
        }
        other => Err(LabeledError::new(format!(
            "expected handle as int or hex string (e.g. '0x1A4'), got {}",
            other.get_type()
        ))
        .with_label("invalid handle", span)),
    }
}

impl SimplePluginCommand for ProcCloseHandle {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc close-handle"
    }

    fn description(&self) -> &str {
        "Force-close a kernel handle in a target process (pass <pid> <handle> or pipe from `proc handles`)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional("pid", SyntaxShape::Int, "Target process ID.")
            .optional(
                "handle",
                SyntaxShape::OneOf(vec![SyntaxShape::Int, SyntaxShape::String]),
                "Handle value (int or hex string like '0x1A4').",
            )
            .switch(
                "all",
                "Required when closing multiple piped rows from `proc handles`.",
                None,
            )
            .input_output_types(vec![
                (Type::Nothing, Type::record()),
                (Type::record(), Type::record()),
                (Type::table(), Type::table()),
            ])
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let allow_multi = call.has_flag("all")?;

        if call.nth(0).is_some() {
            let pid = parse_pid_arg(call, span)?;
            let handle_arg = call.nth(1).ok_or_else(|| {
                LabeledError::new("missing handle argument")
                    .with_label("provide a handle value (e.g. 0x1A4)", span)
            })?;
            let handle_val = parse_handle_value(&handle_arg)?;
            close_remote_handle(pid, handle_val, None, None, None)
                .map_err(|msg| LabeledError::new(msg).with_label("failed to close handle", span))?;
            return Ok(Value::record(
                record! {
                    "pid" => Value::int(pid as i64, span),
                    "handle" => Value::int(handle_val as i64, span),
                    "closed" => Value::bool(true, span),
                    "error" => Value::nothing(span),
                },
                span,
            ));
        }

        let close_row = |rec_val: &Value| -> Result<Value, LabeledError> {
            let rec = rec_val.as_record().map_err(|_| {
                LabeledError::new("expected record with `pid` and `handle` columns")
                    .with_label("not a record", rec_val.span())
            })?;
            let pid_val = rec.get("pid").ok_or_else(|| {
                LabeledError::new("missing `pid` column")
                    .with_label("expected `pid`", rec_val.span())
            })?;
            let pid = u32::try_from(pid_val.as_int().map_err(|_| {
                LabeledError::new("`pid` must be an integer")
                    .with_label("invalid pid", pid_val.span())
            })?)
            .map_err(|_| {
                LabeledError::new("`pid` out of range").with_label("invalid pid", pid_val.span())
            })?;
            let h_val = rec.get("handle").ok_or_else(|| {
                LabeledError::new("missing `handle` column")
                    .with_label("expected `handle`", rec_val.span())
            })?;
            let handle_num = parse_handle_value(h_val)?;
            let expected_obj = rec.get("object").and_then(|v| parse_handle_value(v).ok());
            let expected_type = rec.get("type").and_then(|v| v.as_str().ok());
            let expected_name = rec.get("name").and_then(|v| v.as_str().ok());

            match close_remote_handle(pid, handle_num, expected_obj, expected_type, expected_name) {
                Ok(()) => Ok(Value::record(
                    record! {
                        "pid" => Value::int(pid as i64, span),
                        "handle" => Value::int(handle_num as i64, span),
                        "closed" => Value::bool(true, span),
                        "error" => Value::nothing(span),
                    },
                    span,
                )),
                Err(msg) => Ok(Value::record(
                    record! {
                        "pid" => Value::int(pid as i64, span),
                        "handle" => Value::int(handle_num as i64, span),
                        "closed" => Value::bool(false, span),
                        "error" => Value::string(msg, span),
                    },
                    span,
                )),
            }
        };

        match input {
            Value::List { vals, .. } => {
                if vals.len() > 1 && !allow_multi {
                    return Err(LabeledError::new(format!(
                        "refusing to close {} handles without --all",
                        vals.len()
                    ))
                    .with_label("pass --all to confirm closing multiple handles", span));
                }
                let mut results = Vec::with_capacity(vals.len());
                for item in vals {
                    results.push(close_row(item)?);
                }
                Ok(Value::list(results, span))
            }
            Value::Record { .. } => close_row(input),
            _ => Err(LabeledError::new(
                "missing pid/handle arguments or piped `proc handles` rows",
            )
            .with_label("pass `<pid> <handle>` or pipe from `proc handles`", span)),
        }
    }

    fn get_dynamic_completion(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: crate::complete::CompletionMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Positional(0) => complete_pid(&call),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// proc enrich
// ---------------------------------------------------------------------------

struct ProcEnrich;

impl SimplePluginCommand for ProcEnrich {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "proc enrich"
    }

    fn description(&self) -> &str {
        "Enrich a table or record (such as `ps` output) with Windows user, integrity, elevation, session, and path."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .named(
                "column",
                SyntaxShape::String,
                "Column containing the process ID (default: 'pid').",
                Some('c'),
            )
            .input_output_types(vec![
                (Type::table(), Type::table()),
                (Type::record(), Type::record()),
            ])
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let col: String = call.get_flag("column")?.unwrap_or_else(|| "pid".into());

        match input {
            Value::List { vals, .. } => {
                let mut out = Vec::with_capacity(vals.len());
                for item in vals {
                    out.push(enrich_record(item, &col, span)?);
                }
                Ok(Value::list(out, span))
            }
            Value::Record { .. } => enrich_record(input, &col, span),
            other => Err(LabeledError::new(format!(
                "expected table or record input, got {}",
                other.get_type()
            ))
            .with_label(
                "pipe a table (like `ps`) or record into `proc enrich`",
                span,
            )),
        }
    }
}

fn enrich_record(val: &Value, col: &str, span: Span) -> Result<Value, LabeledError> {
    let mut rec = val
        .as_record()
        .map_err(|_| {
            LabeledError::new("expected record element in table")
                .with_label("not a record", val.span())
        })?
        .clone();

    let pid = rec
        .get(col)
        .and_then(|v| v.as_int().ok())
        .and_then(|n| u32::try_from(n).ok());

    match pid {
        Some(p) => {
            let extra = inspect_process_basic(p);
            rec.insert("session_id", opt_u32(extra.session_id, span));
            rec.insert("user", opt_string(extra.user, span));
            rec.insert("integrity", opt_str(extra.integrity, span));
            rec.insert("elevated", opt_bool(extra.elevated, span));
            rec.insert("wow64", opt_bool(extra.wow64, span));
            rec.insert("path", opt_string(extra.path, span));
        }
        None => {
            rec.insert("session_id", Value::nothing(span));
            rec.insert("user", Value::nothing(span));
            rec.insert("integrity", Value::nothing(span));
            rec.insert("elevated", Value::nothing(span));
            rec.insert("wow64", Value::nothing(span));
            rec.insert("path", Value::nothing(span));
        }
    }

    Ok(Value::record(rec, span))
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn proc_inspect_self() {
        let pid = std::process::id();
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let procs = test
            .eval("proc ls")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!procs.as_list().unwrap().is_empty());

        let tok = test
            .eval(&format!("proc tokens {pid}"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let trec = tok.as_record().unwrap();
        assert!(trec.get("user").unwrap().as_str().is_ok());
        assert!(trec.get("integrity").unwrap().as_str().is_ok());

        let mods = test
            .eval(&format!("proc modules {pid}"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!mods.as_list().unwrap().is_empty());

        let handles = test
            .eval(&format!("proc handles {pid}"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!handles.as_list().unwrap().is_empty());

        // Guardrails: refuse closing handles in our own process and refuse multi-row close without --all.
        assert!(test.eval(&format!("proc close-handle {pid} 0x4")).is_err());
        assert!(
            test.eval(&format!("proc handles {pid} | first 2 | proc close-handle"))
                .is_err()
        );
    }

    #[test]
    fn proc_close_handle_checks_name_when_object_is_zero() {
        use std::process::{Command, Stdio};

        let tmp_name = format!(
            "nu_plugin_windows_close_handle_test_{}.tmp",
            std::process::id()
        );
        let tmp_path = std::env::temp_dir().join(&tmp_name);
        let file = std::fs::File::create(&tmp_path).expect("create temp file");

        let mut child = Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::from(file))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping.exe");
        let child_pid = child.id();

        {
            // Find the temp file handle in the child process.
            let opts = super::win32::HandleQueryOptions {
                pid: Some(child_pid),
                type_filter: Some("File".to_string()),
                name_filter: None,
                resolve_files: true,
            };
            let mut found = None;
            for _ in 0..20 {
                if let Ok(handles) = super::win32::list_handles(&opts)
                    && let Some(h) = handles.into_iter().find(|h| {
                        h.name
                            .as_deref()
                            .map(|n| {
                                n.to_ascii_lowercase()
                                    .contains(&tmp_name.to_ascii_lowercase())
                            })
                            .unwrap_or(false)
                    })
                {
                    found = Some(h);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let target = found.expect("child process should hold temp file handle");
            let target_name = target
                .name
                .as_deref()
                .expect("target handle should have a name");

            // With object=0 (unelevated snapshot), a mismatched name must be rejected.
            let mismatch = super::win32::close_remote_handle(
                child_pid,
                target.handle,
                Some(0),
                Some("File"),
                Some("C:\\definitely\\not\\this\\file.tmp"),
            );
            assert!(
                mismatch.is_err(),
                "expected mismatch error when object==0 and name differs"
            );

            // Matching name must succeed and close the handle.
            super::win32::close_remote_handle(
                child_pid,
                target.handle,
                Some(0),
                Some("File"),
                Some(target_name),
            )
            .expect("closing matching handle should succeed");
        };

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&tmp_path);
    }
}
