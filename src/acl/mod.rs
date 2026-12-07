mod win32;

use std::path::{Path, PathBuf};

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::{ArgType, ExperimentalMarker};
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Signature, Span, SyntaxShape, Type, Value, record,
};

use crate::WindowsPlugin;
use crate::complete::{flag_value, positional_prefix, static_suggestions};
use crate::win_util::win32_code_error;

use win32::{ObjectKind, get_acl, list_ads};

const ACL_TYPES: &[(&str, &str)] = &[
    ("file", "NTFS file or directory (default)"),
    ("reg", "Windows Registry key"),
    ("service", "Windows Service"),
];

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(AclGet), Box::new(AclAds), Box::new(AclEnrich)]
}

fn resolve_file_path(
    engine: &EngineInterface,
    raw: &str,
    span: Span,
) -> Result<PathBuf, LabeledError> {
    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let cwd = engine.get_current_dir().map_err(|e| {
        LabeledError::new(format!("failed to get current directory: {e}"))
            .with_label("cwd lookup failed", span)
    })?;
    Ok(Path::new(&cwd).join(p))
}

fn normalize_reg_acl_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('\\');
    let (head, rest) = match trimmed.split_once('\\') {
        Some((h, r)) => (h, Some(r)),
        None => (trimmed, None),
    };
    let hive = head.trim_end_matches(':');
    let mapped = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" | "MACHINE" => "MACHINE",
        "HKCU" | "HKEY_CURRENT_USER" | "CURRENT_USER" => "CURRENT_USER",
        "HKCR" | "HKEY_CLASSES_ROOT" | "CLASSES_ROOT" => "CLASSES_ROOT",
        "HKU" | "HKEY_USERS" | "USERS" => "USERS",
        "HKCC" | "HKEY_CURRENT_CONFIG" | "CURRENT_CONFIG" => "CURRENT_CONFIG",
        _ => return trimmed.to_string(),
    };
    match rest {
        Some(r) if !r.is_empty() => format!("{mapped}\\{r}"),
        _ => mapped.to_string(),
    }
}

// ---------------------------------------------------------------------------
// acl get
// ---------------------------------------------------------------------------

struct AclGet;

impl SimplePluginCommand for AclGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "acl get"
    }

    fn description(&self) -> &str {
        "Inspect owner, SDDL, and DACL entries for a file, directory, registry key, or service."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "target",
                SyntaxShape::String,
                "File path, registry path, or service name.",
            )
            .named(
                "type",
                SyntaxShape::String,
                "Object type: 'file' (default), 'reg', or 'service'.",
                Some('t'),
            )
            .input_output_type(Type::Nothing, Type::record())
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let raw_target: String = call.req(0)?;
        let target_span = call.nth(0).map(|v| v.span()).unwrap_or(span);

        let kind = match call.get_flag_value("type") {
            Some(val) => {
                let fspan = val.span();
                let s = val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --type flag")
                        .with_label("expected 'file', 'reg', or 'service'", fspan)
                })?;
                ObjectKind::parse(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid type", fspan))?
            }
            None => ObjectKind::File,
        };

        let resolved = match kind {
            ObjectKind::File => resolve_file_path(engine, &raw_target, target_span)?
                .to_string_lossy()
                .into_owned(),
            ObjectKind::Registry => normalize_reg_acl_path(&raw_target),
            ObjectKind::Service => raw_target,
        };

        let info = get_acl(&resolved, kind).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to read ACL for '{resolved}'"),
                target_span,
            )
        })?;

        Ok(info.to_nu_value(span))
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
            ArgType::Flag(f) if f == "type" => static_suggestions(ACL_TYPES),
            ArgType::Positional(0) => {
                let kind = flag_value(&call, "type", Some("t"))
                    .and_then(|s| ObjectKind::parse(&s).ok())
                    .unwrap_or(ObjectKind::File);
                match kind {
                    ObjectKind::File => None,
                    ObjectKind::Service => {
                        #[cfg(feature = "svc")]
                        {
                            crate::svc::complete_service_name(&positional_prefix(&call, 0))
                        }
                        #[cfg(not(feature = "svc"))]
                        {
                            None
                        }
                    }
                    ObjectKind::Registry => {
                        #[cfg(feature = "reg")]
                        {
                            crate::reg::complete_reg_path(
                                &positional_prefix(&call, 0),
                                Default::default(),
                            )
                        }
                        #[cfg(not(feature = "reg"))]
                        {
                            None
                        }
                    }
                }
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// acl ads
// ---------------------------------------------------------------------------

struct AclAds;

impl SimplePluginCommand for AclAds {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "acl ads"
    }

    fn description(&self) -> &str {
        "List NTFS Alternate Data Streams on a file or directory."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "path",
                SyntaxShape::Filepath,
                "Path to NTFS file or directory.",
            )
            .switch("all", "Include the default '::$DATA' stream.", Some('a'))
            .input_output_type(Type::Nothing, Type::table())
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let raw_path: String = call.req(0)?;
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let include_default = call.has_flag("all")?;

        let full = resolve_file_path(engine, &raw_path, path_span)?;
        let full_str = full.to_string_lossy().into_owned();

        let entries = list_ads(&full_str).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to list streams for '{full_str}'"),
                path_span,
            )
        })?;

        let rows: Vec<Value> = entries
            .into_iter()
            .filter(|e| include_default || !e.is_default)
            .map(|e| {
                Value::record(
                    record! {
                        "stream" => Value::string(e.stream, span),
                        "size" => Value::filesize(e.size, span),
                        "is_default" => Value::bool(e.is_default, span),
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }
}

// ---------------------------------------------------------------------------
// acl enrich
// ---------------------------------------------------------------------------

struct AclEnrich;

impl SimplePluginCommand for AclEnrich {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "acl enrich"
    }

    fn description(&self) -> &str {
        "Enrich a table or record (such as `ls` output) with Windows owner and ACL columns."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .named(
                "column",
                SyntaxShape::String,
                "Column containing the file path (default: 'name').",
                Some('c'),
            )
            .switch("sddl", "Also include the SDDL column.", Some('s'))
            .input_output_types(vec![
                (Type::table(), Type::table()),
                (Type::record(), Type::record()),
            ])
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let col: String = call.get_flag("column")?.unwrap_or_else(|| "name".into());
        let include_sddl = call.has_flag("sddl")?;
        let cwd = engine.get_current_dir().unwrap_or_default();

        match input {
            Value::List { vals, .. } => {
                let mut out = Vec::with_capacity(vals.len());
                for item in vals {
                    out.push(enrich_record(item, &col, &cwd, include_sddl, span)?);
                }
                Ok(Value::list(out, span))
            }
            Value::Record { .. } => enrich_record(input, &col, &cwd, include_sddl, span),
            other => Err(LabeledError::new(format!(
                "expected table or record input, got {}",
                other.get_type()
            ))
            .with_label("pipe a table (like `ls`) or record into `acl enrich`", span)),
        }
    }
}

fn enrich_record(
    val: &Value,
    col: &str,
    cwd: &str,
    include_sddl: bool,
    span: Span,
) -> Result<Value, LabeledError> {
    let mut rec = val
        .as_record()
        .map_err(|_| {
            LabeledError::new("expected record element in table")
                .with_label("not a record", val.span())
        })?
        .clone();

    let path_str = rec.get(col).and_then(|v| v.as_str().ok()).map(|s| {
        let p = Path::new(s);
        if p.is_absolute() {
            p.to_string_lossy().into_owned()
        } else {
            Path::new(cwd).join(p).to_string_lossy().into_owned()
        }
    });

    match path_str.and_then(|p| get_acl(&p, ObjectKind::File).ok()) {
        Some(info) => {
            let owner_val = match info.owner {
                Some(o) => Value::string(o, span),
                None => Value::nothing(span),
            };
            let sid_val = match info.owner_sid {
                Some(s) => Value::string(s, span),
                None => Value::nothing(span),
            };
            rec.insert("owner", owner_val);
            rec.insert("owner_sid", sid_val);
            rec.insert("ace_count", Value::int(info.aces.len() as i64, span));
            if include_sddl {
                let sddl_val = match info.sddl {
                    Some(s) => Value::string(s, span),
                    None => Value::nothing(span),
                };
                rec.insert("sddl", sddl_val);
            }
        }
        None => {
            rec.insert("owner", Value::nothing(span));
            rec.insert("owner_sid", Value::nothing(span));
            rec.insert("ace_count", Value::nothing(span));
            if include_sddl {
                rec.insert("sddl", Value::nothing(span));
            }
        }
    }

    Ok(Value::record(rec, span))
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn acl_get_file_and_service() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let file_acl = test
            .eval(r"acl get C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec = file_acl.as_record().unwrap();
        assert!(rec.get("owner").unwrap().as_str().is_ok());
        assert!(rec.get("sddl").unwrap().as_str().is_ok());
        assert!(!rec.get("aces").unwrap().as_list().unwrap().is_empty());

        let svc_acl = test
            .eval("acl get -t service EventLog")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(
            svc_acl
                .as_record()
                .unwrap()
                .get("sddl")
                .unwrap()
                .as_str()
                .is_ok()
        );

        let reg_acl = test
            .eval(r"acl get -t reg HKCU\Environment")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(
            reg_acl
                .as_record()
                .unwrap()
                .get("sddl")
                .unwrap()
                .as_str()
                .is_ok()
        );
    }

    #[test]
    fn acl_ads_lists_default_stream() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval(r"acl ads --all C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(!list.is_empty());
    }
}
