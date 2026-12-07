mod win32;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Record, Signature, Span, SyntaxShape, Type, Value,
    record,
};
use windows::Win32::System::Registry::{KEY_READ, KEY_SET_VALUE};

use crate::WindowsPlugin;
use crate::complete::{
    flag_value, positional_prefix, positional_value, quote_if_needed, static_suggestions,
    suggestion,
};
use crate::win_util::{filetime_to_value, win32_code_error};

use win32::{ParsedRegPath, ROOT_HIVES, RegKey, RegValueData, RegValueKind, RegView, delete_key};

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(RegLs),
        Box::new(RegGet),
        Box::new(RegSet),
        Box::new(RegRm),
        Box::new(RegFind),
    ]
}

fn parse_view_flag(call: &EvaluatedCall) -> Result<RegView, LabeledError> {
    match call.get_flag_value("view") {
        Some(val) => {
            let span = val.span();
            let s = val.coerce_into_string().map_err(|_| {
                LabeledError::new("invalid --view flag").with_label("expected '32' or '64'", span)
            })?;
            RegView::parse(&s)
                .map_err(|msg| LabeledError::new(msg).with_label("invalid view", span))
        }
        None => Ok(RegView::Default),
    }
}

fn parse_path_arg(raw: &str, span: Span) -> Result<ParsedRegPath, LabeledError> {
    ParsedRegPath::parse(raw)
        .map_err(|msg| LabeledError::new(msg).with_label("invalid registry path", span))
}

fn normalize_value_name(name: &str) -> &str {
    if name.eq_ignore_ascii_case("(default)") {
        ""
    } else {
        name
    }
}

fn display_value_name(name: &str) -> &str {
    if name.is_empty() { "(default)" } else { name }
}

const VIEW_SUGGESTIONS: &[(&str, &str)] = &[
    ("64", "64-bit registry view"),
    ("32", "32-bit WOW64 registry view"),
];

const REG_TYPE_SUGGESTIONS: &[(&str, &str)] = &[
    ("sz", "REG_SZ (UTF-16 string)"),
    ("expand_sz", "REG_EXPAND_SZ (expandable string)"),
    ("dword", "REG_DWORD (32-bit unsigned int)"),
    ("qword", "REG_QWORD (64-bit unsigned int)"),
    ("binary", "REG_BINARY (raw bytes)"),
    ("multi_sz", "REG_MULTI_SZ (list of strings)"),
    ("none", "REG_NONE (empty)"),
];

fn view_from_completion(call: &DynamicCompletionCall) -> RegView {
    flag_value(call, "view", None)
        .and_then(|s| RegView::parse(&s).ok())
        .unwrap_or(RegView::Default)
}

/// Dynamically complete registry hive and subkey paths for `reg` (and `acl get -t reg`).
pub fn complete_reg_path(prefix: &str, view: RegView) -> Option<Vec<DynamicSuggestion>> {
    let normalized = prefix.trim();
    if !normalized.contains('\\') {
        let lower = normalized.to_lowercase();
        let items: Vec<DynamicSuggestion> = ROOT_HIVES
            .iter()
            .filter(|&&(short, long, _)| {
                short.to_lowercase().starts_with(&lower) || long.to_lowercase().starts_with(&lower)
            })
            .map(|&(short, long, _)| {
                suggestion(format!("{short}\\"), Some(long.to_string()), false)
            })
            .collect();
        return Some(items);
    }

    let (parent_raw, child_prefix) = normalized.rsplit_once('\\')?;
    let parsed = ParsedRegPath::parse(parent_raw).ok()?;
    let key = RegKey::open(&parsed, KEY_READ, view).ok()?;
    let subkeys = key.enum_subkeys().ok()?;
    let child_lower = child_prefix.to_lowercase();
    let parent_display = parsed.display_path();

    let mut matches: Vec<DynamicSuggestion> = subkeys
        .into_iter()
        .filter(|s| s.name.to_lowercase().starts_with(&child_lower))
        .take(100)
        .map(|s| {
            let full = format!("{parent_display}\\{}\\", s.name);
            suggestion(quote_if_needed(&full), Some("key".into()), false)
        })
        .collect();

    matches.sort_by_key(|a| a.value.to_lowercase());
    Some(matches)
}

fn complete_reg_value_name(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let path_raw = positional_value(call, 0)?;
    let parsed = ParsedRegPath::parse(&path_raw).ok()?;
    let view = view_from_completion(call);
    let key = RegKey::open(&parsed, KEY_READ, view).ok()?;
    let values = key.enum_values().ok()?;
    let prefix = positional_prefix(call, 1).to_lowercase();

    let items: Vec<DynamicSuggestion> = values
        .into_iter()
        .filter(|v| {
            let name = display_value_name(&v.name);
            name.to_lowercase().starts_with(&prefix)
        })
        .take(100)
        .map(|v| {
            let name = display_value_name(&v.name);
            suggestion(quote_if_needed(name), Some(v.kind.as_str()), true)
        })
        .collect();
    Some(items)
}

// ---------------------------------------------------------------------------
// reg ls
// ---------------------------------------------------------------------------

struct RegLs;

impl SimplePluginCommand for RegLs {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "reg ls"
    }

    fn description(&self) -> &str {
        "List subkeys and values under a Windows Registry key (or root hives if no path given)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::String,
                "Registry key path (e.g. HKCU\\Environment).",
            )
            .switch("keys", "List subkeys only.", Some('k'))
            .switch("values", "List values only.", Some('v'))
            .named(
                "view",
                SyntaxShape::String,
                "WOW64 registry view ('32' or '64').",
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
        let path_arg: Option<String> = call.opt(0)?;

        let Some(raw_path) = path_arg else {
            let rows: Vec<Value> = ROOT_HIVES
                .iter()
                .map(|&(short, long, _)| {
                    Value::record(
                        record! {
                            "name" => Value::string(short, span),
                            "kind" => Value::string("hive", span),
                            "value" => Value::string(long, span),
                            "modified" => Value::nothing(span),
                        },
                        span,
                    )
                })
                .collect();
            return Ok(Value::list(rows, span));
        };

        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let parsed = parse_path_arg(&raw_path, path_span)?;
        let view = parse_view_flag(call)?;
        let keys_only = call.has_flag("keys")?;
        let values_only = call.has_flag("values")?;
        let show_keys = !values_only || keys_only;
        let show_values = !keys_only || values_only;

        let key = RegKey::open(&parsed, KEY_READ, view).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open '{}'", parsed.display_path()),
                path_span,
            )
        })?;

        let mut rows = Vec::new();

        if show_keys {
            let subkeys = key.enum_subkeys().map_err(|code| {
                win32_code_error(
                    code,
                    format!("failed to enumerate subkeys of '{}'", parsed.display_path()),
                    path_span,
                )
            })?;
            for entry in subkeys {
                rows.push(Value::record(
                    record! {
                        "name" => Value::string(entry.name, span),
                        "kind" => Value::string("key", span),
                        "value" => Value::nothing(span),
                        "modified" => filetime_to_value(entry.modified, span),
                    },
                    span,
                ));
            }
        }

        if show_values {
            let values = key.enum_values().map_err(|code| {
                win32_code_error(
                    code,
                    format!("failed to enumerate values of '{}'", parsed.display_path()),
                    path_span,
                )
            })?;
            for entry in values {
                let display_name = display_value_name(&entry.name);
                rows.push(Value::record(
                    record! {
                        "name" => Value::string(display_name, span),
                        "kind" => Value::string(entry.kind.as_str(), span),
                        "value" => entry.data.to_nu_value(span),
                        "modified" => Value::nothing(span),
                    },
                    span,
                ));
            }
        }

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
            ArgType::Positional(0) => {
                let prefix = positional_prefix(&call, 0);
                complete_reg_path(&prefix, view_from_completion(&call))
            }
            ArgType::Flag(f) if f == "view" => static_suggestions(VIEW_SUGGESTIONS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// reg get
// ---------------------------------------------------------------------------

struct RegGet;

impl SimplePluginCommand for RegGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "reg get"
    }

    fn description(&self) -> &str {
        "Read a Windows Registry value, or all values of a key as a record."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("path", SyntaxShape::String, "Registry key path.")
            .optional(
                "name",
                SyntaxShape::String,
                "Value name (omit to return all values as a record; use '' or '(default)' for default value).",
            )
            .switch("meta", "Include registry type metadata ({name, kind, value}).", Some('m'))
            .switch(
                "literal",
                "Treat '(default)' as a literal value name instead of the unnamed default value.",
                None,
            )
            .named(
                "view",
                SyntaxShape::String,
                "WOW64 registry view ('32' or '64').",
                None,
            )
            .input_output_type(Type::Nothing, Type::Any)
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
        let raw_path: String = call.req(0)?;
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let name_arg: Option<String> = call.opt(1)?;
        let meta = call.has_flag("meta")?;
        let literal = call.has_flag("literal")?;
        let view = parse_view_flag(call)?;

        let parsed = parse_path_arg(&raw_path, path_span)?;
        let key = RegKey::open(&parsed, KEY_READ, view).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open '{}'", parsed.display_path()),
                path_span,
            )
        })?;

        if let Some(raw_name) = name_arg {
            let name_span = call.nth(1).map(|v| v.span()).unwrap_or(span);
            let lookup_name = if literal {
                raw_name.as_str()
            } else {
                normalize_value_name(&raw_name)
            };
            let entry = key.get_value(lookup_name).map_err(|code| {
                win32_code_error(
                    code,
                    format!(
                        "failed to read value '{}' from '{}'",
                        display_value_name(lookup_name),
                        parsed.display_path()
                    ),
                    name_span,
                )
            })?;

            if meta {
                let display_name = display_value_name(&entry.name);
                return Ok(Value::record(
                    record! {
                        "name" => Value::string(display_name, span),
                        "kind" => Value::string(entry.kind.as_str(), span),
                        "value" => entry.data.to_nu_value(span),
                    },
                    span,
                ));
            }
            return Ok(entry.data.to_nu_value(span));
        }

        let values = key.enum_values().map_err(|code| {
            win32_code_error(
                code,
                format!("failed to enumerate values of '{}'", parsed.display_path()),
                path_span,
            )
        })?;

        if meta {
            let rows: Vec<Value> = values
                .into_iter()
                .map(|entry| {
                    let display_name = display_value_name(&entry.name);
                    Value::record(
                        record! {
                            "name" => Value::string(display_name, span),
                            "kind" => Value::string(entry.kind.as_str(), span),
                            "value" => entry.data.to_nu_value(span),
                        },
                        span,
                    )
                })
                .collect();
            return Ok(Value::list(rows, span));
        }

        let mut rec = Record::new();
        for entry in values {
            let display_name = display_value_name(&entry.name);
            rec.push(display_name, entry.data.to_nu_value(span));
        }
        Ok(Value::record(rec, span))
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
            ArgType::Positional(0) => {
                let prefix = positional_prefix(&call, 0);
                complete_reg_path(&prefix, view_from_completion(&call))
            }
            ArgType::Positional(1) => complete_reg_value_name(&call),
            ArgType::Flag(f) if f == "view" => static_suggestions(VIEW_SUGGESTIONS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// reg set
// ---------------------------------------------------------------------------

struct RegSet;

impl SimplePluginCommand for RegSet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "reg set"
    }

    fn description(&self) -> &str {
        "Create or update a Windows Registry value (creates the key if it does not exist)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("path", SyntaxShape::String, "Registry key path.")
            .required(
                "name",
                SyntaxShape::String,
                "Value name (use '' or '(default)' for default value).",
            )
            .required("value", SyntaxShape::Any, "Value to write.")
            .named(
                "type",
                SyntaxShape::String,
                "Explicit registry type (sz, expand_sz, dword, qword, binary, multi_sz, none).",
                Some('t'),
            )
            .named(
                "view",
                SyntaxShape::String,
                "WOW64 registry view ('32' or '64').",
                None,
            )
            .switch(
                "literal",
                "Treat '(default)' as a literal value name instead of the unnamed default value.",
                None,
            )
            .input_output_type(Type::Nothing, Type::Nothing)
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
        let raw_path: String = call.req(0)?;
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let raw_name: String = call.req(1)?;
        let val: Value = call.req(2)?;
        let literal = call.has_flag("literal")?;
        let view = parse_view_flag(call)?;

        let explicit_kind = match call.get_flag_value("type") {
            Some(flag_val) => {
                let fspan = flag_val.span();
                let s = flag_val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --type flag").with_label("expected type name", fspan)
                })?;
                let kind = RegValueKind::parse(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid type", fspan))?;
                Some(kind)
            }
            None => None,
        };

        let parsed = parse_path_arg(&raw_path, path_span)?;
        let lookup_name = if literal {
            raw_name.as_str()
        } else {
            normalize_value_name(&raw_name)
        };

        // When --type is omitted, preserve the existing value's registry type if compatible
        // (e.g. writing a string to an existing REG_EXPAND_SZ like Path keeps REG_EXPAND_SZ).
        let effective_kind = match explicit_kind {
            Some(k) => Some(k),
            None => RegKey::open(&parsed, KEY_READ, view)
                .ok()
                .and_then(|k| k.get_value(lookup_name).ok())
                .and_then(|existing| match (existing.kind, &val) {
                    (RegValueKind::ExpandSz, Value::String { .. }) => Some(RegValueKind::ExpandSz),
                    (RegValueKind::Qword, Value::Int { .. }) => Some(RegValueKind::Qword),
                    _ => None,
                }),
        };

        let reg_data = nu_value_to_reg_data(&val, effective_kind)?;
        let key = RegKey::create(&parsed, KEY_SET_VALUE, view).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open or create '{}'", parsed.display_path()),
                path_span,
            )
        })?;

        key.set_value(lookup_name, &reg_data).map_err(|code| {
            win32_code_error(
                code,
                format!(
                    "failed to write value '{}' in '{}'",
                    display_value_name(lookup_name),
                    parsed.display_path()
                ),
                span,
            )
        })?;

        Ok(Value::nothing(span))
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
            ArgType::Positional(0) => {
                let prefix = positional_prefix(&call, 0);
                complete_reg_path(&prefix, view_from_completion(&call))
            }
            ArgType::Positional(1) => complete_reg_value_name(&call),
            ArgType::Flag(f) if f == "type" => static_suggestions(REG_TYPE_SUGGESTIONS),
            ArgType::Flag(f) if f == "view" => static_suggestions(VIEW_SUGGESTIONS),
            _ => None,
        }
    }
}

fn nu_value_to_reg_data(
    val: &Value,
    explicit_kind: Option<RegValueKind>,
) -> Result<RegValueData, LabeledError> {
    let span = val.span();
    match explicit_kind {
        None => match val {
            Value::String { val, .. } => Ok(RegValueData::Sz(val.clone())),
            Value::Int { val, .. } => {
                if *val < 0 {
                    return Err(LabeledError::new(
                        "negative integer requires explicit --type (e.g. --type qword)",
                    )
                    .with_label("specify --type for negative integers", span));
                }
                if let Ok(dw) = u32::try_from(*val) {
                    Ok(RegValueData::Dword(dw))
                } else {
                    Ok(RegValueData::Qword(*val as u64))
                }
            }
            Value::Binary { val, .. } => Ok(RegValueData::Binary(val.to_vec())),
            Value::List { vals, .. } => {
                let mut items = Vec::with_capacity(vals.len());
                for item in vals {
                    let s = item.as_str().map_err(|_| {
                        LabeledError::new("REG_MULTI_SZ requires a list of strings")
                            .with_label("non-string element", item.span())
                    })?;
                    items.push(s.to_string());
                }
                Ok(RegValueData::MultiSz(items))
            }
            Value::Nothing { .. } => Ok(RegValueData::None(Vec::new())),
            other => Err(LabeledError::new(format!(
                "cannot infer registry type for Nushell type '{}'",
                other.get_type()
            ))
            .with_label(
                "specify --type or pass string, int, binary, or list<string>",
                span,
            )),
        },
        Some(RegValueKind::Sz) => {
            let s = val.coerce_str().map_err(|_| {
                LabeledError::new("REG_SZ requires a string value").with_label("not a string", span)
            })?;
            Ok(RegValueData::Sz(s.into_owned()))
        }
        Some(RegValueKind::ExpandSz) => {
            let s = val.coerce_str().map_err(|_| {
                LabeledError::new("REG_EXPAND_SZ requires a string value")
                    .with_label("not a string", span)
            })?;
            Ok(RegValueData::ExpandSz(s.into_owned()))
        }
        Some(RegValueKind::Dword) => {
            let n = val.as_int().map_err(|_| {
                LabeledError::new("REG_DWORD requires an integer").with_label("not an int", span)
            })?;
            let dw = u32::try_from(n).map_err(|_| {
                LabeledError::new("integer out of range for REG_DWORD (0..=4294967295)")
                    .with_label("out of u32 range", span)
            })?;
            Ok(RegValueData::Dword(dw))
        }
        Some(RegValueKind::Qword) => {
            let n = val.as_int().map_err(|_| {
                LabeledError::new("REG_QWORD requires an integer").with_label("not an int", span)
            })?;
            Ok(RegValueData::Qword(n as u64))
        }
        Some(RegValueKind::Binary) => {
            let b = val.as_binary().map_err(|_| {
                LabeledError::new("REG_BINARY requires binary data").with_label("not binary", span)
            })?;
            Ok(RegValueData::Binary(b.to_vec()))
        }
        Some(RegValueKind::MultiSz) => {
            let list = val.as_list().map_err(|_| {
                LabeledError::new("REG_MULTI_SZ requires a list of strings")
                    .with_label("not a list", span)
            })?;
            let mut items = Vec::with_capacity(list.len());
            for item in list {
                let s = item.as_str().map_err(|_| {
                    LabeledError::new("REG_MULTI_SZ requires a list of strings")
                        .with_label("non-string element", item.span())
                })?;
                items.push(s.to_string());
            }
            Ok(RegValueData::MultiSz(items))
        }
        Some(RegValueKind::None) => {
            if let Ok(b) = val.as_binary() {
                Ok(RegValueData::None(b.to_vec()))
            } else {
                Ok(RegValueData::None(Vec::new()))
            }
        }
        Some(other) => Err(LabeledError::new(format!(
            "unsupported registry type '{}'",
            other.as_str()
        ))
        .with_label("unsupported --type", span)),
    }
}

// ---------------------------------------------------------------------------
// reg rm
// ---------------------------------------------------------------------------

struct RegRm;

impl SimplePluginCommand for RegRm {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "reg rm"
    }

    fn description(&self) -> &str {
        "Delete a Windows Registry value or key."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("path", SyntaxShape::String, "Registry key path.")
            .optional(
                "name",
                SyntaxShape::String,
                "Value name to delete (omit with --key to delete the key itself).",
            )
            .switch(
                "key",
                "Confirm deleting the registry key itself when no value name is given.",
                Some('k'),
            )
            .switch(
                "recursive",
                "Recursively delete subkeys when deleting a key (requires --key).",
                Some('r'),
            )
            .switch(
                "force",
                "Allow recursive deletion of a shallow key directly under a hive root.",
                Some('f'),
            )
            .switch(
                "literal",
                "Treat '(default)' as a literal value name instead of the unnamed default value.",
                None,
            )
            .named(
                "view",
                SyntaxShape::String,
                "WOW64 registry view ('32' or '64').",
                None,
            )
            .input_output_type(Type::Nothing, Type::Nothing)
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
        let raw_path: String = call.req(0)?;
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let name_arg: Option<String> = call.opt(1)?;
        let delete_key_flag = call.has_flag("key")?;
        let recursive = call.has_flag("recursive")?;
        let force = call.has_flag("force")?;
        let literal = call.has_flag("literal")?;
        let view = parse_view_flag(call)?;

        let parsed = parse_path_arg(&raw_path, path_span)?;

        if let Some(raw_name) = name_arg {
            let name_span = call.nth(1).map(|v| v.span()).unwrap_or(span);
            let key = RegKey::open(&parsed, KEY_SET_VALUE, view).map_err(|code| {
                win32_code_error(
                    code,
                    format!("failed to open '{}'", parsed.display_path()),
                    path_span,
                )
            })?;
            let lookup_name = if literal {
                raw_name.as_str()
            } else {
                normalize_value_name(&raw_name)
            };
            key.delete_value(lookup_name).map_err(|code| {
                win32_code_error(
                    code,
                    format!(
                        "failed to delete value '{}' from '{}'",
                        display_value_name(lookup_name),
                        parsed.display_path()
                    ),
                    name_span,
                )
            })?;
            return Ok(Value::nothing(span));
        }

        if !delete_key_flag {
            return Err(LabeledError::new(format!(
                "refusing to delete registry key '{}' without --key (-k)",
                parsed.display_path()
            ))
            .with_label(
                "pass a value name or --key (-k) to delete the key",
                path_span,
            ));
        }

        if recursive && !force && !parsed.subkey.contains('\\') {
            return Err(LabeledError::new(format!(
                "refusing recursive delete of shallow key '{}' without --force (-f)",
                parsed.display_path()
            ))
            .with_label(
                "pass --force (-f) to confirm recursive deletion of a top-level hive subkey",
                path_span,
            ));
        }

        delete_key(&parsed, recursive, view).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to delete key '{}'", parsed.display_path()),
                path_span,
            )
        })?;
        Ok(Value::nothing(span))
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
            ArgType::Positional(0) => {
                let prefix = positional_prefix(&call, 0);
                complete_reg_path(&prefix, view_from_completion(&call))
            }
            ArgType::Positional(1) => complete_reg_value_name(&call),
            ArgType::Flag(f) if f == "view" => static_suggestions(VIEW_SUGGESTIONS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// reg find
// ---------------------------------------------------------------------------

struct RegFind;

impl SimplePluginCommand for RegFind {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "reg find"
    }

    fn description(&self) -> &str {
        "Recursively search registry key names, value names, and string values."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "path",
                SyntaxShape::String,
                "Root registry key path to search.",
            )
            .required("pattern", SyntaxShape::String, "Substring to search for.")
            .switch(
                "case-sensitive",
                "Perform case-sensitive matching.",
                Some('s'),
            )
            .switch("keys-only", "Match key names only.", Some('k'))
            .switch("values-only", "Match value names and data only.", Some('v'))
            .switch(
                "ignore-errors",
                "Skip subkeys that cannot be opened or enumerated instead of failing.",
                Some('i'),
            )
            .named(
                "max-depth",
                SyntaxShape::Int,
                "Maximum recursion depth (0 searches only the given key).",
                Some('d'),
            )
            .named(
                "view",
                SyntaxShape::String,
                "WOW64 registry view ('32' or '64').",
                None,
            )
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
        let pattern: String = call.req(1)?;
        let case_sensitive = call.has_flag("case-sensitive")?;
        let keys_only = call.has_flag("keys-only")?;
        let values_only = call.has_flag("values-only")?;
        let ignore_errors = call.has_flag("ignore-errors")?;
        let max_depth: Option<usize> = match call.get_flag::<i64>("max-depth")? {
            Some(d) if d >= 0 => Some(d as usize),
            Some(_) => {
                return Err(LabeledError::new("--max-depth must be non-negative")
                    .with_label("invalid depth", span));
            }
            None => None,
        };
        let view = parse_view_flag(call)?;

        let parsed = parse_path_arg(&raw_path, path_span)?;
        let root_key = RegKey::open(&parsed, KEY_READ, view).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open '{}'", parsed.display_path()),
                path_span,
            )
        })?;

        let needle = if case_sensitive {
            pattern
        } else {
            pattern.to_lowercase()
        };

        let opts = FindOptions {
            needle,
            case_sensitive,
            match_keys: !values_only || keys_only,
            match_values: !keys_only || values_only,
            max_depth,
            ignore_errors,
            view,
            span,
            signals: engine.signals().clone(),
        };

        let mut matches = Vec::new();
        walk_find(&root_key, &parsed, 0, &opts, &mut matches)?;
        Ok(Value::list(matches, span))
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
            ArgType::Positional(0) => {
                let prefix = positional_prefix(&call, 0);
                complete_reg_path(&prefix, view_from_completion(&call))
            }
            ArgType::Flag(f) if f == "view" => static_suggestions(VIEW_SUGGESTIONS),
            _ => None,
        }
    }
}

struct FindOptions {
    needle: String,
    case_sensitive: bool,
    match_keys: bool,
    match_values: bool,
    max_depth: Option<usize>,
    ignore_errors: bool,
    view: RegView,
    span: Span,
    signals: nu_protocol::Signals,
}

impl FindOptions {
    fn contains(&self, haystack: &str) -> bool {
        if self.case_sensitive {
            haystack.contains(&self.needle)
        } else {
            haystack.to_lowercase().contains(&self.needle)
        }
    }
}

fn walk_find(
    key: &RegKey,
    path: &ParsedRegPath,
    depth: usize,
    opts: &FindOptions,
    out: &mut Vec<Value>,
) -> Result<(), LabeledError> {
    if opts.signals.interrupted() {
        return Ok(());
    }
    let display_path = path.display_path();

    if opts.match_values {
        match key.enum_values() {
            Ok(values) => {
                for entry in values {
                    let name_matches = opts.contains(&entry.name);
                    let data_matches = entry
                        .data
                        .searchable_text()
                        .is_some_and(|text| opts.contains(&text));

                    if name_matches || data_matches {
                        let match_type = match (name_matches, data_matches) {
                            (true, true) => "value_name+data",
                            (true, false) => "value_name",
                            (false, true) => "value_data",
                            (false, false) => unreachable!(),
                        };
                        let display_name = display_value_name(&entry.name);
                        out.push(Value::record(
                            record! {
                                "path" => Value::string(display_path.clone(), opts.span),
                                "match" => Value::string(match_type, opts.span),
                                "name" => Value::string(display_name, opts.span),
                                "kind" => Value::string(entry.kind.as_str(), opts.span),
                                "value" => entry.data.to_nu_value(opts.span),
                            },
                            opts.span,
                        ));
                    }
                }
            }
            Err(code) if !opts.ignore_errors => {
                return Err(win32_code_error(
                    code,
                    format!(
                        "failed to enumerate values of '{display_path}' (pass --ignore-errors to skip)"
                    ),
                    opts.span,
                ));
            }
            Err(_) => {}
        }
    }

    if let Some(max) = opts.max_depth
        && depth >= max
    {
        return Ok(());
    }

    let subkeys = match key.enum_subkeys() {
        Ok(s) => s,
        Err(code) if !opts.ignore_errors => {
            return Err(win32_code_error(
                code,
                format!(
                    "failed to enumerate subkeys of '{display_path}' (pass --ignore-errors to skip)"
                ),
                opts.span,
            ));
        }
        Err(_) => return Ok(()),
    };

    for sub in subkeys {
        if opts.signals.interrupted() {
            return Ok(());
        }
        let child_path = path.join(&sub.name);
        if opts.match_keys && opts.contains(&sub.name) {
            out.push(Value::record(
                record! {
                    "path" => Value::string(child_path.display_path(), opts.span),
                    "match" => Value::string("key", opts.span),
                    "name" => Value::string(sub.name.clone(), opts.span),
                    "kind" => Value::string("key", opts.span),
                    "value" => Value::nothing(opts.span),
                },
                opts.span,
            ));
        }

        match RegKey::open(&child_path, KEY_READ, opts.view) {
            Ok(child_key) => walk_find(&child_key, &child_path, depth + 1, opts, out)?,
            Err(code) if !opts.ignore_errors => {
                return Err(win32_code_error(
                    code,
                    format!(
                        "failed to open '{}' (pass --ignore-errors to skip unreadable subkeys)",
                        child_path.display_path()
                    ),
                    opts.span,
                ));
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn reg_ls_root_hives() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("reg ls")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert_eq!(list.len(), 5);
    }

    #[test]
    fn reg_ls_and_get_hkcu_environment() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval(r"reg ls HKCU\Environment")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(val.as_list().is_ok());

        let rec = test
            .eval(r"reg get HKCU\Environment")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(rec.as_record().is_ok());
    }

    #[test]
    fn reg_set_get_find_rm_roundtrip() {
        let key_path = r"HKCU\Software\nu_plugin_windows_test_roundtrip";
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        // Ensure clean slate
        let _ = test.eval(&format!(r"reg rm -k -r {key_path}"));

        test.eval(&format!(r#"reg set {key_path} StrVal "hello""#))
            .unwrap();
        test.eval(&format!(r"reg set {key_path} NumVal 42"))
            .unwrap();
        test.eval(&format!(r#"reg set {key_path} MultiVal [a b c]"#))
            .unwrap();

        let str_val = test
            .eval(&format!(r"reg get {key_path} StrVal"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert_eq!(str_val.as_str().unwrap(), "hello");

        let num_val = test
            .eval(&format!(r"reg get {key_path} NumVal"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert_eq!(num_val.as_int().unwrap(), 42);

        let found = test
            .eval(&format!(r#"reg find {key_path} "hello""#))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert_eq!(found.as_list().unwrap().len(), 1);

        // Deleting a key without --key must fail safely.
        assert!(test.eval(&format!(r"reg rm {key_path}")).is_err());

        test.eval(&format!(r"reg rm {key_path} StrVal")).unwrap();
        assert!(test.eval(&format!(r"reg get {key_path} StrVal")).is_err());

        test.eval(&format!(r"reg rm -k -r {key_path}")).unwrap();
    }

    #[test]
    fn reg_rm_refuses_shallow_recursive_without_force() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        // A key that does not exist: if the guard regresses, the delete fails instead of running.
        let err = test
            .eval(r"reg rm -k -r HKCU\nu_plugin_windows_no_such_key")
            .expect_err("shallow recursive delete without --force must fail");
        assert!(
            err.to_string().contains("--force"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn reg_set_rejects_negative_int_without_type() {
        let span = nu_protocol::Span::test_data();
        let err = super::nu_value_to_reg_data(&nu_protocol::Value::int(-1, span), None)
            .expect_err("negative int without --type must fail");
        assert!(err.msg.contains("--type"), "unexpected error: {}", err.msg);
    }

    #[test]
    fn reg_find_surfaces_access_denied_unless_ignored() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        // Unelevated HKLM\SAM\SAM cannot be opened; reg find must report the error by default.
        let res = test.eval(r"reg find HKLM\SAM nonexistent_needle_xyz");
        assert!(res.is_err(), "expected access denied error on HKLM\\SAM");
        let ok = test.eval(r"reg find --ignore-errors HKLM\SAM nonexistent_needle_xyz");
        assert!(
            ok.is_ok(),
            "expected --ignore-errors to succeed on HKLM\\SAM"
        );
    }
}
