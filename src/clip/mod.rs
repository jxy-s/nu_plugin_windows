mod win32;

use nu_plugin::{EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand};
use nu_protocol::{Category, LabeledError, Signature, SyntaxShape, Type, Value, record};

use crate::WindowsPlugin;
use crate::win_util::win32_code_error;

use win32::{clear, get_files, get_raw_format, get_text, list_formats, set_text};

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(Clip),
        Box::new(ClipGet),
        Box::new(ClipSet),
        Box::new(ClipFormats),
        Box::new(ClipClear),
    ]
}

// ---------------------------------------------------------------------------
// clip (smart shorthand: pipe in to set, no input to get)
// ---------------------------------------------------------------------------

struct Clip;

impl SimplePluginCommand for Clip {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "clip"
    }

    fn description(&self) -> &str {
        "Get or set the Windows clipboard (no input reads; piped input copies and passes input through)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .input_output_types(vec![
                (Type::Nothing, Type::Any),
                (Type::Any, Type::Any),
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
        if !input.is_nothing() {
            let text = value_to_clipboard_text(input);
            set_text(&text)
                .map_err(|c| win32_code_error(c, "failed to write to clipboard", span))?;
            return Ok(input.clone());
        }

        if let Some(text) =
            get_text().map_err(|c| win32_code_error(c, "failed to read clipboard text", span))?
        {
            return Ok(Value::string(text, span));
        }
        if let Some(files) =
            get_files().map_err(|c| win32_code_error(c, "failed to read clipboard files", span))?
        {
            let vals = files.into_iter().map(|s| Value::string(s, span)).collect();
            return Ok(Value::list(vals, span));
        }
        Ok(Value::nothing(span))
    }
}

/// Convert any Nushell value into human/paste-friendly clipboard text.
/// Tables become TSV, lists become newline-separated lines, records become `key: value` lines.
fn value_to_clipboard_text(val: &Value) -> String {
    match val {
        Value::String { val, .. } => val.clone(),
        Value::List { vals, .. } => {
            if vals.is_empty() {
                return String::new();
            }
            if vals.iter().all(|v| matches!(v, Value::Record { .. })) {
                let mut cols: Vec<String> = Vec::new();
                for item in vals {
                    if let Value::Record { val: rec, .. } = item {
                        for (k, _) in rec.iter() {
                            if !cols.iter().any(|c| c == k) {
                                cols.push(k.clone());
                            }
                        }
                    }
                }
                let mut lines = Vec::with_capacity(vals.len() + 1);
                lines.push(cols.join("\t"));
                for item in vals {
                    if let Value::Record { val: rec, .. } = item {
                        let row: Vec<String> = cols
                            .iter()
                            .map(|c| match rec.get(c) {
                                Some(v) => scalar_text(v),
                                None => String::new(),
                            })
                            .collect();
                        lines.push(row.join("\t"));
                    }
                }
                return lines.join("\n");
            }
            vals.iter().map(scalar_text).collect::<Vec<_>>().join("\n")
        }
        Value::Record { val: rec, .. } => rec
            .iter()
            .map(|(k, v)| format!("{k}: {}", scalar_text(v)))
            .collect::<Vec<_>>()
            .join("\n"),
        other => scalar_text(other),
    }
}

fn scalar_text(val: &Value) -> String {
    match val {
        Value::Nothing { .. } => String::new(),
        Value::String { val, .. } => val.clone(),
        other => other.to_expanded_string(", ", &nu_protocol::Config::default()),
    }
}

// ---------------------------------------------------------------------------
// clip get
// ---------------------------------------------------------------------------

struct ClipGet;

impl SimplePluginCommand for ClipGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "clip get"
    }

    fn description(&self) -> &str {
        "Read text, copied file paths (CF_HDROP), or a raw format from the Windows clipboard."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .switch("files", "Read copied file paths (CF_HDROP) as a list.", Some('f'))
            .named(
                "format",
                SyntaxShape::Int,
                "Read raw bytes for a specific clipboard format ID (see `clip formats`).",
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

        if let Some(fmt_id) = call.get_flag::<i64>("format")? {
            if fmt_id < 0 || fmt_id > u32::MAX as i64 {
                return Err(LabeledError::new("invalid clipboard format ID")
                    .with_label("expected non-negative u32", span));
            }
            let data = get_raw_format(fmt_id as u32)
                .map_err(|c| win32_code_error(c, "failed to read clipboard format", span))?;
            return Ok(match data {
                Some(bytes) => Value::binary(bytes, span),
                None => Value::nothing(span),
            });
        }

        if call.has_flag("files")? {
            let files = get_files()
                .map_err(|c| win32_code_error(c, "failed to read clipboard files", span))?;
            return Ok(match files {
                Some(list) => Value::list(
                    list.into_iter().map(|s| Value::string(s, span)).collect(),
                    span,
                ),
                None => Value::nothing(span),
            });
        }

        if let Some(text) =
            get_text().map_err(|c| win32_code_error(c, "failed to read clipboard text", span))?
        {
            return Ok(Value::string(text, span));
        }

        if let Some(files) =
            get_files().map_err(|c| win32_code_error(c, "failed to read clipboard files", span))?
        {
            let vals = files.into_iter().map(|s| Value::string(s, span)).collect();
            return Ok(Value::list(vals, span));
        }

        Ok(Value::nothing(span))
    }
}

// ---------------------------------------------------------------------------
// clip set
// ---------------------------------------------------------------------------

struct ClipSet;

impl SimplePluginCommand for ClipSet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "clip set"
    }

    fn description(&self) -> &str {
        "Copy text (argument or piped input) to the Windows clipboard as Unicode."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional("text", SyntaxShape::String, "Text to copy (or pipe input in).")
            .input_output_types(vec![
                (Type::Nothing, Type::Nothing),
                (Type::String, Type::Nothing),
                (Type::Any, Type::Nothing),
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
        let text = match call.opt::<String>(0)? {
            Some(s) => s,
            None if !input.is_nothing() => value_to_clipboard_text(input),
            None => {
                return Err(LabeledError::new("missing text to copy")
                    .with_label("pass a string argument or pipe input in", span));
            }
        };

        set_text(&text)
            .map_err(|c| win32_code_error(c, "failed to write to clipboard", span))?;
        Ok(Value::nothing(span))
    }
}

// ---------------------------------------------------------------------------
// clip formats
// ---------------------------------------------------------------------------

struct ClipFormats;

impl SimplePluginCommand for ClipFormats {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "clip formats"
    }

    fn description(&self) -> &str {
        "List all formats currently available on the Windows clipboard."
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
        let fmts = list_formats()
            .map_err(|c| win32_code_error(c, "failed to enumerate clipboard formats", span))?;
        let rows: Vec<Value> = fmts
            .into_iter()
            .map(|f| {
                Value::record(
                    record! {
                        "id" => Value::int(f.id as i64, span),
                        "name" => Value::string(f.name, span),
                    },
                    span,
                )
            })
            .collect();
        Ok(Value::list(rows, span))
    }
}

// ---------------------------------------------------------------------------
// clip clear
// ---------------------------------------------------------------------------

struct ClipClear;

impl SimplePluginCommand for ClipClear {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "clip clear"
    }

    fn description(&self) -> &str {
        "Empty the Windows clipboard."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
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
        clear().map_err(|c| win32_code_error(c, "failed to clear clipboard", span))?;
        Ok(Value::nothing(span))
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn clip_formats_does_not_clobber_clipboard() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("clip formats")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(val.as_list().is_ok());

        // Bare `clip` with no input reads without error.
        let _ = test.eval("clip").unwrap();
    }

    #[test]
    fn table_and_record_format_for_clipboard() {
        let span = nu_protocol::Span::test_data();
        let table = nu_protocol::Value::list(
            vec![
                nu_protocol::Value::record(
                    nu_protocol::record! {
                        "a" => nu_protocol::Value::int(1, span),
                        "b" => nu_protocol::Value::string("x", span),
                    },
                    span,
                ),
                nu_protocol::Value::record(
                    nu_protocol::record! {
                        "a" => nu_protocol::Value::int(2, span),
                        "b" => nu_protocol::Value::string("y", span),
                    },
                    span,
                ),
            ],
            span,
        );
        assert_eq!(super::value_to_clipboard_text(&table), "a\tb\n1\tx\n2\ty");
    }
}
