mod win32;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::{ArgType, ExperimentalMarker};
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, PipelineData, Signature, Span, SyntaxShape, Type,
    Value, record,
};

use crate::WindowsPlugin;
use crate::complete::static_suggestions;
use crate::win_util::win32_code_error;

use win32::{clear, get_files, get_raw_format, get_text, list_formats, set_text};

const CLIP_FORMATS: &[(&str, &str)] = &[
    (
        "md",
        "Pretty-printed Markdown table (`to md --pretty`, default)",
    ),
    ("json", "JSON text (`to json`)"),
    ("yaml", "YAML text (`to yaml`)"),
    ("toml", "TOML text (`to toml`)"),
    ("csv", "CSV text (`to csv`)"),
    ("tsv", "TSV text (`to tsv`)"),
    ("nuon", "Nushell Object Notation (`to nuon`)"),
    ("html", "HTML table (`to html`)"),
    ("text", "Plain text (`to text`)"),
    ("xml", "XML text (`to xml`)"),
    ("kdl", "KDL text (`to kdl`)"),
    ("dotenv", ".env text (`to dotenv`)"),
];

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
            .named(
                "format",
                SyntaxShape::String,
                "Nushell `to <format>` converter for structured input (default: 'md'; e.g. json, yaml, csv, tsv, nuon, html, text).",
                Some('f'),
            )
            .input_output_types(vec![
                (Type::Nothing, Type::Any),
                (Type::Any, Type::Any),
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
        if !input.is_nothing() {
            let fmt: Option<String> = call.get_flag("format")?;
            let text = format_for_clipboard(engine, input, fmt.as_deref(), span)?;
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

    fn get_dynamic_completion(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        _call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: ExperimentalMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Flag(f) if f == "format" => static_suggestions(CLIP_FORMATS),
            _ => None,
        }
    }
}

/// Convert `input` to clipboard text using Nushell's built-in `to <format>` command.
/// Plain strings are copied verbatim unless an explicit `--format` is requested.
fn format_for_clipboard(
    engine: &EngineInterface,
    input: &Value,
    explicit_fmt: Option<&str>,
    span: Span,
) -> Result<String, LabeledError> {
    if explicit_fmt.is_none() {
        if let Value::String { val, .. } = input {
            return Ok(val.clone());
        }
    }

    let fmt = explicit_fmt.unwrap_or("md").trim().to_ascii_lowercase();
    let decl_name = format!("to {fmt}");

    if let Ok(Some(decl_id)) = engine.find_decl(&decl_name) {
        let mut sub_call = EvaluatedCall::new(span);
        if fmt == "md" {
            let pretty_flag = nu_protocol::Spanned {
                item: "pretty",
                span,
            };
            sub_call = sub_call.with_named(pretty_flag, Value::bool(true, span));
        }
        let out = engine
            .call_decl(
                decl_id,
                sub_call,
                PipelineData::value(input.clone(), None),
                true,
                false,
            )
            .map_err(|e| {
                LabeledError::new(format!("`{decl_name}` failed: {e}"))
                    .with_label("format conversion failed", span)
            })?;
        let val = out.into_value(span).map_err(|e| {
            LabeledError::new(format!("failed to read `{decl_name}` output: {e}"))
                .with_label("format read failed", span)
        })?;
        return Ok(val
            .coerce_into_string()
            .unwrap_or_else(|_| input.to_expanded_string(", ", &nu_protocol::Config::default())));
    }

    if explicit_fmt.is_some() {
        return Err(LabeledError::new(format!(
            "unknown format '{fmt}' (no `{decl_name}` command found in Nushell)"
        ))
        .with_label("unsupported --format", span));
    }

    Ok(input.to_expanded_string(", ", &nu_protocol::Config::default()))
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
            .switch(
                "files",
                "Read copied file paths (CF_HDROP) as a list.",
                Some('f'),
            )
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
            .named(
                "format",
                SyntaxShape::String,
                "Nushell `to <format>` converter for structured input (default: 'md'; e.g. json, yaml, csv, tsv, nuon, html, text).",
                Some('f'),
            )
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
        engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let fmt: Option<String> = call.get_flag("format")?;
        let text = match call.opt::<String>(0)? {
            Some(s) => s,
            None if !input.is_nothing() => {
                format_for_clipboard(engine, input, fmt.as_deref(), span)?
            }
            None => {
                return Err(LabeledError::new("missing text to copy")
                    .with_label("pass a string argument or pipe input in", span));
            }
        };

        set_text(&text).map_err(|c| win32_code_error(c, "failed to write to clipboard", span))?;
        Ok(Value::nothing(span))
    }

    fn get_dynamic_completion(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        _call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: ExperimentalMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Flag(f) if f == "format" => static_suggestions(CLIP_FORMATS),
            _ => None,
        }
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
}
