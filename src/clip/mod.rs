mod win32;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::{ArgType, ExperimentalMarker};
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Signature, SyntaxShape, Type, Value, record,
};

use crate::WindowsPlugin;
use crate::complete::static_suggestions;
use crate::win_util::win32_code_error;

use win32::{clear, get_files, get_raw_format, get_text, list_formats, set_text};

const CLIP_FORMATS: &[(&str, &str)] = &[
    ("md", "Aligned Markdown table (default)"),
    ("tsv", "Tab-separated values (for spreadsheets)"),
    ("csv", "Comma-separated values"),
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
                "Table format when copying tables: 'md' (default), 'tsv', or 'csv'.",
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
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        if !input.is_nothing() {
            let fmt = parse_table_format(call)?;
            let text = value_to_clipboard_text(input, fmt);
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

#[derive(Debug, Clone, Copy, Default)]
enum TableFormat {
    #[default]
    Markdown,
    Tsv,
    Csv,
}

fn parse_table_format(call: &EvaluatedCall) -> Result<TableFormat, LabeledError> {
    match call.get_flag_value("format") {
        Some(val) => {
            let span = val.span();
            let s = val.coerce_into_string().map_err(|_| {
                LabeledError::new("invalid --format flag")
                    .with_label("expected 'md', 'tsv', or 'csv'", span)
            })?;
            match s.to_ascii_lowercase().as_str() {
                "md" | "markdown" => Ok(TableFormat::Markdown),
                "tsv" | "tab" => Ok(TableFormat::Tsv),
                "csv" => Ok(TableFormat::Csv),
                other => Err(LabeledError::new(format!(
                    "invalid --format '{other}'; expected 'md', 'tsv', or 'csv'"
                ))
                .with_label("invalid format", span)),
            }
        }
        None => Ok(TableFormat::Markdown),
    }
}

/// Convert any Nushell value into human/paste-friendly clipboard text.
/// Tables default to aligned Markdown (or TSV/CSV via `--format`), lists become newline-separated lines,
/// and records become aligned `key: value` lines.
fn value_to_clipboard_text(val: &Value, fmt: TableFormat) -> String {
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
                let rows: Vec<Vec<String>> = vals
                    .iter()
                    .filter_map(|item| match item {
                        Value::Record { val: rec, .. } => Some(
                            cols.iter()
                                .map(|c| match rec.get(c) {
                                    Some(v) => scalar_text(v),
                                    None => String::new(),
                                })
                                .collect(),
                        ),
                        _ => None,
                    })
                    .collect();

                return match fmt {
                    TableFormat::Markdown => format_markdown_table(&cols, &rows),
                    TableFormat::Tsv => {
                        let mut lines = Vec::with_capacity(rows.len() + 1);
                        lines.push(cols.join("\t"));
                        for row in &rows {
                            lines.push(row.join("\t"));
                        }
                        lines.join("\n")
                    }
                    TableFormat::Csv => {
                        let mut lines = Vec::with_capacity(rows.len() + 1);
                        lines.push(cols.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(","));
                        for row in &rows {
                            lines.push(
                                row.iter()
                                    .map(|c| csv_escape(c))
                                    .collect::<Vec<_>>()
                                    .join(","),
                            );
                        }
                        lines.join("\n")
                    }
                };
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

fn format_markdown_table(cols: &[String], rows: &[Vec<String>]) -> String {
    let escape_cell = |s: &str| s.replace('|', "\\|").replace('\r', "").replace('\n', " ");

    let escaped_cols: Vec<String> = cols.iter().map(|c| escape_cell(c)).collect();
    let escaped_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| escape_cell(c)).collect())
        .collect();

    let mut widths: Vec<usize> = escaped_cols.iter().map(|c| c.chars().count().max(3)).collect();
    for row in &escaped_rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let format_row = |cells: &[String]| -> String {
        let inner: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<width$}", c, width = widths[i]))
            .collect();
        format!("| {} |", inner.join(" | "))
    };

    let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();

    let mut lines = Vec::with_capacity(escaped_rows.len() + 2);
    lines.push(format_row(&escaped_cols));
    lines.push(format!("| {} |", sep.join(" | ")));
    for row in &escaped_rows {
        lines.push(format_row(row));
    }
    lines.join("\n")
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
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
            .named(
                "format",
                SyntaxShape::String,
                "Table format when copying tables: 'md' (default), 'tsv', or 'csv'.",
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
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let fmt = parse_table_format(call)?;
        let text = match call.opt::<String>(0)? {
            Some(s) => s,
            None if !input.is_nothing() => value_to_clipboard_text(input, fmt),
            None => {
                return Err(LabeledError::new("missing text to copy")
                    .with_label("pass a string argument or pipe input in", span));
            }
        };

        set_text(&text)
            .map_err(|c| win32_code_error(c, "failed to write to clipboard", span))?;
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
        assert_eq!(
            super::value_to_clipboard_text(&table, super::TableFormat::Markdown),
            "| a   | b   |\n| --- | --- |\n| 1   | x   |\n| 2   | y   |"
        );
        assert_eq!(
            super::value_to_clipboard_text(&table, super::TableFormat::Tsv),
            "a\tb\n1\tx\n2\ty"
        );
    }
}
