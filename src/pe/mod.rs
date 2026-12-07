mod authenticode;
mod parse;

use std::path::{Path, PathBuf};

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, PipelineData, Signature, Span, SyntaxShape, Type,
    Value, record,
};

use crate::WindowsPlugin;
use crate::complete::static_suggestions;

use authenticode::verify_authenticode;
use parse::{PeSummary, parse_pe};

const STRING_ENCODINGS: &[(&str, &str)] = &[
    ("both", "Scan both ASCII and UTF-16LE strings (default)"),
    ("ascii", "Scan printable ASCII strings only"),
    ("utf16", "Scan printable UTF-16LE strings only"),
];

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(FromPe("from pe")),
        Box::new(FromPe("from dll")),
        Box::new(FromPe("from exe")),
        Box::new(FromPe("from sys")),
        Box::new(PeHeaders),
        Box::new(PeSections),
        Box::new(PeImports),
        Box::new(PeExports),
        Box::new(PeSig),
        Box::new(PeStrings),
    ]
}

fn resolve_path(engine: &EngineInterface, raw: &str, span: Span) -> Result<PathBuf, LabeledError> {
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

fn load_pe_from_arg_or_input(
    engine: &EngineInterface,
    call: &EvaluatedCall,
    input: &Value,
) -> Result<PeSummary, LabeledError> {
    let span = call.head;
    if let Some(raw_path) = call.opt::<String>(0)? {
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let full = resolve_path(engine, &raw_path, path_span)?;
        let bytes = std::fs::read(&full).map_err(|e| {
            LabeledError::new(format!("failed to read '{}': {e}", full.display()))
                .with_label("file read failed", path_span)
        })?;
        return parse_pe(&bytes)
            .map_err(|msg| LabeledError::new(msg).with_label("PE parse error", path_span));
    }

    match input {
        Value::Binary { val, .. } => parse_pe(val)
            .map_err(|msg| LabeledError::new(msg).with_label("PE parse error", input.span())),
        Value::Nothing { .. } => Err(LabeledError::new("missing PE file path or binary input")
            .with_label("pass a file path or pipe binary data", span)),
        other => Err(LabeledError::new(format!(
            "expected binary PE input, got {}",
            other.get_type()
        ))
        .with_label("expected binary data", input.span())),
    }
}

// ---------------------------------------------------------------------------
// from pe
// ---------------------------------------------------------------------------

/// Registered once per file extension, because `open` dispatches to `from <extension>`.
struct FromPe(&'static str);

impl PluginCommand for FromPe {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        self.0
    }

    fn description(&self) -> &str {
        "Parse a PE/COFF binary (EXE/DLL/SYS) into headers, sections, imports, exports, PDB, and version info."
    }

    fn signature(&self) -> Signature {
        Signature::build(self.name())
            .input_output_type(Type::Binary, Type::record())
            .category(Category::Formats)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        input: PipelineData,
    ) -> Result<PipelineData, LabeledError> {
        let span = call.head;
        let bytes = match input {
            PipelineData::ByteStream(stream, _) => stream.into_bytes().map_err(|e| {
                LabeledError::new(format!("failed to read PE byte stream: {e}"))
                    .with_label("stream read failed", span)
            })?,
            PipelineData::Value(Value::Binary { val, .. }, _) => val.to_vec(),
            other => {
                return Err(LabeledError::new(format!(
                    "expected binary PE input, got {}",
                    other.get_type()
                ))
                .with_label("expected binary data", span));
            }
        };

        let summary = parse_pe(&bytes)
            .map_err(|msg| LabeledError::new(msg).with_label("PE parse error", span))?;
        Ok(PipelineData::Value(summary.full_to_value(span), None))
    }
}

// ---------------------------------------------------------------------------
// pe headers
// ---------------------------------------------------------------------------

struct PeHeaders;

impl SimplePluginCommand for PeHeaders {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe headers"
    }

    fn description(&self) -> &str {
        "Inspect PE headers, mitigations, CodeView PDB info, and version metadata."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::Filepath,
                "Path to PE binary (or pipe binary data).",
            )
            .input_output_types(vec![
                (Type::Nothing, Type::record()),
                (Type::Binary, Type::record()),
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
        let summary = load_pe_from_arg_or_input(engine, call, input)?;
        Ok(summary.headers_to_value(call.head))
    }
}

// ---------------------------------------------------------------------------
// pe sections
// ---------------------------------------------------------------------------

struct PeSections;

impl SimplePluginCommand for PeSections {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe sections"
    }

    fn description(&self) -> &str {
        "List PE sections with virtual/raw sizes, permissions, and Shannon entropy."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::Filepath,
                "Path to PE binary (or pipe binary data).",
            )
            .input_output_types(vec![
                (Type::Nothing, Type::table()),
                (Type::Binary, Type::table()),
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
        let summary = load_pe_from_arg_or_input(engine, call, input)?;
        Ok(summary.sections_to_value(call.head))
    }
}

// ---------------------------------------------------------------------------
// pe imports
// ---------------------------------------------------------------------------

struct PeImports;

impl SimplePluginCommand for PeImports {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe imports"
    }

    fn description(&self) -> &str {
        "List standard and delay-load PE imports."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::Filepath,
                "Path to PE binary (or pipe binary data).",
            )
            .input_output_types(vec![
                (Type::Nothing, Type::table()),
                (Type::Binary, Type::table()),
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
        let summary = load_pe_from_arg_or_input(engine, call, input)?;
        Ok(summary.imports_to_value(call.head))
    }
}

// ---------------------------------------------------------------------------
// pe exports
// ---------------------------------------------------------------------------

struct PeExports;

impl SimplePluginCommand for PeExports {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe exports"
    }

    fn description(&self) -> &str {
        "List PE exports including ordinals, RVAs, and forwarders."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::Filepath,
                "Path to PE binary (or pipe binary data).",
            )
            .input_output_types(vec![
                (Type::Nothing, Type::table()),
                (Type::Binary, Type::table()),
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
        let summary = load_pe_from_arg_or_input(engine, call, input)?;
        Ok(summary.exports_to_value(call.head))
    }
}

// ---------------------------------------------------------------------------
// pe sig
// ---------------------------------------------------------------------------

struct PeSig;

impl SimplePluginCommand for PeSig {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe sig"
    }

    fn description(&self) -> &str {
        "Verify Authenticode signature (embedded or Windows catalog) and extract signer certificate info."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "path",
                SyntaxShape::Filepath,
                "Path to the binary to verify.",
            )
            .switch(
                "revocation",
                "Check certificate revocation online (default: offline cache-only).",
                Some('r'),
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
        let raw_path: String = call.req(0)?;
        let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let check_revocation = call.has_flag("revocation")?;
        let full = resolve_path(engine, &raw_path, path_span)?;

        let open_error = |e: std::io::Error| {
            LabeledError::new(format!("failed to open '{}': {e}", full.display()))
                .with_label("cannot open file", path_span)
        };
        // Opening a directory fails with a misleading "Access is denied", so classify it first.
        if std::fs::metadata(&full).map_err(open_error)?.is_dir() {
            return Err(
                LabeledError::new(format!("'{}' is a directory", full.display()))
                    .with_label("expected a file", path_span),
            );
        }
        drop(std::fs::File::open(&full).map_err(open_error)?);

        let info = verify_authenticode(&full.to_string_lossy(), check_revocation);
        Ok(info.to_nu_value(span))
    }
}

// ---------------------------------------------------------------------------
// pe strings
// ---------------------------------------------------------------------------

struct PeStrings;

#[derive(Debug, Clone, Copy)]
enum StringEncoding {
    Both,
    Ascii,
    Utf16,
}

impl StringEncoding {
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "both" | "all" => Ok(Self::Both),
            "ascii" | "utf8" => Ok(Self::Ascii),
            "utf16" | "utf16le" | "wide" | "unicode" => Ok(Self::Utf16),
            other => Err(format!(
                "invalid --encoding '{other}'; expected 'both', 'ascii', or 'utf16'"
            )),
        }
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t'
}

fn extract_strings(
    bytes: &[u8],
    base_offset: usize,
    min_len: usize,
    encoding: StringEncoding,
) -> Vec<(usize, &'static str, String)> {
    let mut out = Vec::new();

    if matches!(encoding, StringEncoding::Both | StringEncoding::Ascii) {
        let mut start = None;
        for (i, &b) in bytes.iter().enumerate() {
            if is_printable_ascii(b) {
                if start.is_none() {
                    start = Some(i);
                }
            } else if let Some(s) = start.take()
                && i - s >= min_len
            {
                let text = String::from_utf8_lossy(&bytes[s..i]).into_owned();
                out.push((base_offset + s, "ascii", text));
            }
        }
        if let Some(s) = start
            && bytes.len() - s >= min_len
        {
            let text = String::from_utf8_lossy(&bytes[s..]).into_owned();
            out.push((base_offset + s, "ascii", text));
        }
    }

    if matches!(encoding, StringEncoding::Both | StringEncoding::Utf16) {
        for parity in 0..2 {
            let mut i = parity;
            let mut start: Option<usize> = None;
            let mut cur = String::new();
            while i + 1 < bytes.len() {
                let lo = bytes[i];
                let hi = bytes[i + 1];
                if hi == 0 && is_printable_ascii(lo) {
                    if start.is_none() {
                        start = Some(i);
                    }
                    cur.push(lo as char);
                } else {
                    if let Some(s) = start.take() {
                        if cur.len() >= min_len {
                            out.push((base_offset + s, "utf16", std::mem::take(&mut cur)));
                        } else {
                            cur.clear();
                        }
                    }
                }
                i += 2;
            }
            if let Some(s) = start
                && cur.len() >= min_len
            {
                out.push((base_offset + s, "utf16", cur));
            }
        }
    }

    out.sort_unstable_by_key(|(off, _, _)| *off);
    out
}

impl SimplePluginCommand for PeStrings {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "pe strings"
    }

    fn description(&self) -> &str {
        "Extract printable ASCII and UTF-16LE strings from a binary file or piped bytes."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "path",
                SyntaxShape::Filepath,
                "Path to binary (or pipe binary data).",
            )
            .named(
                "min",
                SyntaxShape::Int,
                "Minimum string length in characters (default: 5).",
                Some('m'),
            )
            .named(
                "encoding",
                SyntaxShape::String,
                "Encoding to scan: 'both' (default), 'ascii', or 'utf16'.",
                Some('e'),
            )
            .named(
                "section",
                SyntaxShape::String,
                "Restrict scan to a specific PE section name (e.g. .rdata).",
                Some('s'),
            )
            .input_output_types(vec![
                (Type::Nothing, Type::table()),
                (Type::Binary, Type::table()),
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
        let min_len: usize = match call.get_flag::<i64>("min")? {
            Some(n) if n >= 1 => n as usize,
            Some(_) => {
                return Err(LabeledError::new("--min must be at least 1")
                    .with_label("invalid minimum length", span));
            }
            None => 5,
        };

        let encoding = match call.get_flag_value("encoding") {
            Some(val) => {
                let fspan = val.span();
                let s = val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --encoding flag")
                        .with_label("expected 'both', 'ascii', or 'utf16'", fspan)
                })?;
                StringEncoding::parse(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid encoding", fspan))?
            }
            None => StringEncoding::Both,
        };

        let section_filter: Option<String> = call.get_flag("section")?;

        let raw_bytes: Vec<u8> = if let Some(raw_path) = call.opt::<String>(0)? {
            let path_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
            let full = resolve_path(engine, &raw_path, path_span)?;
            std::fs::read(&full).map_err(|e| {
                LabeledError::new(format!("failed to read '{}': {e}", full.display()))
                    .with_label("file read failed", path_span)
            })?
        } else {
            match input {
                Value::Binary { val, .. } => val.to_vec(),
                Value::Nothing { .. } => {
                    return Err(LabeledError::new("missing file path or binary input")
                        .with_label("pass a file path or pipe binary data", span));
                }
                other => {
                    return Err(LabeledError::new(format!(
                        "expected binary input, got {}",
                        other.get_type()
                    ))
                    .with_label("expected binary data", input.span()));
                }
            }
        };

        let (slice, base_offset): (&[u8], usize) = if let Some(sec_name) = section_filter {
            let summary = parse_pe(&raw_bytes)
                .map_err(|msg| LabeledError::new(msg).with_label("PE parse error", span))?;
            let sec = summary
                .sections
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(&sec_name))
                .ok_or_else(|| {
                    LabeledError::new(format!("PE section '{sec_name}' not found"))
                        .with_label("unknown section", span)
                })?;
            let start = (sec.raw_offset as usize).min(raw_bytes.len());
            let end = start
                .saturating_add(sec.raw_size as usize)
                .min(raw_bytes.len());
            (&raw_bytes[start..end], start)
        } else {
            (&raw_bytes, 0)
        };

        let found = extract_strings(slice, base_offset, min_len, encoding);
        let rows: Vec<Value> = found
            .into_iter()
            .map(|(off, enc, text)| {
                Value::record(
                    record! {
                        "offset" => Value::string(format!("{off:#010X}"), span),
                        "encoding" => Value::string(enc, span),
                        "value" => Value::string(text, span),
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
        _call: DynamicCompletionCall,
        arg_type: ArgType,
        _experimental: crate::complete::CompletionMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Flag(f) if f == "encoding" => static_suggestions(STRING_ENCODINGS),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn pe_inspect_ntdll() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let hdr = test
            .eval(r"pe headers C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec = hdr.as_record().unwrap();
        assert_eq!(rec.get("format").unwrap().as_str().unwrap(), "PE32+");
        assert_eq!(rec.get("machine").unwrap().as_str().unwrap(), "x64");
        assert!(rec.get("pdb").unwrap().as_record().is_ok());

        let sections = test
            .eval(r"pe sections C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!sections.as_list().unwrap().is_empty());

        let exports = test
            .eval(r"pe exports C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!exports.as_list().unwrap().is_empty());

        let sig = test
            .eval(r"pe sig C:\Windows\System32\ntdll.dll")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let sig_rec = sig.as_record().unwrap();
        assert!(sig_rec.get("valid").unwrap().as_bool().unwrap());

        let cmd_sig = test
            .eval(r"pe sig C:\Windows\System32\cmd.exe")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let cmd_rec = cmd_sig.as_record().unwrap();
        assert!(cmd_rec.get("valid").unwrap().as_bool().unwrap());

        // Non-PE file: win.ini should not report embedded/invalid (it is catalog-signed or unsigned).
        let ini_sig = test
            .eval(r"pe sig C:\Windows\win.ini")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let ini_rec = ini_sig.as_record().unwrap();
        assert_ne!(
            ini_rec.get("signed_by").unwrap().as_str().unwrap(),
            "embedded"
        );

        // Fresh unsigned non-PE file must report none / unsigned.
        let tmp_path = std::env::temp_dir().join(format!(
            "nu_plugin_windows_unsigned_{}.txt",
            std::process::id()
        ));
        std::fs::write(&tmp_path, b"not a signed file").unwrap();
        let tmp_sig = test
            .eval(&format!("pe sig '{}'", tmp_path.display()))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        let tmp_rec = tmp_sig.as_record().unwrap();
        assert_eq!(tmp_rec.get("signed_by").unwrap().as_str().unwrap(), "none");
        assert_eq!(tmp_rec.get("status").unwrap().as_str().unwrap(), "unsigned");

        // Directory must return an error, not embedded/invalid.
        assert!(test.eval(r"pe sig C:\Windows").is_err());

        let strs = test
            .eval(r"pe strings C:\Windows\System32\ntdll.dll -s .rdata -m 12")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!strs.as_list().unwrap().is_empty());
    }
}
