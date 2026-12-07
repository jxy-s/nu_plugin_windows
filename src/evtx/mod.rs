mod win32;
mod xml;

use std::path::Path;
use std::sync::OnceLock;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, ListStream, PipelineData, Signature, Span,
    SyntaxShape, Type, Value,
};

use crate::WindowsPlugin;
use crate::complete::{positional_prefix, quote_if_needed, static_suggestions, suggestion};
use crate::win_util::{duration_flag, win32_error};

use win32::{EvtQueryIter, EvtTailIter, QueryOptions, TempEvtxFile, list_channels};
use xml::parse_level_str;

const EVTX_LEVELS: &[(&str, &str)] = &[
    ("critical", "Level 1 (Critical)"),
    ("error", "Level 2 (Error)"),
    ("warning", "Level 3 (Warning)"),
    ("info", "Level 4 (Information)"),
    ("verbose", "Level 5 (Verbose)"),
];

fn cached_channels() -> &'static [String] {
    static CACHE: OnceLock<Vec<String>> = OnceLock::new();
    CACHE.get_or_init(|| list_channels().unwrap_or_default())
}

fn complete_channel(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let prefix = positional_prefix(call, 0).to_lowercase();
    let channels = cached_channels();
    let mut matches: Vec<DynamicSuggestion> = channels
        .iter()
        .filter(|ch| ch.to_lowercase().starts_with(&prefix))
        .take(100)
        .map(|ch| suggestion(quote_if_needed(ch), None, true))
        .collect();
    if matches.is_empty() && !prefix.is_empty() {
        matches = channels
            .iter()
            .filter(|ch| ch.to_lowercase().contains(&prefix))
            .take(100)
            .map(|ch| suggestion(quote_if_needed(ch), None, true))
            .collect();
    }
    Some(matches)
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(EvtxChannels),
        Box::new(EvtxQuery),
        Box::new(EvtxTail),
        Box::new(FromEvtx),
    ]
}

/// Build an XPath filter from optional `--xpath`, `--id`, `--level`, and `--provider` flags.
fn build_xpath(call: &EvaluatedCall, span: Span) -> Result<String, LabeledError> {
    let raw_xpath = call.get_flag::<String>("xpath")?;
    let id = call.get_flag::<i64>("id")?;
    let level_val = call.get_flag_value("level");
    let provider = call.get_flag::<String>("provider")?;

    if let Some(xpath) = raw_xpath {
        if id.is_some() || level_val.is_some() || provider.is_some() {
            return Err(LabeledError::new(
                "--xpath cannot be combined with --id, --level, or --provider",
            )
            .with_label("conflicting filter flags", span));
        }
        return Ok(xpath);
    }

    let mut clauses = Vec::new();

    if let Some(id) = id {
        if id < 0 {
            return Err(
                LabeledError::new("--id must be non-negative").with_label("invalid event id", span)
            );
        }
        clauses.push(format!("EventID={id}"));
    }

    if let Some(level_val) = level_val {
        let lspan = level_val.span();
        let s = level_val.coerce_into_string().map_err(|_| {
            LabeledError::new("invalid --level flag")
                .with_label("expected critical, error, warning, info, or verbose", lspan)
        })?;
        let num = parse_level_str(&s)
            .map_err(|msg| LabeledError::new(msg).with_label("invalid level", lspan))?;
        if num == 4 {
            clauses.push("(Level=4 or Level=0)".into());
        } else {
            clauses.push(format!("Level={num}"));
        }
    }

    if let Some(provider) = provider {
        let escaped = provider.replace('\'', "&apos;");
        clauses.push(format!("Provider[@Name='{escaped}']"));
    }

    if clauses.is_empty() {
        Ok("*".into())
    } else {
        Ok(format!("*[System[{}]]", clauses.join(" and ")))
    }
}

// ---------------------------------------------------------------------------
// evtx channels
// ---------------------------------------------------------------------------

struct EvtxChannels;

impl SimplePluginCommand for EvtxChannels {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "evtx channels"
    }

    fn description(&self) -> &str {
        "List registered Windows Event Log channels."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "filter",
                SyntaxShape::String,
                "Optional case-insensitive substring filter.",
            )
            .input_output_type(Type::Nothing, Type::List(Box::new(Type::String)))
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

        let channels = list_channels()
            .map_err(|e| win32_error(&e, "failed to enumerate event log channels", span))?;

        let vals: Vec<Value> = channels
            .into_iter()
            .filter(|ch| match &needle {
                Some(n) => ch.to_lowercase().contains(n),
                None => true,
            })
            .map(|ch| Value::string(ch, span))
            .collect();

        Ok(Value::list(vals, span))
    }
}

// ---------------------------------------------------------------------------
// evtx query
// ---------------------------------------------------------------------------

struct EvtxQuery;

impl PluginCommand for EvtxQuery {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "evtx query"
    }

    fn description(&self) -> &str {
        "Stream events from a live Windows Event Log channel or an offline .evtx file."
    }

    fn signature(&self) -> Signature {
        Signature::build(self.name())
            .required(
                "source",
                SyntaxShape::String,
                "Channel name (e.g. System, Application) or path to an .evtx file.",
            )
            .switch("file", "Treat source as an .evtx file path.", Some('f'))
            .named(
                "xpath",
                SyntaxShape::String,
                "Raw XPath query filter (default: '*').",
                Some('x'),
            )
            .named("id", SyntaxShape::Int, "Filter by EventID.", None)
            .named(
                "level",
                SyntaxShape::String,
                "Filter by level (critical, error, warning, info, verbose).",
                None,
            )
            .named(
                "provider",
                SyntaxShape::String,
                "Filter by Provider name.",
                None,
            )
            .named(
                "limit",
                SyntaxShape::Int,
                "Maximum number of events to return.",
                Some('n'),
            )
            .switch(
                "oldest",
                "Read oldest events first (default is newest first).",
                None,
            )
            .switch(
                "no-message",
                "Skip EvtFormatMessage rendering for maximum speed.",
                None,
            )
            .switch("raw-xml", "Include the raw event XML string column.", None)
            .input_output_type(Type::Nothing, Type::table())
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: PipelineData,
    ) -> Result<PipelineData, LabeledError> {
        let span = call.head;
        let source_raw: String = call.req(0)?;
        let source_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let explicit_file = call.has_flag("file")?;
        let is_file = explicit_file || source_raw.to_ascii_lowercase().ends_with(".evtx");
        let source = if is_file {
            let p = Path::new(&source_raw);
            if p.is_absolute() {
                source_raw
            } else {
                let cwd = engine.get_current_dir().map_err(|e| {
                    LabeledError::new(format!("failed to get current directory: {e}"))
                        .with_label("cwd lookup failed", source_span)
                })?;
                Path::new(&cwd).join(p).to_string_lossy().into_owned()
            }
        } else {
            source_raw
        };
        let xpath = build_xpath(call, span)?;
        let oldest_first = call.has_flag("oldest")?;
        let include_message = !call.has_flag("no-message")?;
        let include_xml = call.has_flag("raw-xml")?;

        let limit: Option<usize> = match call.get_flag::<i64>("limit")? {
            Some(n) if n >= 0 => Some(n as usize),
            Some(_) => {
                return Err(LabeledError::new("--limit must be non-negative")
                    .with_label("invalid limit", span));
            }
            None => None,
        };

        let signals = engine.signals().clone();
        let opts = QueryOptions {
            is_file,
            oldest_first,
            include_message,
            include_xml,
            limit,
            span,
        };

        let iter =
            EvtQueryIter::open(&source, &xpath, opts, signals.clone(), None).map_err(|e| {
                win32_error(
                    &e,
                    format!("failed to query event log '{source}'"),
                    source_span,
                )
            })?;

        Ok(PipelineData::ListStream(
            ListStream::new(iter, span, signals),
            None,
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
            ArgType::Positional(0) => complete_channel(&call),
            ArgType::Flag(f) if f == "level" => static_suggestions(EVTX_LEVELS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// evtx tail
// ---------------------------------------------------------------------------

struct EvtxTail;

impl PluginCommand for EvtxTail {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "evtx tail"
    }

    fn description(&self) -> &str {
        "Stream live future events from a Windows Event Log channel."
    }

    fn extra_description(&self) -> &str {
        "Prefer --limit N or --duration over `| first N` for bounded captures: Nushell plugin streams only notice downstream drop after the next event arrives, whereas --limit and --duration stop the subscription on time."
    }

    fn signature(&self) -> Signature {
        Signature::build(self.name())
            .required(
                "channel",
                SyntaxShape::String,
                "Live channel name (e.g. System, Application).",
            )
            .named(
                "xpath",
                SyntaxShape::String,
                "Raw XPath query filter (default: '*').",
                Some('x'),
            )
            .named("id", SyntaxShape::Int, "Filter by EventID.", None)
            .named(
                "level",
                SyntaxShape::String,
                "Filter by level (critical, error, warning, info, verbose).",
                None,
            )
            .named(
                "provider",
                SyntaxShape::String,
                "Filter by Provider name.",
                None,
            )
            .named(
                "limit",
                SyntaxShape::Int,
                "Stop after receiving N events.",
                Some('n'),
            )
            .named(
                "duration",
                SyntaxShape::Duration,
                "Stop after tailing for this long (e.g. 30sec).",
                Some('d'),
            )
            .switch("no-message", "Skip EvtFormatMessage rendering.", None)
            .switch("raw-xml", "Include the raw event XML string column.", None)
            .input_output_type(Type::Nothing, Type::table())
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: PipelineData,
    ) -> Result<PipelineData, LabeledError> {
        let span = call.head;
        let channel: String = call.req(0)?;
        let channel_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let xpath = build_xpath(call, span)?;
        let include_message = !call.has_flag("no-message")?;
        let include_xml = call.has_flag("raw-xml")?;
        let limit: Option<usize> = match call.get_flag::<i64>("limit")? {
            Some(n) if n >= 0 => Some(n as usize),
            Some(_) => {
                return Err(LabeledError::new("--limit must be non-negative")
                    .with_label("invalid limit", span));
            }
            None => None,
        };
        let duration = duration_flag(call)?;

        let signals = engine.signals().clone();
        let iter = EvtTailIter::open(
            &channel,
            &xpath,
            include_message,
            include_xml,
            duration,
            span,
            signals.clone(),
        )
        .map_err(|e| {
            win32_error(
                &e,
                format!("failed to subscribe to event log channel '{channel}'"),
                channel_span,
            )
        })?;

        // `take` never polls past the Nth event, so the subscription closes as soon as it arrives.
        let stream = match limit {
            Some(n) => ListStream::new(iter.take(n), span, signals),
            None => ListStream::new(iter, span, signals),
        };
        Ok(PipelineData::ListStream(stream, None))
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
            ArgType::Positional(0) => complete_channel(&call),
            ArgType::Flag(f) if f == "level" => static_suggestions(EVTX_LEVELS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// from evtx
// ---------------------------------------------------------------------------

struct FromEvtx;

impl PluginCommand for FromEvtx {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "from evtx"
    }

    fn description(&self) -> &str {
        "Parse binary .evtx data into a stream of structured event records (enables `open foo.evtx`)."
    }

    fn signature(&self) -> Signature {
        Signature::build(self.name())
            .switch(
                "oldest",
                "Read oldest events first (default is newest first).",
                None,
            )
            .switch(
                "no-message",
                "Skip EvtFormatMessage rendering for maximum speed.",
                None,
            )
            .switch("raw-xml", "Include the raw event XML string column.", None)
            .input_output_type(Type::Binary, Type::table())
            .category(Category::Formats)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        input: PipelineData,
    ) -> Result<PipelineData, LabeledError> {
        let span = call.head;
        let oldest_first = call.has_flag("oldest")?;
        let include_message = !call.has_flag("no-message")?;
        let include_xml = call.has_flag("raw-xml")?;

        let bytes = match input {
            PipelineData::ByteStream(stream, _) => stream.into_bytes().map_err(|e| {
                LabeledError::new(format!("failed to read evtx byte stream: {e}"))
                    .with_label("stream read failed", span)
            })?,
            PipelineData::Value(Value::Binary { val, .. }, _) => val.to_vec(),
            other => {
                return Err(LabeledError::new(format!(
                    "expected binary .evtx input, got {}",
                    other.get_type()
                ))
                .with_label("expected binary data", span));
            }
        };

        let temp = TempEvtxFile::create(&bytes).map_err(|e| {
            LabeledError::new(format!("failed to create temporary .evtx file: {e}"))
                .with_label("temp file error", span)
        })?;
        let path_str = temp.path_str();

        let signals = engine.signals().clone();
        let opts = QueryOptions {
            is_file: true,
            oldest_first,
            include_message,
            include_xml,
            limit: None,
            span,
        };

        let iter = EvtQueryIter::open(&path_str, "*", opts, signals.clone(), Some(temp))
            .map_err(|e| win32_error(&e, "failed to parse .evtx binary data", span))?;

        Ok(PipelineData::ListStream(
            ListStream::new(iter, span, signals),
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn evtx_channels_lists_system() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("evtx channels system")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(list.iter().any(|v| v.as_str() == Ok("System")));
    }

    #[test]
    fn evtx_tail_limit_ends_the_stream() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("evtx tail Application --limit 0")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(val.as_list().unwrap().is_empty());
    }

    #[test]
    fn evtx_tail_duration_ends_an_idle_stream() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let started = std::time::Instant::now();
        let val = test
            .eval("evtx tail Application --duration 300ms")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(val.as_list().is_ok());
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(300),
            "ended early after {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "did not end on time: {elapsed:?}"
        );

        assert!(test.eval("evtx tail Application --duration -1sec").is_err());
    }

    #[test]
    fn evtx_query_system_limit() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("evtx query System --limit 3")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert_eq!(list.len(), 3);
        let first = list[0].as_record().unwrap();
        assert_eq!(first.get("channel").unwrap().as_str().unwrap(), "System");
        assert!(first.get("event_id").is_some());
        assert!(first.get("data").unwrap().as_record().is_ok());
    }
}
