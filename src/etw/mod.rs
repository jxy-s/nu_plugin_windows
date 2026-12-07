mod win32;

use std::sync::OnceLock;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, ListStream, PipelineData, Signature, SyntaxShape,
    Type, Value, record,
};

use crate::WindowsPlugin;
use crate::complete::{positional_prefix, quote_if_needed, static_suggestions, suggestion};
use crate::win_util::{duration_flag, win32_code_error};

use win32::{
    EtwTraceIter, TraceOptions, list_providers, list_sessions, parse_level, resolve_provider,
    stop_session,
};

const ETW_LEVELS: &[(&str, &str)] = &[
    ("critical", "Level 1 (Critical)"),
    ("error", "Level 2 (Error)"),
    ("warning", "Level 3 (Warning)"),
    ("info", "Level 4 (Information)"),
    ("verbose", "Level 5 (Verbose / All)"),
];

fn cached_providers() -> &'static [(String, String)] {
    static CACHE: OnceLock<Vec<(String, String)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        list_providers()
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.name, p.guid_str))
            .collect()
    })
}

fn complete_provider(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let prefix = positional_prefix(call, 0).to_lowercase();
    let providers = cached_providers();
    let mut matches: Vec<DynamicSuggestion> = providers
        .iter()
        .filter(|(name, _)| name.to_lowercase().starts_with(&prefix))
        .take(100)
        .map(|(name, guid)| suggestion(quote_if_needed(name), Some(guid.clone()), true))
        .collect();
    if matches.is_empty() && !prefix.is_empty() {
        matches = providers
            .iter()
            .filter(|(name, guid)| {
                name.to_lowercase().contains(&prefix) || guid.to_lowercase().contains(&prefix)
            })
            .take(100)
            .map(|(name, guid)| suggestion(quote_if_needed(name), Some(guid.clone()), true))
            .collect();
    }
    Some(matches)
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(EtwProviders),
        Box::new(EtwSessions),
        Box::new(EtwTrace),
        Box::new(EtwStop),
    ]
}

// ---------------------------------------------------------------------------
// etw providers
// ---------------------------------------------------------------------------

struct EtwProviders;

impl SimplePluginCommand for EtwProviders {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "etw providers"
    }

    fn description(&self) -> &str {
        "List registered ETW providers with their GUIDs and schema sources."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "filter",
                SyntaxShape::String,
                "Optional case-insensitive substring filter on provider name or GUID.",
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

        let providers = list_providers()
            .map_err(|c| win32_code_error(c, "failed to enumerate ETW providers", span))?;

        let rows: Vec<Value> = providers
            .into_iter()
            .filter(|p| match &needle {
                Some(n) => {
                    p.name.to_lowercase().contains(n) || p.guid_str.to_lowercase().contains(n)
                }
                None => true,
            })
            .map(|p| {
                Value::record(
                    record! {
                        "name" => Value::string(p.name, span),
                        "guid" => Value::string(p.guid_str, span),
                        "schema" => Value::string(p.schema_source, span),
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }
}

// ---------------------------------------------------------------------------
// etw sessions
// ---------------------------------------------------------------------------

struct EtwSessions;

impl SimplePluginCommand for EtwSessions {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "etw sessions"
    }

    fn description(&self) -> &str {
        "List active ETW trace sessions on the system."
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
        let sessions = list_sessions()
            .map_err(|c| win32_code_error(c, "failed to query active ETW sessions", span))?;

        let rows: Vec<Value> = sessions
            .into_iter()
            .map(|s| {
                let log_val = match s.log_file {
                    Some(f) => Value::string(f, span),
                    None => Value::nothing(span),
                };
                Value::record(
                    record! {
                        "name" => Value::string(s.name, span),
                        "logger_id" => Value::int(s.logger_id as i64, span),
                        "guid" => Value::string(s.guid, span),
                        "buffers_written" => Value::int(s.buffers_written as i64, span),
                        "events_lost" => Value::int(s.events_lost as i64, span),
                        "log_file" => log_val,
                    },
                    span,
                )
            })
            .collect();

        Ok(Value::list(rows, span))
    }
}

// ---------------------------------------------------------------------------
// etw trace
// ---------------------------------------------------------------------------

struct EtwTrace;

impl PluginCommand for EtwTrace {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "etw trace"
    }

    fn description(&self) -> &str {
        "Stream live ETW events from a provider (by name or GUID) into a Nushell pipeline."
    }

    fn extra_description(&self) -> &str {
        "Prefer --limit N or --duration over `| first N` for bounded captures: Nushell plugin streams only notice downstream drop after the next event arrives, whereas --limit and --duration stop and tear down the ETW session on time."
    }

    fn signature(&self) -> Signature {
        Signature::build(self.name())
            .required(
                "provider",
                SyntaxShape::String,
                "ETW provider name (e.g. Microsoft-Windows-DNS-Client) or GUID.",
            )
            .named(
                "level",
                SyntaxShape::String,
                "Maximum event level: critical, error, warning, info, or verbose (default: verbose).",
                Some('l'),
            )
            .named(
                "keywords",
                SyntaxShape::Int,
                "MatchAnyKeyword bitmask (default: all).",
                Some('k'),
            )
            .named("id", SyntaxShape::Int, "Filter to a specific Event ID.", None)
            .named(
                "session",
                SyntaxShape::String,
                "Optional custom ETW session name.",
                None,
            )
            .switch("replace", "Stop any existing session with the same --session name first.", None)
            .named("limit", SyntaxShape::Int, "Stop cleanly after receiving N events.", Some('n'))
            .named(
                "duration",
                SyntaxShape::Duration,
                "Stop cleanly after tracing for this long (e.g. 30sec).",
                Some('d'),
            )
            .switch("raw", "Skip TDH property decoding for raw throughput.", None)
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
        let raw_provider: String = call.req(0)?;
        let prov_span = call.nth(0).map(|v| v.span()).unwrap_or(span);

        let (provider_name, provider_guid) = resolve_provider(&raw_provider)
            .map_err(|msg| LabeledError::new(msg).with_label("unknown ETW provider", prov_span))?;

        let level = match call.get_flag_value("level") {
            Some(val) => {
                let lspan = val.span();
                let s = val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --level flag")
                        .with_label("expected critical, error, warning, info, or verbose", lspan)
                })?;
                parse_level(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid level", lspan))?
            }
            None => 5,
        };

        let keywords = match call.get_flag::<i64>("keywords")? {
            Some(k) => k as u64,
            None => u64::MAX,
        };

        let event_id: Option<u16> = match call.get_flag::<i64>("id")? {
            Some(id) if (0..=u16::MAX as i64).contains(&id) => Some(id as u16),
            Some(_) => {
                return Err(LabeledError::new("--id must be in 0..=65535")
                    .with_label("invalid event id", span));
            }
            None => None,
        };

        let session_name: Option<String> = call.get_flag("session")?;
        let replace_session = call.has_flag("replace")?;
        let limit: Option<usize> = match call.get_flag::<i64>("limit")? {
            Some(n) if n >= 0 => Some(n as usize),
            Some(_) => {
                return Err(LabeledError::new("--limit must be non-negative")
                    .with_label("invalid limit", span));
            }
            None => None,
        };
        let raw_only = call.has_flag("raw")?;
        let duration = duration_flag(call)?;

        let signals = engine.signals().clone();
        let opts = TraceOptions {
            provider_name,
            provider_guid,
            level,
            keywords,
            event_id,
            session_name,
            replace_session,
            limit,
            duration,
            raw_only,
            span,
        };

        let iter = EtwTraceIter::start(opts, signals.clone()).map_err(|code| {
            let ctx = match code.0 {
                5 => format!("access denied starting ETW trace for '{raw_provider}' (requires elevation or Performance Log Users)"),
                183 => format!("ETW session already exists for '{raw_provider}' (pass --replace or run `etw stop <session>`)"),
                _ => format!("failed to start ETW trace for '{raw_provider}'"),
            };
            win32_code_error(code, ctx, prov_span)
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
            ArgType::Positional(0) => complete_provider(&call),
            ArgType::Flag(f) if f == "level" => static_suggestions(ETW_LEVELS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// etw stop
// ---------------------------------------------------------------------------

struct EtwStop;

impl SimplePluginCommand for EtwStop {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "etw stop"
    }

    fn description(&self) -> &str {
        "Stop an active ETW trace session by name."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("session", SyntaxShape::String, "ETW session name to stop.")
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
        let name: String = call.req(0)?;
        let name_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        stop_session(&name).map_err(|c| {
            win32_code_error(c, format!("failed to stop ETW session '{name}'"), name_span)
        })?;
        Ok(Value::nothing(span))
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn etw_providers_finds_dns_client() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("etw providers DNS-Client")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(list.iter().any(|v| {
            v.as_record()
                .ok()
                .and_then(|r| r.get("name"))
                .and_then(|n| n.as_str().ok())
                == Some("Microsoft-Windows-DNS-Client")
        }));
    }
}
