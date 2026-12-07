mod win32;

use std::time::Duration;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{
    Category, DynamicSuggestion, LabeledError, Signature, Span, SyntaxShape, Type, Value, record,
};

use crate::WindowsPlugin;
use crate::complete::{positional_prefix, quote_if_needed, static_suggestions, suggestion};
use crate::win_util::win32_error;

use win32::{
    ServiceDetail, ServiceFilter, StateFilter, get_service, list_service_names_fast, list_services,
    restart_service, start_service, stop_service,
};

const SVC_STATES: &[(&str, &str)] = &[
    ("active", "Running or pending services"),
    ("inactive", "Stopped services"),
    ("all", "All services"),
];

pub fn complete_service_name(prefix: &str) -> Option<Vec<DynamicSuggestion>> {
    let lower = prefix.to_lowercase();
    let services = list_service_names_fast().ok()?;
    let items: Vec<DynamicSuggestion> = services
        .into_iter()
        .filter(|(name, _, _)| name.to_lowercase().starts_with(&lower))
        .take(100)
        .map(|(name, display, state)| {
            suggestion(
                quote_if_needed(&name),
                Some(format!("{display} ({state})")),
                true,
            )
        })
        .collect();
    Some(items)
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![
        Box::new(SvcLs),
        Box::new(SvcGet),
        Box::new(SvcStart),
        Box::new(SvcStop),
        Box::new(SvcRestart),
    ]
}

fn opt_string_value(opt: Option<String>, span: Span) -> Value {
    match opt {
        Some(s) => Value::string(s, span),
        None => Value::nothing(span),
    }
}

fn opt_str_value(opt: Option<&str>, span: Span) -> Value {
    match opt {
        Some(s) => Value::string(s, span),
        None => Value::nothing(span),
    }
}

fn opt_u32_value(opt: Option<u32>, span: Span) -> Value {
    match opt {
        Some(v) => Value::int(v as i64, span),
        None => Value::nothing(span),
    }
}

fn opt_bool_value(opt: Option<bool>, span: Span) -> Value {
    match opt {
        Some(b) => Value::bool(b, span),
        None => Value::nothing(span),
    }
}

fn detail_to_value(d: ServiceDetail, span: Span) -> Value {
    let deps: Vec<Value> = d
        .dependencies
        .into_iter()
        .map(|s| Value::string(s, span))
        .collect();
    let controls: Vec<Value> = d
        .controls_accepted
        .into_iter()
        .map(|s| Value::string(s, span))
        .collect();

    Value::record(
        record! {
            "name" => Value::string(d.name, span),
            "display_name" => Value::string(d.display_name, span),
            "description" => opt_string_value(d.description, span),
            "state" => Value::string(d.state, span),
            "start_type" => opt_str_value(d.start_type, span),
            "delayed_auto_start" => opt_bool_value(d.delayed_auto_start, span),
            "error_control" => opt_str_value(d.error_control, span),
            "service_type" => Value::string(d.service_type, span),
            "pid" => opt_u32_value(d.pid, span),
            "account" => opt_string_value(d.account, span),
            "binary_path" => opt_string_value(d.binary_path, span),
            "load_order_group" => opt_string_value(d.load_order_group, span),
            "dependencies" => Value::list(deps, span),
            "controls_accepted" => Value::list(controls, span),
            "win32_exit_code" => Value::int(d.win32_exit_code as i64, span),
            "service_exit_code" => Value::int(d.service_exit_code as i64, span),
        },
        span,
    )
}

fn parse_timeout(call: &EvaluatedCall, span: Span) -> Result<Duration, LabeledError> {
    match call.get_flag::<i64>("timeout")? {
        Some(secs) if secs > 0 => Ok(Duration::from_secs(secs as u64)),
        Some(_) => Err(
            LabeledError::new("--timeout must be a positive number of seconds")
                .with_label("invalid timeout", span),
        ),
        None => Ok(Duration::from_secs(30)),
    }
}

// ---------------------------------------------------------------------------
// svc ls
// ---------------------------------------------------------------------------

struct SvcLs;

impl SimplePluginCommand for SvcLs {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "svc ls"
    }

    fn description(&self) -> &str {
        "List Windows services (or kernel/filesystem drivers)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .switch(
                "drivers",
                "List kernel and filesystem drivers only.",
                Some('d'),
            )
            .switch("all", "List both Win32 services and drivers.", Some('a'))
            .named(
                "state",
                SyntaxShape::String,
                "Filter by state ('active', 'inactive', or 'all').",
                Some('s'),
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
        let drivers = call.has_flag("drivers")?;
        let all = call.has_flag("all")?;

        let filter = if all {
            ServiceFilter::All
        } else if drivers {
            ServiceFilter::Drivers
        } else {
            ServiceFilter::Win32
        };

        let state = match call.get_flag_value("state") {
            Some(val) => {
                let fspan = val.span();
                let s = val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --state flag")
                        .with_label("expected 'active', 'inactive', or 'all'", fspan)
                })?;
                StateFilter::parse(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid state", fspan))?
            }
            None => StateFilter::All,
        };

        let items = list_services(filter, state)
            .map_err(|e| win32_error(&e, "failed to enumerate services", span))?;

        let rows: Vec<Value> = items
            .into_iter()
            .map(|s| {
                Value::record(
                    record! {
                        "name" => Value::string(s.name, span),
                        "display_name" => Value::string(s.display_name, span),
                        "state" => Value::string(s.state, span),
                        "start_type" => opt_str_value(s.start_type, span),
                        "pid" => opt_u32_value(s.pid, span),
                        "service_type" => Value::string(s.service_type, span),
                        "account" => opt_string_value(s.account, span),
                        "binary_path" => opt_string_value(s.binary_path, span),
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
            ArgType::Flag(f) if f == "state" => static_suggestions(SVC_STATES),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// svc get
// ---------------------------------------------------------------------------

struct SvcGet;

impl SimplePluginCommand for SvcGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "svc get"
    }

    fn description(&self) -> &str {
        "Show detailed status and configuration for a Windows service."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "name",
                SyntaxShape::String,
                "Service name (e.g. WinRM, Spooler, EventLog).",
            )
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
        let name: String = call.req(0)?;
        let name_span = call.nth(0).map(|v| v.span()).unwrap_or(span);

        let detail = get_service(&name)
            .map_err(|e| win32_error(&e, format!("failed to query service '{name}'"), name_span))?;

        Ok(detail_to_value(detail, span))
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
            ArgType::Positional(0) => complete_service_name(&positional_prefix(&call, 0)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// svc start
// ---------------------------------------------------------------------------

struct SvcStart;

impl SimplePluginCommand for SvcStart {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "svc start"
    }

    fn description(&self) -> &str {
        "Start a Windows service."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("name", SyntaxShape::String, "Service name to start.")
            .named(
                "args",
                SyntaxShape::List(Box::new(SyntaxShape::String)),
                "Optional arguments passed to the service.",
                None,
            )
            .switch(
                "wait",
                "Wait until the service reaches the 'running' state.",
                Some('w'),
            )
            .named(
                "timeout",
                SyntaxShape::Int,
                "Seconds to wait when --wait is set (default: 30).",
                None,
            )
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
        let name: String = call.req(0)?;
        let name_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let args: Vec<String> = call.get_flag("args")?.unwrap_or_default();
        let wait = call.has_flag("wait")?;
        let timeout = parse_timeout(call, span)?;

        let detail = start_service(&name, &args, wait, timeout).map_err(|msg| {
            LabeledError::new(format!("failed to start service '{name}': {msg}"))
                .with_label("service start failed", name_span)
        })?;

        Ok(detail_to_value(detail, span))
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
            ArgType::Positional(0) => complete_service_name(&positional_prefix(&call, 0)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// svc stop
// ---------------------------------------------------------------------------

struct SvcStop;

impl SimplePluginCommand for SvcStop {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "svc stop"
    }

    fn description(&self) -> &str {
        "Stop a Windows service."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("name", SyntaxShape::String, "Service name to stop.")
            .switch(
                "wait",
                "Wait until the service reaches the 'stopped' state.",
                Some('w'),
            )
            .named(
                "timeout",
                SyntaxShape::Int,
                "Seconds to wait when --wait is set (default: 30).",
                None,
            )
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
        let name: String = call.req(0)?;
        let name_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let wait = call.has_flag("wait")?;
        let timeout = parse_timeout(call, span)?;

        let detail = stop_service(&name, wait, timeout).map_err(|msg| {
            LabeledError::new(format!("failed to stop service '{name}': {msg}"))
                .with_label("service stop failed", name_span)
        })?;

        Ok(detail_to_value(detail, span))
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
            ArgType::Positional(0) => complete_service_name(&positional_prefix(&call, 0)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// svc restart
// ---------------------------------------------------------------------------

struct SvcRestart;

impl SimplePluginCommand for SvcRestart {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "svc restart"
    }

    fn description(&self) -> &str {
        "Restart a Windows service (stop, wait for stopped, start, wait for running)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required("name", SyntaxShape::String, "Service name to restart.")
            .named(
                "timeout",
                SyntaxShape::Int,
                "Seconds to wait for each transition (default: 30).",
                None,
            )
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
        let name: String = call.req(0)?;
        let name_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let timeout = parse_timeout(call, span)?;

        let detail = restart_service(&name, timeout).map_err(|msg| {
            LabeledError::new(format!("failed to restart service '{name}': {msg}"))
                .with_label("service restart failed", name_span)
        })?;

        Ok(detail_to_value(detail, span))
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
            ArgType::Positional(0) => complete_service_name(&positional_prefix(&call, 0)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn svc_ls_returns_services() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("svc ls")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(!list.is_empty());
    }

    #[test]
    fn svc_get_eventlog() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("svc get EventLog")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec = val.as_record().unwrap();
        assert_eq!(rec.get("name").unwrap().as_str().unwrap(), "EventLog");
        assert!(rec.get("state").is_some());
        assert!(rec.get("binary_path").is_some());
    }

    #[test]
    fn svc_get_nonexistent_errors() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        assert!(test.eval("svc get __nonexistent_service_xyz__").is_err());
    }
}
