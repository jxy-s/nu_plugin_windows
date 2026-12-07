mod win32;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{Category, DynamicSuggestion, LabeledError, Signature, SyntaxShape, Type, Value};

use crate::WindowsPlugin;
use crate::complete::{flag_value, positional_prefix, static_suggestions, suggestion};
use crate::win_util::win32_error;

use win32::{exec_wql, list_classes};

const DEFAULT_NAMESPACE: &str = r"root\cimv2";

const WMI_NAMESPACES: &[(&str, &str)] = &[
    (r"root\cimv2", "Default Win32/CIM classes"),
    (r"root\StandardCimv2", "MSFT_NetAdapter, firewall, SMB"),
    (
        r"root\Microsoft\Windows\TaskScheduler",
        "MSFT_ScheduledTask",
    ),
    (r"root\SecurityCenter2", "Antivirus/firewall status"),
    (r"root\wmi", "Kernel/hardware WMI classes"),
    (r"root\default", "StdRegProv and system defaults"),
    (r"root\directory\ldap", "Active Directory LDAP"),
];

fn cached_wmi_classes(namespace: &str) -> Vec<String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = namespace.to_ascii_lowercase();
    if let Ok(guard) = map.lock()
        && let Some(cached) = guard.get(&key)
    {
        return cached.clone();
    }
    let classes = list_classes(namespace.to_string(), None, None).unwrap_or_default();
    if let Ok(mut guard) = map.lock() {
        guard.insert(key, classes.clone());
    }
    classes
}

fn complete_wmi_class(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let ns = flag_value(call, "namespace", Some("n")).unwrap_or_else(|| DEFAULT_NAMESPACE.into());
    let prefix = positional_prefix(call, 0).to_lowercase();
    let classes = cached_wmi_classes(&ns);

    let mut matches: Vec<DynamicSuggestion> = classes
        .iter()
        .filter(|c| c.to_lowercase().starts_with(&prefix))
        .take(100)
        .map(|c| suggestion(c.clone(), None, true))
        .collect();

    if matches.is_empty() && !prefix.is_empty() {
        matches = classes
            .iter()
            .filter(|c| c.to_lowercase().contains(&prefix))
            .take(100)
            .map(|c| suggestion(c.clone(), None, true))
            .collect();
    }

    Some(matches)
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(WmiQuery), Box::new(WmiGet), Box::new(WmiClasses)]
}

// ---------------------------------------------------------------------------
// wmi query
// ---------------------------------------------------------------------------

struct WmiQuery;

impl SimplePluginCommand for WmiQuery {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "wmi query"
    }

    fn description(&self) -> &str {
        "Execute a WQL query against WMI and return typed Nushell records."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "wql",
                SyntaxShape::String,
                "WQL query (e.g. 'SELECT Name, ProcessId FROM Win32_Process').",
            )
            .named(
                "namespace",
                SyntaxShape::String,
                r"WMI namespace (default: root\cimv2).",
                Some('n'),
            )
            .switch(
                "system",
                "Include WMI system properties (__CLASS, __PATH, etc.).",
                Some('s'),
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
        let wql: String = call.req(0)?;
        let wql_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let namespace: String = call
            .get_flag("namespace")?
            .unwrap_or_else(|| DEFAULT_NAMESPACE.into());
        let include_system = call.has_flag("system")?;

        let rows = exec_wql(
            namespace.clone(),
            wql,
            include_system,
            span,
            Some(engine.signals().clone()),
        )
        .map_err(|e| win32_error(&e, format!("WMI query failed in '{namespace}'"), wql_span))?;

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
            ArgType::Flag(f) if f == "namespace" => static_suggestions(WMI_NAMESPACES),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// wmi get
// ---------------------------------------------------------------------------

struct WmiGet;

impl SimplePluginCommand for WmiGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "wmi get"
    }

    fn description(&self) -> &str {
        "Query instances of a WMI class (similar to Get-CimInstance)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "class",
                SyntaxShape::String,
                "WMI class name (e.g. Win32_LogicalDisk, Win32_OperatingSystem).",
            )
            .named(
                "namespace",
                SyntaxShape::String,
                r"WMI namespace (default: root\cimv2).",
                Some('n'),
            )
            .named(
                "filter",
                SyntaxShape::String,
                "Optional WQL WHERE clause (e.g. 'DriveType = 3').",
                Some('f'),
            )
            .named(
                "properties",
                SyntaxShape::List(Box::new(SyntaxShape::String)),
                "Optional list of property names to select.",
                Some('p'),
            )
            .switch(
                "system",
                "Include WMI system properties (__CLASS, __PATH, etc.).",
                Some('s'),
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
        let class: String = call.req(0)?;
        let class_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let namespace: String = call
            .get_flag("namespace")?
            .unwrap_or_else(|| DEFAULT_NAMESPACE.into());
        let filter: Option<String> = call.get_flag("filter")?;
        let properties: Option<Vec<String>> = call.get_flag("properties")?;
        let include_system = call.has_flag("system")?;

        let select_cols = match properties {
            Some(props) if !props.is_empty() => props.join(", "),
            _ => "*".to_string(),
        };

        let wql = match filter {
            Some(cond) if !cond.trim().is_empty() => {
                format!("SELECT {select_cols} FROM {class} WHERE {cond}")
            }
            _ => format!("SELECT {select_cols} FROM {class}"),
        };

        let rows = exec_wql(
            namespace.clone(),
            wql,
            include_system,
            span,
            Some(engine.signals().clone()),
        )
        .map_err(|e| {
            win32_error(
                &e,
                format!("failed to query WMI class '{class}' in '{namespace}'"),
                class_span,
            )
        })?;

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
            ArgType::Positional(0) => complete_wmi_class(&call),
            ArgType::Flag(f) if f == "namespace" => static_suggestions(WMI_NAMESPACES),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// wmi classes
// ---------------------------------------------------------------------------

struct WmiClasses;

impl SimplePluginCommand for WmiClasses {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "wmi classes"
    }

    fn description(&self) -> &str {
        "List WMI classes in a namespace."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "filter",
                SyntaxShape::String,
                "Optional case-insensitive substring filter.",
            )
            .named(
                "namespace",
                SyntaxShape::String,
                r"WMI namespace (default: root\cimv2).",
                Some('n'),
            )
            .input_output_type(Type::Nothing, Type::List(Box::new(Type::String)))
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
        let filter: Option<String> = call.opt(0)?;
        let namespace: String = call
            .get_flag("namespace")?
            .unwrap_or_else(|| DEFAULT_NAMESPACE.into());

        let classes = list_classes(namespace.clone(), filter, Some(engine.signals().clone()))
            .map_err(|e| {
                win32_error(
                    &e,
                    format!("failed to enumerate WMI classes in '{namespace}'"),
                    span,
                )
            })?;

        let vals: Vec<Value> = classes
            .into_iter()
            .map(|c| Value::string(c, span))
            .collect();
        Ok(Value::list(vals, span))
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
            ArgType::Flag(f) if f == "namespace" => static_suggestions(WMI_NAMESPACES),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn wmi_get_operating_system() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("wmi get Win32_OperatingSystem -p [Caption BuildNumber LastBootUpTime]")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert_eq!(list.len(), 1);
        let rec = list[0].as_record().unwrap();
        assert!(rec.get("Caption").unwrap().as_str().is_ok());
        assert!(rec.get("LastBootUpTime").unwrap().as_date().is_ok());
    }

    #[test]
    fn wmi_query_logical_disk() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("wmi query 'SELECT DeviceID, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3'")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(!list.is_empty());
        let first = list[0].as_record().unwrap();
        assert!(first.get("Size").unwrap().as_int().is_ok());
    }

    #[test]
    fn wmi_classes_filter() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("wmi classes OperatingSystem")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(
            list.iter()
                .any(|v| v.as_str() == Ok("Win32_OperatingSystem"))
        );
    }

    #[test]
    fn wmi_decodes_embedded_objects() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval(r"wmi get MSFT_ScheduledTask -n root\Microsoft\Windows\TaskScheduler -p [TaskName Principal Actions]")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let list = val.as_list().unwrap();
        assert!(!list.is_empty());
        let first = list[0].as_record().unwrap();
        assert!(
            first.get("Principal").unwrap().as_record().is_ok(),
            "Principal should decode as a nested record"
        );
        let actions = first.get("Actions").unwrap().as_list().unwrap();
        if !actions.is_empty() {
            assert!(
                actions[0].as_record().is_ok(),
                "Actions elements should decode as nested records"
            );
        }
    }
}
