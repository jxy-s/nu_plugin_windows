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

use win32::{ProtoFilter, list_connections};

const PROTO_SUGGESTIONS: &[(&str, &str)] = &[
    ("all", "All TCP and UDP endpoints (default)"),
    ("tcp", "TCPv4 and TCPv6"),
    ("udp", "UDPv4 and UDPv6"),
    ("tcp4", "TCPv4 only"),
    ("tcp6", "TCPv6 only"),
    ("udp4", "UDPv4 only"),
    ("udp6", "UDPv6 only"),
];

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(NetConnections)]
}

struct NetConnections;

impl SimplePluginCommand for NetConnections {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "net connections"
    }

    fn description(&self) -> &str {
        "List active TCP/UDP network connections and listening sockets mapped to owning PID and process."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .named(
                "proto",
                SyntaxShape::String,
                "Protocol filter: all (default), tcp, udp, tcp4, tcp6, udp4, or udp6.",
                Some('p'),
            )
            .switch(
                "listening",
                "Show only listening TCP sockets and bound UDP ports.",
                Some('l'),
            )
            .named(
                "pid",
                SyntaxShape::Int,
                "Filter by owning process ID.",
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
        let proto = match call.get_flag_value("proto") {
            Some(val) => {
                let fspan = val.span();
                let s = val.coerce_into_string().map_err(|_| {
                    LabeledError::new("invalid --proto flag")
                        .with_label("expected all, tcp, udp, tcp4, tcp6, udp4, or udp6", fspan)
                })?;
                ProtoFilter::parse(&s)
                    .map_err(|msg| LabeledError::new(msg).with_label("invalid proto", fspan))?
            }
            None => ProtoFilter::All,
        };

        let listening_only = call.has_flag("listening")?;
        let pid_filter: Option<u32> = match call.get_flag::<i64>("pid")? {
            Some(n) if n >= 0 && n <= u32::MAX as i64 => Some(n as u32),
            Some(_) => {
                return Err(
                    LabeledError::new("--pid must be a non-negative 32-bit integer")
                        .with_label("invalid pid", span),
                );
            }
            None => None,
        };

        let conns = list_connections(proto)
            .map_err(|c| win32_code_error(c, "failed to enumerate network connections", span))?;

        let rows: Vec<Value> = conns
            .into_iter()
            .filter(|c| {
                if let Some(p) = pid_filter {
                    if c.pid != p {
                        return false;
                    }
                }
                if listening_only {
                    match c.state {
                        Some("listen") | None => true,
                        _ => false,
                    }
                } else {
                    true
                }
            })
            .map(|c| {
                let remote_addr_val = match c.remote_addr {
                    Some(a) => Value::string(a, span),
                    None => Value::nothing(span),
                };
                let remote_port_val = match c.remote_port {
                    Some(p) => Value::int(p as i64, span),
                    None => Value::nothing(span),
                };
                let state_val = match c.state {
                    Some(s) => Value::string(s, span),
                    None => Value::nothing(span),
                };
                Value::record(
                    record! {
                        "proto" => Value::string(c.proto, span),
                        "local_addr" => Value::string(c.local_addr, span),
                        "local_port" => Value::int(c.local_port as i64, span),
                        "remote_addr" => remote_addr_val,
                        "remote_port" => remote_port_val,
                        "state" => state_val,
                        "pid" => Value::int(c.pid as i64, span),
                        "process" => Value::string(c.process, span),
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
        _experimental: ExperimentalMarker,
    ) -> Option<Vec<DynamicSuggestion>> {
        match arg_type {
            ArgType::Flag(f) if f == "proto" => static_suggestions(PROTO_SUGGESTIONS),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn net_connections_returns_entries() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();
        let val = test
            .eval("net connections --listening")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert!(!val.as_list().unwrap().is_empty());
    }
}
