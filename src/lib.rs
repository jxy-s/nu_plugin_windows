// Nushell's `get_dynamic_completion` uses `ExperimentalMarker`, which is marked deprecated.
#![allow(deprecated)]

#[cfg(feature = "acl")]
mod acl;
#[cfg(feature = "cert")]
mod cert;
#[cfg(feature = "clip")]
mod clip;
pub mod complete;
#[cfg(feature = "etw")]
mod etw;
#[cfg(feature = "evtx")]
mod evtx;
#[cfg(feature = "net")]
mod net;
#[cfg(feature = "pe")]
mod pe;
#[cfg(feature = "pipe")]
mod pipe;
#[cfg(feature = "proc")]
mod proc;
#[cfg(feature = "reg")]
mod reg;
#[cfg(feature = "svc")]
mod svc;
pub mod win_util;
#[cfg(feature = "winerr")]
mod winerr;
#[cfg(feature = "winobj")]
mod winobj;
#[cfg(feature = "wmi")]
mod wmi;

use nu_plugin::{EngineInterface, EvaluatedCall, Plugin, PluginCommand, SimplePluginCommand};
use nu_protocol::{Category, LabeledError, Signature, Type, Value, record};

pub struct WindowsPlugin;

impl Plugin for WindowsPlugin {
    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").into()
    }

    fn commands(&self) -> Vec<Box<dyn PluginCommand<Plugin = Self>>> {
        #[allow(unused_mut)]
        let mut cmds: Vec<Box<dyn PluginCommand<Plugin = Self>>> = vec![Box::new(WinInfo)];
        #[cfg(feature = "acl")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "acl",
                "Inspect Windows security descriptors, SDDL, and NTFS Alternate Data Streams.",
            )));
            cmds.extend(acl::commands());
        }
        #[cfg(feature = "cert")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "cert",
                "Inspect Windows certificate stores.",
            )));
            cmds.extend(cert::commands());
        }
        #[cfg(feature = "clip")]
        cmds.extend(clip::commands());
        #[cfg(feature = "etw")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "etw",
                "Enumerate ETW providers/sessions and stream live ETW events.",
            )));
            cmds.extend(etw::commands());
        }
        #[cfg(feature = "evtx")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "evtx",
                "Query and tail Windows Event Logs and .evtx files.",
            )));
            cmds.extend(evtx::commands());
        }
        #[cfg(feature = "net")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "net",
                "Inspect active Windows TCP/UDP sockets and owning processes.",
            )));
            cmds.extend(net::commands());
        }
        #[cfg(feature = "pe")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "pe",
                "Inspect PE32/PE32+ binaries and verify Authenticode signatures.",
            )));
            cmds.extend(pe::commands());
        }
        #[cfg(feature = "pipe")]
        cmds.extend(pipe::commands());
        #[cfg(feature = "proc")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "proc",
                "Inspect Windows processes, access tokens, loaded modules, and kernel handles.",
            )));
            cmds.extend(proc::commands());
        }
        #[cfg(feature = "reg")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "reg",
                "Read, write, search, and browse the Windows Registry.",
            )));
            cmds.extend(reg::commands());
        }
        #[cfg(feature = "svc")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "svc",
                "Inspect and control Windows services and drivers.",
            )));
            cmds.extend(svc::commands());
        }
        #[cfg(feature = "winerr")]
        cmds.extend(winerr::commands());
        #[cfg(feature = "winobj")]
        cmds.extend(winobj::commands());
        #[cfg(feature = "wmi")]
        {
            cmds.push(Box::new(NamespaceCommand::new(
                "wmi",
                "Query WMI/CIM classes and namespaces.",
            )));
            cmds.extend(wmi::commands());
        }
        cmds
    }
}

/// Top-level parent command for a subsystem namespace; displays Nushell help listing its subcommands.
#[allow(dead_code)]
struct NamespaceCommand {
    name: &'static str,
    description: &'static str,
}

#[allow(dead_code)]
impl NamespaceCommand {
    const fn new(name: &'static str, description: &'static str) -> Self {
        Self { name, description }
    }
}

impl SimplePluginCommand for NamespaceCommand {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        self.name
    }

    fn description(&self) -> &str {
        self.description
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .input_output_type(Type::Nothing, Type::String)
            .category(Category::System)
    }

    fn run(
        &self,
        _plugin: &WindowsPlugin,
        engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: &Value,
    ) -> Result<Value, LabeledError> {
        let help = engine.get_help().map_err(|e| {
            LabeledError::new(format!("failed to get help: {e}"))
                .with_label("help lookup failed", call.head)
        })?;
        Ok(Value::string(help, call.head))
    }
}

struct WinInfo;

impl SimplePluginCommand for WinInfo {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "win"
    }

    fn description(&self) -> &str {
        "Show nu_plugin_windows status and available subsystems."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .input_output_type(Type::Nothing, Type::record())
            .category(Category::System)
    }

    fn run(
        &self,
        plugin: &WindowsPlugin,
        _engine: &EngineInterface,
        call: &EvaluatedCall,
        _input: &Value,
    ) -> Result<Value, LabeledError> {
        let span = call.head;
        let commands: Vec<Value> = plugin
            .commands()
            .into_iter()
            .map(|c| Value::string(c.name(), span))
            .collect();

        let feature_names: &[&str] = &[
            #[cfg(feature = "acl")]
            "acl",
            #[cfg(feature = "cert")]
            "cert",
            #[cfg(feature = "clip")]
            "clip",
            #[cfg(feature = "etw")]
            "etw",
            #[cfg(feature = "evtx")]
            "evtx",
            #[cfg(feature = "net")]
            "net",
            #[cfg(feature = "pe")]
            "pe",
            #[cfg(feature = "pipe")]
            "pipe",
            #[cfg(feature = "proc")]
            "proc",
            #[cfg(feature = "reg")]
            "reg",
            #[cfg(feature = "svc")]
            "svc",
            #[cfg(feature = "winerr")]
            "winerr",
            #[cfg(feature = "winobj")]
            "winobj",
            #[cfg(feature = "wmi")]
            "wmi",
        ];
        let enabled_features: Vec<Value> = feature_names
            .iter()
            .map(|&f| Value::string(f, span))
            .collect();

        Ok(Value::record(
            record! {
                "version" => Value::string(plugin.version(), span),
                "features" => Value::list(enabled_features, span),
                "commands" => Value::list(commands, span),
            },
            span,
        ))
    }
}
