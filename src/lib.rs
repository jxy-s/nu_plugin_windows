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
#[cfg(feature = "pe")]
mod pe;
#[cfg(feature = "proc")]
mod proc;
#[cfg(feature = "reg")]
mod reg;
#[cfg(feature = "svc")]
mod svc;
#[cfg(feature = "winerr")]
mod winerr;
#[cfg(feature = "wmi")]
mod wmi;
pub mod win_util;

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
        cmds.extend(acl::commands());
        #[cfg(feature = "cert")]
        cmds.extend(cert::commands());
        #[cfg(feature = "clip")]
        cmds.extend(clip::commands());
        #[cfg(feature = "etw")]
        cmds.extend(etw::commands());
        #[cfg(feature = "evtx")]
        cmds.extend(evtx::commands());
        #[cfg(feature = "pe")]
        cmds.extend(pe::commands());
        #[cfg(feature = "proc")]
        cmds.extend(proc::commands());
        #[cfg(feature = "reg")]
        cmds.extend(reg::commands());
        #[cfg(feature = "svc")]
        cmds.extend(svc::commands());
        #[cfg(feature = "winerr")]
        cmds.extend(winerr::commands());
        #[cfg(feature = "wmi")]
        cmds.extend(wmi::commands());
        cmds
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

        Ok(Value::record(
            record! {
                "version" => Value::string(plugin.version(), span),
                "commands" => Value::list(commands, span),
            },
            span,
        ))
    }
}
