mod win32;

use std::path::Path;

use nu_plugin::{EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand};
use nu_protocol::{Category, LabeledError, Signature, Span, SyntaxShape, Type, Value, record};

use crate::WindowsPlugin;

use win32::{
    DecodedError, decode_auto, decode_hresult, decode_ntstatus, decode_win32, load_custom_module,
    parse_code_str,
};

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(WinErr)]
}

#[derive(Debug, Clone, Copy)]
enum Mode {
    Auto,
    Win32,
    HResult,
    NtStatus,
    All,
}

fn value_to_u32(val: &Value) -> Result<u32, LabeledError> {
    let span = val.span();
    match val {
        Value::Int { val: n, .. } => {
            if *n >= 0 && *n <= u32::MAX as i64 {
                Ok(*n as u32)
            } else if *n >= i32::MIN as i64 && *n < 0 {
                Ok((*n as i32) as u32)
            } else {
                Err(
                    LabeledError::new(format!("error code {n} does not fit in a 32-bit integer"))
                        .with_label("out of 32-bit range", span),
                )
            }
        }
        Value::String { val: s, .. } => parse_code_str(s)
            .map_err(|msg| LabeledError::new(msg).with_label("invalid error code", span)),
        other => Err(LabeledError::new(format!(
            "expected int or string error code, got {}",
            other.get_type()
        ))
        .with_label("invalid error code type", span)),
    }
}

fn decoded_to_value(d: DecodedError, span: Span) -> Value {
    let facility_val = match d.facility {
        Some(f) => Value::int(f as i64, span),
        None => Value::nothing(span),
    };
    let facility_name_val = match d.facility_name {
        Some(name) => Value::string(name, span),
        None => Value::nothing(span),
    };
    let win32_equiv_val = match d.win32_equiv {
        Some(w) => Value::int(w as i64, span),
        None => Value::nothing(span),
    };
    let source_val = match d.source {
        Some(s) => Value::string(s, span),
        None => Value::nothing(span),
    };
    let message_val = match d.message {
        Some(m) => Value::string(m, span),
        None => Value::nothing(span),
    };

    Value::record(
        record! {
            "hex" => Value::string(format!("{:#010X}", d.raw), span),
            "dec" => Value::int(d.raw as i64, span),
            "signed" => Value::int((d.raw as i32) as i64, span),
            "kind" => Value::string(d.kind.as_str(), span),
            "severity" => Value::string(d.severity, span),
            "facility" => facility_val,
            "facility_name" => facility_name_val,
            "code" => Value::int(d.code as i64, span),
            "win32_equiv" => win32_equiv_val,
            "source" => source_val,
            "message" => message_val,
        },
        span,
    )
}

fn decode_one(raw: u32, mode: Mode, custom_module: Option<&str>, span: Span) -> Value {
    match mode {
        Mode::Auto => decoded_to_value(decode_auto(raw, custom_module), span),
        Mode::Win32 => decoded_to_value(decode_win32(raw, custom_module), span),
        Mode::HResult => decoded_to_value(decode_hresult(raw, custom_module), span),
        Mode::NtStatus => decoded_to_value(decode_ntstatus(raw, custom_module), span),
        Mode::All => {
            let rows = vec![
                decoded_to_value(decode_win32(raw, custom_module), span),
                decoded_to_value(decode_hresult(raw, custom_module), span),
                decoded_to_value(decode_ntstatus(raw, custom_module), span),
            ];
            Value::list(rows, span)
        }
    }
}

struct WinErr;

impl SimplePluginCommand for WinErr {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "winerr"
    }

    fn description(&self) -> &str {
        "Decode Windows error codes (Win32, HRESULT, NTSTATUS) with FormatMessageW."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional(
                "code",
                SyntaxShape::OneOf(vec![SyntaxShape::Int, SyntaxShape::String]),
                "Error code as int or string (e.g. 5, 0xC0000022, -2147024891, '80070005').",
            )
            .switch("win32", "Interpret as a Win32 error code.", Some('w'))
            .switch("hresult", "Interpret as an HRESULT.", Some('r'))
            .switch("ntstatus", "Interpret as an NTSTATUS.", Some('n'))
            .switch(
                "all",
                "Decode under all interpretations (win32, hresult, ntstatus).",
                Some('a'),
            )
            .named(
                "module",
                SyntaxShape::String,
                "Look up message in a specific DLL (e.g. ntdll.dll, winhttp.dll, netmsg.dll).",
                Some('m'),
            )
            .input_output_types(vec![
                (Type::Nothing, Type::Any),
                (Type::Int, Type::Any),
                (Type::String, Type::Any),
                (Type::List(Box::new(Type::Any)), Type::table()),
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
        let is_win32 = call.has_flag("win32")?;
        let is_hresult = call.has_flag("hresult")?;
        let is_ntstatus = call.has_flag("ntstatus")?;
        let is_all = call.has_flag("all")?;

        let selected = [is_win32, is_hresult, is_ntstatus, is_all]
            .into_iter()
            .filter(|&b| b)
            .count();
        if selected > 1 {
            return Err(LabeledError::new(
                "flags --win32, --hresult, --ntstatus, and --all are mutually exclusive",
            )
            .with_label("specify at most one error type flag", span));
        }

        let mode = if is_win32 {
            Mode::Win32
        } else if is_hresult {
            Mode::HResult
        } else if is_ntstatus {
            Mode::NtStatus
        } else if is_all {
            Mode::All
        } else {
            Mode::Auto
        };

        let custom_module: Option<String> = match call.get_flag::<String>("module")? {
            Some(raw_mod) => {
                let p = Path::new(&raw_mod);
                let resolved =
                    if !p.is_absolute() && (raw_mod.contains('\\') || raw_mod.contains('/')) {
                        match engine.get_current_dir() {
                            Ok(cwd) => Path::new(&cwd).join(p).to_string_lossy().into_owned(),
                            Err(_) => raw_mod,
                        }
                    } else {
                        raw_mod
                    };
                load_custom_module(&resolved).map_err(|msg| {
                    LabeledError::new(msg).with_label("could not load --module DLL", span)
                })?;
                Some(resolved)
            }
            None => None,
        };
        let module_ref = custom_module.as_deref();

        let target = match call.nth(0) {
            Some(arg) => arg,
            None if !input.is_nothing() => input.clone(),
            None => {
                return Err(LabeledError::new("missing error code")
                    .with_label("pass a code argument or pipe one in", span));
            }
        };

        if let Value::List { vals, .. } = &target {
            let mut rows = Vec::new();
            for item in vals {
                let raw = value_to_u32(item)?;
                match mode {
                    Mode::All => {
                        rows.push(decoded_to_value(decode_win32(raw, module_ref), span));
                        rows.push(decoded_to_value(decode_hresult(raw, module_ref), span));
                        rows.push(decoded_to_value(decode_ntstatus(raw, module_ref), span));
                    }
                    _ => rows.push(decode_one(raw, mode, module_ref, span)),
                }
            }
            return Ok(Value::list(rows, span));
        }

        let raw = value_to_u32(&target)?;
        Ok(decode_one(raw, mode, module_ref, span))
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn winerr_auto_win32_ntstatus_hresult() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let r5 = test
            .eval("winerr 5")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec5 = r5.as_record().unwrap();
        assert_eq!(rec5.get("kind").unwrap().as_str().unwrap(), "win32");
        assert!(rec5.get("message").unwrap().as_str().is_ok());

        let rnt = test
            .eval("winerr 0xC0000022")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec_nt = rnt.as_record().unwrap();
        assert_eq!(rec_nt.get("kind").unwrap().as_str().unwrap(), "ntstatus");
        assert_eq!(rec_nt.get("win32_equiv").unwrap().as_int().unwrap(), 5);

        let rhr = test
            .eval("winerr -2147024891")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let rec_hr = rhr.as_record().unwrap();
        assert_eq!(rec_hr.get("kind").unwrap().as_str().unwrap(), "hresult");
        assert_eq!(rec_hr.get("win32_equiv").unwrap().as_int().unwrap(), 5);
    }

    #[test]
    fn winerr_all_and_pipeline() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let all = test
            .eval("winerr --all 0x80000005")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert_eq!(all.as_list().unwrap().len(), 3);

        let piped = test
            .eval("[5 0xC0000022 0x80070005] | winerr")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        assert_eq!(piped.as_list().unwrap().len(), 3);
    }
}
