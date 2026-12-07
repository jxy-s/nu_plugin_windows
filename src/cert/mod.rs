mod win32;

use nu_plugin::{
    DynamicCompletionCall, EngineInterface, EvaluatedCall, PluginCommand, SimplePluginCommand,
};
use nu_protocol::engine::ArgType;
use nu_protocol::{Category, DynamicSuggestion, LabeledError, Signature, SyntaxShape, Type, Value};

use crate::WindowsPlugin;
use crate::complete::{flag_value, quote_if_needed, static_suggestions, suggestion};
use crate::win_util::win32_code_error;

use win32::{StoreLocation, list_certs, list_system_stores};

const CERT_LOCATIONS: &[(&str, &str)] = &[
    ("current_user", "Current user certificate stores (cu)"),
    ("local_machine", "Local machine certificate stores (lm)"),
];

fn complete_store_name(call: &DynamicCompletionCall) -> Option<Vec<DynamicSuggestion>> {
    let loc = flag_value(call, "location", Some("l"))
        .and_then(|s| StoreLocation::parse(&s).ok())
        .unwrap_or(StoreLocation::CurrentUser);
    let stores = list_system_stores(loc).ok()?;
    Some(
        stores
            .into_iter()
            .map(|s| suggestion(quote_if_needed(&s), None, true))
            .collect(),
    )
}

pub fn commands() -> Vec<Box<dyn PluginCommand<Plugin = WindowsPlugin>>> {
    vec![Box::new(CertLs), Box::new(CertGet), Box::new(CertStores)]
}

fn parse_location(call: &EvaluatedCall) -> Result<StoreLocation, LabeledError> {
    match call.get_flag_value("location") {
        Some(val) => {
            let span = val.span();
            let s = val.coerce_into_string().map_err(|_| {
                LabeledError::new("invalid --location flag")
                    .with_label("expected 'current_user' or 'local_machine'", span)
            })?;
            StoreLocation::parse(&s)
                .map_err(|msg| LabeledError::new(msg).with_label("invalid location", span))
        }
        None => Ok(StoreLocation::CurrentUser),
    }
}

// ---------------------------------------------------------------------------
// cert ls
// ---------------------------------------------------------------------------

struct CertLs;

impl SimplePluginCommand for CertLs {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "cert ls"
    }

    fn description(&self) -> &str {
        "List certificates in a Windows certificate store (e.g. My, Root, CA, TrustedPublisher)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .optional("store", SyntaxShape::String, "Store name (default: 'My').")
            .named(
                "location",
                SyntaxShape::String,
                "Store location: 'current_user'/'cu' (default) or 'local_machine'/'lm'.",
                Some('l'),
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
        let store: String = call.opt(0)?.unwrap_or_else(|| "My".into());
        let location = parse_location(call)?;

        let certs = list_certs(&store, location, false).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open certificate store '{store}'"),
                span,
            )
        })?;

        let rows: Vec<Value> = certs.iter().map(|c| c.summary_to_value(span)).collect();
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
            ArgType::Positional(0) => complete_store_name(&call),
            ArgType::Flag(f) if f == "location" => static_suggestions(CERT_LOCATIONS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// cert get
// ---------------------------------------------------------------------------

struct CertGet;

impl SimplePluginCommand for CertGet {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "cert get"
    }

    fn description(&self) -> &str {
        "Show detailed metadata for a certificate by SHA-1 thumbprint (exact or prefix)."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .required(
                "thumbprint",
                SyntaxShape::String,
                "Certificate SHA-1 thumbprint (or prefix).",
            )
            .named(
                "store",
                SyntaxShape::String,
                "Store name (default: 'My').",
                Some('s'),
            )
            .named(
                "location",
                SyntaxShape::String,
                "Store location: 'current_user'/'cu' (default) or 'local_machine'/'lm'.",
                Some('l'),
            )
            .switch(
                "der",
                "Include the raw DER-encoded certificate bytes.",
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
        let raw_tp: String = call.req(0)?;
        let tp_span = call.nth(0).map(|v| v.span()).unwrap_or(span);
        let store: String = call.get_flag("store")?.unwrap_or_else(|| "My".into());
        let location = parse_location(call)?;
        let include_der = call.has_flag("der")?;

        let needle: String = raw_tp
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if needle.is_empty() {
            return Err(LabeledError::new("thumbprint must contain hex digits")
                .with_label("invalid thumbprint", tp_span));
        }

        let certs = list_certs(&store, location, include_der).map_err(|code| {
            win32_code_error(
                code,
                format!("failed to open certificate store '{store}'"),
                span,
            )
        })?;

        let matches: Vec<_> = certs
            .into_iter()
            .filter(|c| c.thumbprint.starts_with(&needle))
            .collect();

        match matches.len() {
            0 => Err(LabeledError::new(format!(
                "no certificate matching thumbprint '{raw_tp}' in store '{store}'"
            ))
            .with_label("certificate not found", tp_span)),
            1 => Ok(matches[0].detail_to_value(span)),
            n => Err(LabeledError::new(format!(
                "ambiguous thumbprint prefix '{raw_tp}' matched {n} certificates"
            ))
            .with_label("provide a longer thumbprint prefix", tp_span)),
        }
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
            ArgType::Flag(f) if f == "store" => complete_store_name(&call),
            ArgType::Flag(f) if f == "location" => static_suggestions(CERT_LOCATIONS),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// cert stores
// ---------------------------------------------------------------------------

struct CertStores;

impl SimplePluginCommand for CertStores {
    type Plugin = WindowsPlugin;

    fn name(&self) -> &str {
        "cert stores"
    }

    fn description(&self) -> &str {
        "List available Windows system certificate stores."
    }

    fn signature(&self) -> Signature {
        Signature::build(SimplePluginCommand::name(self))
            .named(
                "location",
                SyntaxShape::String,
                "Store location: 'current_user'/'cu' (default) or 'local_machine'/'lm'.",
                Some('l'),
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
        let location = parse_location(call)?;
        let stores = list_system_stores(location).map_err(|code| {
            win32_code_error(code, "failed to enumerate certificate stores", span)
        })?;
        let vals = stores.into_iter().map(|s| Value::string(s, span)).collect();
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
            ArgType::Flag(f) if f == "location" => static_suggestions(CERT_LOCATIONS),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use nu_plugin_test_support::PluginTest;

    use crate::WindowsPlugin;

    #[test]
    fn cert_stores_and_root_ls() {
        let mut test = PluginTest::new("windows", WindowsPlugin.into()).unwrap();

        let stores = test
            .eval("cert stores -l lm")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let store_list = stores.as_list().unwrap();
        assert!(store_list.iter().any(|v| v.as_str() == Ok("Root")));

        let certs = test
            .eval("cert ls Root -l lm")
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let cert_list = certs.as_list().unwrap();
        assert!(!cert_list.is_empty());

        let first_tp = cert_list[0]
            .as_record()
            .unwrap()
            .get("thumbprint")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        let detail = test
            .eval(&format!("cert get {first_tp} -s Root -l lm --der"))
            .unwrap()
            .into_value(nu_protocol::Span::test_data())
            .unwrap();
        let drec = detail.as_record().unwrap();
        assert_eq!(drec.get("thumbprint").unwrap().as_str().unwrap(), first_tp);
        assert!(drec.get("der").unwrap().as_binary().is_ok());
    }
}
