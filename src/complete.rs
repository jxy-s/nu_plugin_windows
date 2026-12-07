use nu_plugin::DynamicCompletionCall;
use nu_protocol::DynamicSuggestion;
use nu_protocol::ast::{Expr, Expression};

/// Scoped alias for Nushell's `ExperimentalMarker` required by `get_dynamic_completion`.
#[allow(deprecated)]
pub type CompletionMarker = nu_protocol::engine::ExperimentalMarker;

/// Extract a string literal/path/int from an AST expression, stripping Nushell's completion
/// placeholder character if `strip` is set and `pos` falls inside the expression span.
pub fn extract_expr_string(expr: &Expression, strip: bool, pos: usize) -> Option<String> {
    let mut text = match &expr.expr {
        Expr::String(s) | Expr::RawString(s) => s.clone(),
        Expr::Filepath(s, _) | Expr::GlobPattern(s, _) => s.clone(),
        Expr::Int(n) => n.to_string(),
        _ => return None,
    };

    if strip && pos >= expr.span.start && pos < expr.span.end {
        let rel = pos - expr.span.start;
        // Quoted strings have a 1-byte opening delimiter in the span.
        let inner_idx = if expr.span.end - expr.span.start > text.len() {
            rel.saturating_sub(1)
        } else {
            rel
        };
        if inner_idx < text.len() && text.is_char_boundary(inner_idx) {
            text.remove(inner_idx);
        } else {
            text.pop();
        }
    }

    Some(text)
}

/// Read the currently typed prefix for positional argument `idx`.
pub fn positional_prefix(call: &DynamicCompletionCall, idx: usize) -> String {
    call.call
        .positional_iter()
        .nth(idx)
        .and_then(|e| extract_expr_string(e, call.strip, call.pos))
        .unwrap_or_default()
}

/// Read a previously completed positional argument (not stripped).
pub fn positional_value(call: &DynamicCompletionCall, idx: usize) -> Option<String> {
    call.call
        .positional_iter()
        .nth(idx)
        .and_then(|e| extract_expr_string(e, false, 0))
}

/// Read the value of a named flag already present in the call (checks both long and short names).
pub fn flag_value(call: &DynamicCompletionCall, long: &str, short: Option<&str>) -> Option<String> {
    if let Some(expr) = call.call.get_flag_expr(long) {
        return extract_expr_string(expr, false, 0);
    }
    if let Some(s) = short
        && let Some(expr) = call.call.get_flag_expr(s) {
            return extract_expr_string(expr, false, 0);
        }
    None
}

/// Build static flag suggestions with descriptions.
pub fn static_suggestions(items: &[(&str, &str)]) -> Option<Vec<DynamicSuggestion>> {
    Some(
        items
            .iter()
            .map(|&(val, desc)| DynamicSuggestion {
                value: val.to_string(),
                description: Some(desc.to_string()),
                append_whitespace: true,
                ..Default::default()
            })
            .collect(),
    )
}

/// Wrap a completion value in quotes if it contains whitespace or Nushell metacharacters.
pub fn quote_if_needed(s: &str) -> String {
    let needs_quotes = s.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | ';' | '|' | '\'' | '"'
            )
    });
    if !needs_quotes {
        return s.to_string();
    }
    if !s.contains('\'') {
        format!("'{s}'")
    } else {
        format!("r#'{s}'#")
    }
}

/// Build a single `DynamicSuggestion`.
pub fn suggestion(
    value: String,
    description: Option<String>,
    append_whitespace: bool,
) -> DynamicSuggestion {
    DynamicSuggestion {
        value,
        description,
        append_whitespace,
        ..Default::default()
    }
}
