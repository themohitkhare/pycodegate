use super::*;
use crate::core::literal::{string_value, unescape};
use regex::Regex;
use std::sync::LazyLock;

static SQL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\s").unwrap());

const ROUTES: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

pub(super) fn requests(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &call in nodes {
        if receiver_name(ctx, call) != "requests" {
            continue;
        }
        let method = method(ctx, call);
        if !ROUTES.contains(&method) && method != "request" {
            continue;
        }
        if keyword(ctx, call, "timeout").is_none() {
            HttpMissingTimeout.emit(ctx, call, out);
        }
        if keyword(ctx, call, "verify").is_some_and(|n| n.kind() == "false") {
            HttpVerifyDisabled.emit(ctx, call, out);
        }
    }
}

pub(super) fn django(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &node in nodes {
        match node.kind() {
            "assignment" if ctx.filename.contains("settings") => {
                if let Some((targets, value)) = assignment(node) {
                    for target in targets {
                        match name(ctx, target) {
                            "DEBUG" if value.kind() == "true" => NoDebugTrue.emit(ctx, node, out),
                            "SECRET_KEY" if literal_string(ctx, value) => {
                                NoSecretKeyInSource.emit(ctx, node, out)
                            }
                            _ => (),
                        }
                    }
                }
            }
            "call" if method(ctx, node) == "execute" => {
                if let Some(arg) = positional(node).first().copied()
                    && arg.kind() == "binary_operator"
                    && has_operator(arg, &["+"])
                    && walk(arg).into_iter().any(|n| {
                        matches!(n.kind(), "string" | "concatenated_string")
                            && sql_literal_segment(ctx, n)
                    })
                {
                    NoRawSqlInjection.emit(ctx, node, out);
                }
            }
            "for_statement" if !is_async(node) && n_plus_one(ctx, node) => {
                NoNPlusOneQuery.emit(ctx, node, out)
            }
            _ => (),
        }
    }
}

fn n_plus_one(ctx: &FileContext, node: Node<'_>) -> bool {
    let Some(mut query) = member(node, "right") else {
        return false;
    };
    if !matches!(
        method(ctx, query),
        "all" | "filter" | "exclude" | "values" | "values_list"
    ) {
        return false;
    }
    while let Some(target) = receiver(query) {
        if matches!(method(ctx, query), "prefetch_related" | "select_related") {
            return false;
        }
        query = target;
    }
    let Some(target) = member(node, "left").filter(|n| n.kind() == "identifier") else {
        return false;
    };
    walk(node).into_iter().any(|n| {
        n.kind() == "attribute"
            && member(n, "object")
                .and_then(|inner| member(inner, "object"))
                .is_some_and(|root| name(ctx, root) == ctx.text(target))
    })
}

pub(super) fn flask(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &node in nodes {
        match node.kind() {
            "assignment" => {
                if let Some((targets, value)) = assignment(node)
                    && literal_string(ctx, value)
                {
                    for _ in targets
                        .into_iter()
                        .filter(|n| attr(ctx, *n) == "secret_key")
                    {
                        NoFlaskSecretInSource.emit(ctx, node, out);
                    }
                }
            }
            "call"
                if method(ctx, node) == "run"
                    && keyword(ctx, node, "debug").is_some_and(|v| v.kind() == "true") =>
            {
                NoFlaskDebugMode.emit(ctx, node, out)
            }
            "string" | "concatenated_string"
                if !node
                    .parent()
                    .is_some_and(|p| p.kind() == "concatenated_string")
                    && is_fstring(ctx, node)
                    && has_interpolation(node)
                    && sql_literal_segment(ctx, node) =>
            {
                NoSqlStringFormat.emit(ctx, node, out);
            }
            _ => (),
        }
    }
}

fn sql_literal_segment(ctx: &FileContext, node: Node<'_>) -> bool {
    if literal_string(ctx, node) {
        return string_value(ctx, node).is_some_and(|s| SQL.is_match(&s));
    }
    if !is_fstring(ctx, node) {
        return false;
    }
    let strings = if node.kind() == "concatenated_string" {
        items(node)
    } else {
        vec![node]
    };
    let mut segment = String::new();
    for string in strings {
        let raw = string_prefix(ctx, string)
            .bytes()
            .any(|c| c.eq_ignore_ascii_case(&b'r'));
        for part in items(string) {
            match part.kind() {
                "string_content" => {
                    let content = ctx.text(part);
                    if !raw && content.contains('\\') {
                        segment.push_str(&unescape(content));
                    } else {
                        segment.push_str(content);
                    }
                }
                "interpolation" => {
                    if SQL.is_match(&segment) {
                        return true;
                    }
                    segment.clear();
                }
                _ => (),
            }
        }
    }
    SQL.is_match(&segment)
}

pub(super) fn fastapi(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    let names = bound_names(ctx, nodes, |call| {
        matches!(method(ctx, call), "FastAPI" | "APIRouter")
            || matches!(bare_call(ctx, call), "FastAPI" | "APIRouter")
    });
    for &node in nodes.iter().filter(|n| n.kind() == "function_definition") {
        let decorator = decorators(node).into_iter().find(|dec| {
            let receiver = receiver_name(ctx, *dec);
            ROUTES.contains(&method(ctx, *dec))
                && (names.contains(receiver) || {
                    let lower = receiver.to_lowercase();
                    lower.contains("app") || lower.contains("router")
                })
        });
        let Some(decorator) = decorator else { continue };
        let name = definition_name(ctx, node);
        if !is_async(node) {
            PreferAsyncEndpoint(name).emit(ctx, node, out);
        }
        if keyword(ctx, decorator, "response_model").is_none()
            && member(node, "return_type").is_none_or(|n| n.kind() == "none")
        {
            MissingResponseModel(name).emit(ctx, node, out);
        }
    }
}
