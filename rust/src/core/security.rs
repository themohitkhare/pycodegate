use super::{literal, rules::*, unparenthesized};
use crate::syntax::{children, field};
use crate::types::{Diagnostic, FileContext};
use tree_sitter::Node;

const SECRET_NAMES: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "token",
    "private_key",
    "access_key",
    "credentials",
];
const PLACEHOLDERS: &[&str] = &[
    "your-",
    "your_",
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "dummy",
    "xxxx",
    "<",
    "...",
    "insecure",
    "test",
    "fake",
    "sample",
];
const MIN_SECRET_LENGTH: usize = 7;

pub(super) fn call(ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
    let Some(function) = field(node, "function").map(unparenthesized) else {
        return;
    };
    if function.kind() == "identifier" {
        match ctx.text(function) {
            "eval" => NO_EVAL.emit(ctx, node, out),
            "exec" => NO_EXEC.emit(ctx, node, out),
            _ => {}
        }
        return;
    }
    if function.kind() != "attribute" {
        return;
    }
    let Some(owner) = field(function, "object")
        .map(unparenthesized)
        .filter(|owner| owner.kind() == "identifier")
    else {
        return;
    };
    let Some(method) = field(function, "attribute").map(|method| ctx.text(method)) else {
        return;
    };
    let rule = match (ctx.text(owner), method) {
        ("pickle", "load" | "loads") => NO_PICKLE_LOAD,
        ("yaml", "load") if keyword(ctx, node, "Loader").is_none() => NO_UNSAFE_YAML_LOAD,
        ("os", "system") => NO_OS_SYSTEM,
        ("subprocess", "run" | "Popen" | "call" | "check_call" | "check_output")
            if keyword(ctx, node, "shell").is_some_and(|value| value.kind() == "true") =>
        {
            NO_SUBPROCESS_SHELL
        }
        ("tempfile", "mktemp") => NO_TEMPFILE_RACE,
        ("hashlib", "md5" | "sha1")
            if !keyword(ctx, node, "usedforsecurity")
                .is_some_and(|value| value.kind() == "false") =>
        {
            NO_WEAK_HASH.emit_message(
                ctx,
                node,
                format!("hashlib.{method}() is cryptographically weak"),
                out,
            );
            return;
        }
        _ => return,
    };
    rule.emit(ctx, node, out);
}

fn keyword<'tree>(ctx: &FileContext, node: Node<'tree>, key: &str) -> Option<Node<'tree>> {
    children(field(node, "arguments")?)
        .into_iter()
        .find_map(|arg| {
            let name = field(arg, "name")?;
            (arg.kind() == "keyword_argument" && ctx.text(name) == key)
                .then(|| field(arg, "value").map(unparenthesized))
                .flatten()
        })
}

pub(super) fn secret(
    ctx: &FileContext,
    node: Node,
    targets: &[Node],
    value: Node,
    out: &mut Vec<Diagnostic>,
) {
    let mut candidates = targets
        .iter()
        .map(|&target| ctx.text(target))
        .filter(|name| {
            let lowered = name.to_lowercase();
            SECRET_NAMES.iter().any(|marker| lowered.contains(marker))
        })
        .peekable();
    if candidates.peek().is_none() {
        return;
    }
    let Some(value) = literal::string_value(ctx, value) else {
        return;
    };
    if value.chars().count() < MIN_SECRET_LENGTH || is_placeholder(&value) {
        return;
    }
    for name in candidates {
        NO_HARDCODED_SECRET.emit_message(
            ctx,
            node,
            format!("Hardcoded secret in '{name}' — use environment variables"),
            out,
        );
    }
}

fn is_placeholder(value: &str) -> bool {
    let lowered = value.to_lowercase();
    if PLACEHOLDERS.iter().any(|marker| lowered.contains(marker)) {
        return true;
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    let Some(second) = chars.find(|&ch| ch != first) else {
        return true;
    };
    chars.all(|ch| ch == first || ch == second)
}
