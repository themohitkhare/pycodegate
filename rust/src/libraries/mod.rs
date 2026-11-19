mod catalog;
mod celery;
mod data;
mod logging;
mod pydantic;
mod pytest;
mod sqlalchemy;
mod web;

use std::collections::HashSet;
use tree_sitter::Node;

use crate::syntax::{children, field, walk};
use crate::types::{Diagnostic, FileContext};
use catalog::Rule::*;

type Nodes<'tree> = &'tree [Node<'tree>];
type LibraryCheck = fn(&FileContext, Nodes<'_>, &mut Vec<Diagnostic>);

pub fn check(
    ctx: &FileContext,
    root: Node<'_>,
    imports: &HashSet<String>,
    out: &mut Vec<Diagnostic>,
) {
    let checks: &[(&str, LibraryCheck)] = &[
        ("django", web::django),
        ("flask", web::flask),
        ("fastapi", web::fastapi),
        ("pydantic", pydantic::check),
        ("sqlalchemy", sqlalchemy::check),
        ("celery", celery::check),
        ("requests", web::requests),
        ("logging", logging::check),
        ("pandas", data::pandas),
        ("numpy", data::numpy),
        ("pytest", pytest::check),
    ];
    let mut nodes = None;
    for (module, check) in checks {
        if imports.contains(*module) {
            check(ctx, nodes.get_or_insert_with(|| walk(root)), out);
        }
    }
}

fn items(node: Node<'_>) -> Vec<Node<'_>> {
    children(node)
        .into_iter()
        .filter(|n| !n.is_extra())
        .collect()
}

fn expr(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "parenthesized_expression" | "type") {
        let Some(inner) = items(node).into_iter().next() else {
            break;
        };
        node = inner;
    }
    node
}

fn member<'t>(node: Node<'t>, key: &str) -> Option<Node<'t>> {
    field(node, key).map(expr)
}

fn name<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    let node = expr(node);
    if node.kind() == "identifier" {
        ctx.text(node)
    } else {
        ""
    }
}

fn attr<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    member(node, "attribute").map_or("", |n| ctx.text(n))
}

fn func(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "call")
        .then(|| member(node, "function"))
        .flatten()
}

fn method<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    func(node).map_or("", |n| attr(ctx, n))
}

fn receiver(node: Node<'_>) -> Option<Node<'_>> {
    member(func(node)?, "object")
}

fn receiver_name<'s>(ctx: &FileContext<'s>, call: Node<'_>) -> &'s str {
    receiver(call).map_or("", |r| name(ctx, r))
}

fn bare_call<'s>(ctx: &FileContext<'s>, call: Node<'_>) -> &'s str {
    func(call).map_or("", |n| name(ctx, n))
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = field(call, "arguments") else {
        return vec![];
    };
    if args.kind() == "generator_expression" {
        return vec![args];
    }
    items(args).into_iter().map(expr).collect()
}

fn positional(call: Node<'_>) -> Vec<Node<'_>> {
    arguments(call)
        .into_iter()
        .filter(|n| !matches!(n.kind(), "keyword_argument" | "dictionary_splat"))
        .collect()
}

fn keyword<'t>(ctx: &FileContext, call: Node<'t>, key: &str) -> Option<Node<'t>> {
    arguments(call).into_iter().find_map(|arg| {
        (arg.kind() == "keyword_argument" && ctx.text(field(arg, "name")?) == key)
            .then(|| member(arg, "value"))
            .flatten()
    })
}

fn assignment(node: Node<'_>) -> Option<(Vec<Node<'_>>, Node<'_>)> {
    if node.kind() != "assignment"
        || node
            .parent()
            .is_some_and(|parent| parent.kind() == "assignment")
    {
        return None;
    }
    let mut current = node;
    let mut targets = Vec::new();
    loop {
        if field(current, "type").is_some() {
            return None;
        }
        targets.push(member(current, "left")?);
        let value = member(current, "right")?;
        if value.kind() != "assignment" {
            return Some((targets, value));
        }
        current = value;
    }
}

fn bound_names<'s>(
    ctx: &FileContext<'s>,
    nodes: Nodes<'_>,
    matches: impl Fn(Node<'_>) -> bool,
) -> HashSet<&'s str> {
    let mut names = HashSet::new();
    for &node in nodes {
        if let Some((targets, value)) = assignment(node)
            && matches(value)
        {
            names.extend(
                targets
                    .into_iter()
                    .map(|target| name(ctx, target))
                    .filter(|name| !name.is_empty()),
            );
        }
    }
    names
}

fn decorators(node: Node<'_>) -> Vec<Node<'_>> {
    let Some(parent) = node.parent().filter(|p| p.kind() == "decorated_definition") else {
        return vec![];
    };
    items(parent)
        .into_iter()
        .filter(|n| n.kind() == "decorator")
        .filter_map(|n| items(n).into_iter().next())
        .map(expr)
        .collect()
}

fn definition_name<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    field(node, "name").map_or("", |n| ctx.text(n))
}

fn is_async(node: Node<'_>) -> bool {
    node.child(0).is_some_and(|token| token.kind() == "async")
}

fn string_prefix<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    if node.kind() != "string" {
        return "";
    }
    node.named_child(0)
        .map(|start| ctx.text(start).trim_end_matches(['\'', '"']))
        .unwrap_or("")
}

fn is_fstring(ctx: &FileContext, node: Node<'_>) -> bool {
    if node.kind() == "concatenated_string" {
        return items(node).into_iter().any(|s| is_fstring(ctx, s));
    }
    string_prefix(ctx, node)
        .bytes()
        .any(|b| b.eq_ignore_ascii_case(&b'f'))
}

fn literal_string(ctx: &FileContext, node: Node<'_>) -> bool {
    if node.kind() == "concatenated_string" {
        return items(node).into_iter().all(|s| literal_string(ctx, s));
    }
    node.kind() == "string"
        && string_prefix(ctx, node)
            .bytes()
            .all(|b| matches!(b.to_ascii_lowercase(), b'r' | b'u'))
}

fn has_interpolation(node: Node<'_>) -> bool {
    if node.kind() == "concatenated_string" {
        return items(node).into_iter().any(has_interpolation);
    }
    items(node)
        .into_iter()
        .any(|child| child.kind() == "interpolation")
}

fn has_operator(node: Node<'_>, ops: &[&str]) -> bool {
    let mut cursor = node.walk();

    node.children(&mut cursor)
        .any(|token| ops.contains(&token.kind()))
}

#[cfg(test)]
mod tests;
