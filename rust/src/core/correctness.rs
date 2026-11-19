use super::{ancestors, is_async, rules::*, unparenthesized};
use crate::syntax::{children, field};
use crate::types::{Diagnostic, FileContext};
use tree_sitter::Node;

pub(super) fn mutable_default(ctx: &FileContext, function: Node, out: &mut Vec<Diagnostic>) {
    let Some(parameters) = field(function, "parameters") else {
        return;
    };
    if children(parameters)
        .into_iter()
        .filter_map(|parameter| field(parameter, "value"))
        .map(unparenthesized)
        .any(|default| matches!(default.kind(), "list" | "dictionary" | "set"))
    {
        NO_MUTABLE_DEFAULT.emit(ctx, function, out);
    }
}

pub(super) fn init_return(ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
    if !children(node)
        .into_iter()
        .any(|child| child.kind() != "comment")
    {
        return;
    }
    let Some(owner) = ancestors(node).find(|parent| {
        matches!(
            parent.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
    }) else {
        return;
    };
    if owner.kind() == "function_definition"
        && !is_async(owner)
        && field(owner, "name").is_some_and(|name| ctx.text(name) == "__init__")
    {
        NO_RETURN_IN_INIT.emit(ctx, node, out);
    }
}
