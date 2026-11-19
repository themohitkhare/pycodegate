use super::{ancestors, is_async, rules::*, unparenthesized};
use crate::syntax::{children, field};
use crate::types::{Diagnostic, FileContext};
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Default)]
pub(super) struct Concatenations<'tree, 'source> {
    strings: HashSet<(usize, &'source str)>,
    additions: Vec<(usize, &'source str, Node<'tree>)>,
}

impl<'tree, 'source> Concatenations<'tree, 'source> {
    pub(super) fn record(
        &mut self,
        ctx: &FileContext<'source>,
        node: Node<'tree>,
        targets: &[Node],
    ) {
        let scope = scope_id(node);
        self.strings
            .extend(targets.iter().map(|&target| (scope, ctx.text(target))));
    }

    pub(super) fn consider(&mut self, ctx: &FileContext<'source>, node: Node<'tree>) {
        if !field(node, "operator").is_some_and(|op| op.kind() == "+=") {
            return;
        }
        let Some(target) = field(node, "left")
            .map(unparenthesized)
            .filter(|target| target.kind() == "identifier")
        else {
            return;
        };
        let inside_loop = ancestors(node)
            .take_while(|owner| owner.kind() != "function_definition")
            .any(|owner| {
                owner.kind() == "while_statement"
                    || (owner.kind() == "for_statement" && !is_async(owner))
            });
        if inside_loop {
            self.additions
                .push((scope_id(node), ctx.text(target), node));
        }
    }

    pub(super) fn finish(self, ctx: &FileContext, out: &mut Vec<Diagnostic>) {
        for (scope, name, node) in self.additions {
            if self.strings.contains(&(scope, name)) {
                NO_STRING_CONCAT_IN_LOOP.emit(ctx, node, out);
            }
        }
    }
}

fn scope_id(node: Node) -> usize {
    ancestors(node)
        .find(|parent| parent.kind() == "function_definition")
        .map_or(0, |function| function.id())
}

pub(super) fn star_import(ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
    if !children(node)
        .into_iter()
        .any(|child| child.kind() == "wildcard_import")
    {
        return;
    }
    let Some(module) = field(node, "module_name") else {
        return;
    };
    let module = if module.kind() == "relative_import" {
        children(module)
            .into_iter()
            .find(|child| child.kind() == "dotted_name")
    } else {
        Some(module)
    };
    let name = module
        .map(|name| {
            children(name)
                .into_iter()
                .filter(|part| part.kind() == "identifier")
                .map(|part| ctx.text(part))
                .collect::<Vec<_>>()
                .join(".")
        })
        .unwrap_or_else(|| "None".into());
    NO_STAR_IMPORT.emit_message(
        ctx,
        node,
        format!("Star import from {name} pollutes namespace and hides dependencies"),
        out,
    );
}
