use super::{ancestors, rules::*};
use crate::syntax::{children, field, walk};
use crate::types::{Diagnostic, FileContext};
use tree_sitter::Node;

const MAX_MODULE_LINES: usize = 500;
const MAX_FUNCTION_LINES: usize = 50;
const MAX_NESTING_DEPTH: usize = 5;
const MAX_ARGUMENTS: usize = 7;
const MAX_COMPLEXITY: usize = 15;
const CRITICAL_COMPLEXITY_THRESHOLD: usize = 25;

pub(super) fn module_size(ctx: &FileContext, out: &mut Vec<Diagnostic>) {
    let lines = ctx.source.bytes().filter(|&ch| ch == b'\n').count() + 1;
    if lines > MAX_MODULE_LINES {
        NO_GIANT_MODULE.emit_at(
            ctx,
            1,
            0,
            format!("Module has {lines} lines (max {MAX_MODULE_LINES}) — consider splitting"),
            out,
        );
    }
}

fn is_nesting_statement(node: Node) -> bool {
    match node.kind() {
        "for_statement" | "while_statement" | "with_statement" => true,
        "try_statement" => !children(node).into_iter().any(|clause| {
            clause.kind() == "except_clause"
                && clause.child(1).is_some_and(|token| token.kind() == "*")
        }),
        "if_statement" => !is_else_if(node),
        _ => false,
    }
}

fn is_else_if(node: Node) -> bool {
    let Some(block) = node.parent().filter(|parent| parent.kind() == "block") else {
        return false;
    };
    if !block
        .parent()
        .filter(|parent| parent.kind() == "else_clause")
        .and_then(|clause| clause.parent())
        .is_some_and(|parent| parent.kind() == "if_statement")
    {
        return false;
    }
    children(block)
        .into_iter()
        .filter(|child| child.kind() != "comment")
        .count()
        == 1
}

pub(super) fn nesting(ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
    if !is_nesting_statement(node) {
        return;
    }
    let depth = 1 + ancestors(node)
        .filter(|&parent| is_nesting_statement(parent))
        .count();
    if depth >= MAX_NESTING_DEPTH {
        NO_DEEP_NESTING.emit_message(
            ctx,
            node,
            format!("Nesting depth {depth} exceeds max {MAX_NESTING_DEPTH}"),
            out,
        );
    }
}

fn last_code_line(mut node: Node) -> usize {
    while let Some(child) = (0..node.child_count())
        .rev()
        .filter_map(|index| node.child(index))
        .find(|child| child.kind() != "comment")
    {
        node = child;
    }
    node.end_position().row + 1
}

pub(super) fn function(ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
    let Some(name) = field(node, "name").map(|name| ctx.text(name)) else {
        return;
    };
    let length = last_code_line(node) - node.start_position().row;
    if length > MAX_FUNCTION_LINES {
        NO_GOD_FUNCTION.emit_message(
            ctx,
            node,
            format!("Function '{name}' is {length} lines (max {MAX_FUNCTION_LINES})"),
            out,
        );
    }
    if let Some(parameters) = field(node, "parameters") {
        let total = count_parameters(ctx, parameters);
        if total > MAX_ARGUMENTS {
            TOO_MANY_ARGUMENTS.emit_message(
                ctx,
                node,
                format!("Function '{name}' has {total} arguments (max {MAX_ARGUMENTS})"),
                out,
            );
        }
    }
    let complexity = complexity(node);
    let rule = match complexity {
        value if value > CRITICAL_COMPLEXITY_THRESHOLD => CRITICAL_COMPLEXITY,
        value if value > MAX_COMPLEXITY => HIGH_COMPLEXITY,
        _ => return,
    };
    rule.emit_message(
        ctx,
        node,
        format!("Function '{name}' has cyclomatic complexity {complexity} (max {MAX_COMPLEXITY})"),
        out,
    );
}

fn count_parameters(ctx: &FileContext, parameters: Node) -> usize {
    let mut total = 0;
    let mut first_positional = None;
    let mut keyword_only = false;
    for parameter in children(parameters) {
        match parameter.kind() {
            "comment" => continue,
            "positional_separator" => {
                first_positional = None;
                continue;
            }
            "keyword_separator" => {
                keyword_only = true;
                continue;
            }
            _ => {}
        }
        let name = field(parameter, "name")
            .or_else(|| parameter.named_child(0))
            .unwrap_or(parameter);
        if matches!(
            parameter.kind(),
            "list_splat_pattern" | "dictionary_splat_pattern"
        ) || matches!(
            name.kind(),
            "list_splat_pattern" | "dictionary_splat_pattern"
        ) {
            keyword_only = true;
            continue;
        }
        total += 1;
        if !keyword_only && first_positional.is_none() {
            first_positional = Some(ctx.text(name));
        }
    }
    total - usize::from(matches!(first_positional, Some("self" | "cls")))
}

fn complexity(function: Node) -> usize {
    let root = function
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
        .unwrap_or(function);
    1 + walk(root)
        .into_iter()
        .filter(|node| {
            matches!(
                node.kind(),
                "if_statement"
                    | "elif_clause"
                    | "for_statement"
                    | "while_statement"
                    | "except_clause"
                    | "boolean_operator"
                    | "assert_statement"
                    | "conditional_expression"
                    | "case_clause"
            )
        })
        .count()
}
