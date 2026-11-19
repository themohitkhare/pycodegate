use super::*;
use crate::core::literal::string_value;

fn subscript_root<'s>(ctx: &FileContext<'s>, mut target: Node<'_>) -> &'s str {
    loop {
        let key = match target.kind() {
            "attribute" => "object",
            "subscript" => "value",
            _ => return name(ctx, target),
        };
        let Some(next) = member(target, key) else {
            return "";
        };
        target = next;
    }
}

pub(super) fn pandas(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    let names = bound_names(ctx, nodes, |value| {
        matches!(receiver_name(ctx, value), "pd" | "pandas")
            && (matches!(method(ctx, value), "DataFrame" | "Series")
                || method(ctx, value).starts_with("read_"))
    });
    for &node in nodes {
        if let Some((targets, value)) = assignment(node) {
            for target in targets {
                if target.kind() == "subscript"
                    && member(target, "value").is_some_and(|n| n.kind() == "subscript")
                    && names.contains(subscript_root(ctx, target))
                {
                    PandasChainedIndexing.emit(ctx, node, out);
                }
            }
            if value.kind() == "call"
                && keyword(ctx, value, "inplace").is_some_and(|n| n.kind() == "true")
            {
                PandasInplaceAssignment.emit(ctx, node, out);
            }
        }
        if node.kind() == "comparison_operator" && has_operator(node, &["==", "!="]) {
            let operands: Vec<_> = items(node).into_iter().map(expr).collect();
            if operands.iter().any(|&n| pandas_nan(ctx, n))
                && operands
                    .iter()
                    .any(|&n| n.kind() == "subscript" && names.contains(subscript_root(ctx, n)))
            {
                PandasNanComparison.emit(ctx, node, out);
            }
        }
    }
}

fn np_nan(ctx: &FileContext, node: Node<'_>) -> bool {
    node.kind() == "none"
        || (attr(ctx, node) == "nan"
            && member(node, "object").is_some_and(|obj| name(ctx, obj) == "np"))
}

fn pandas_nan(ctx: &FileContext, node: Node<'_>) -> bool {
    if np_nan(ctx, node) {
        return true;
    }
    if bare_call(ctx, node) != "float" {
        return false;
    }
    let args = positional(node);
    if args.len() != 1 || !literal_string(ctx, args[0]) {
        return false;
    }
    string_value(ctx, args[0]).as_deref() == Some("nan")
}

pub(super) fn numpy(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &node in nodes {
        match node.kind() {
            "if_statement" | "elif_clause" | "while_statement" => {
                if let Some(test) = member(node, "condition") {
                    for comparison in comparisons(test) {
                        if has_operator(comparison, &["==", "!="])
                            && items(comparison).into_iter().map(expr).any(|operand| {
                                receiver_name(ctx, operand) == "np"
                                    && matches!(
                                        method(ctx, operand),
                                        "array"
                                            | "zeros"
                                            | "ones"
                                            | "empty"
                                            | "arange"
                                            | "linspace"
                                    )
                            })
                        {
                            NumpyArrayEquality.emit(ctx, comparison, out);
                        }
                    }
                }
            }
            "call" => numpy_call(ctx, node, out),
            _ => (),
        }
    }
}

fn comparisons(test: Node<'_>) -> Vec<Node<'_>> {
    if test.kind() == "comparison_operator" {
        return vec![test];
    }
    if test.kind() != "boolean_operator" {
        return vec![];
    }
    let mut pending = vec![test];
    let mut found = Vec::new();
    let operator = field(test, "operator").map(|n| n.kind());
    while let Some(node) = pending.pop() {
        match node.kind() {
            "boolean_operator" if field(node, "operator").map(|n| n.kind()) == operator => {
                pending.extend(
                    ["right", "left"]
                        .into_iter()
                        .filter_map(|key| field(node, key)),
                );
            }
            _ if expr(node).kind() == "comparison_operator" => found.push(expr(node)),
            _ => (),
        }
    }
    found
}

fn numpy_call(ctx: &FileContext, node: Node<'_>, out: &mut Vec<Diagnostic>) {
    let first = positional(node).first().copied();
    let builtin = bare_call(ctx, node);
    if matches!(builtin, "sum" | "max" | "min" | "any" | "all")
        && first.is_some_and(|arg| receiver_name(ctx, arg) == "np")
    {
        NumpyBuiltinOnArray(builtin).emit(ctx, node, out);
    }
    if receiver_name(ctx, node) != "np" || method(ctx, node) != "array" {
        return;
    }
    let Some(list) = first.filter(|arg| arg.kind() == "list") else {
        return;
    };
    let elements: Vec<_> = items(list).into_iter().map(expr).collect();
    if elements
        .iter()
        .any(|&n| n.kind() == "integer" && !ctx.text(n).ends_with(['j', 'J']))
        && elements.iter().any(|&n| np_nan(ctx, n))
    {
        NumpyNanInIntArray.emit(ctx, node, out);
    }
}
