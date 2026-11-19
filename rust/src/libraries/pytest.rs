use super::*;

pub(super) fn check(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &node in nodes {
        if node.kind() == "assert_statement"
            && assert_test(node).is_some_and(|n| n.kind() == "tuple")
        {
            PytestAssertTuple.emit(ctx, node, out);
        }
        if node.kind() != "function_definition" || !definition_name(ctx, node).starts_with("test_")
        {
            continue;
        }
        for child in walk(node) {
            match child.kind() {
                "try_statement" if suspect_try(child) => {
                    PytestRaisesInsteadOfTry.emit(ctx, child, out)
                }
                "assert_statement"
                    if assert_test(child).is_some_and(|test| float_equality(ctx, test)) =>
                {
                    PytestFloatEquality.emit(ctx, child, out)
                }
                _ => (),
            }
        }
    }
}

fn assert_test(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "assert_statement" {
        return None;
    }
    items(node).into_iter().next().map(expr)
}

fn suspect_try(node: Node<'_>) -> bool {
    let clauses = items(node);
    if clauses
        .iter()
        .any(|n| n.kind() == "except_clause" && has_operator(*n, &["*"]))
    {
        return false;
    }
    clauses.into_iter().any(|clause| {
        let Some(body) = items(clause).into_iter().find(|n| n.kind() == "block") else {
            return false;
        };
        let statements = items(body);
        match clause.kind() {
            "except_clause" if statements.len() == 1 => {
                statements[0].kind() == "pass_statement"
                    || assert_test(statements[0]).is_some_and(|n| n.kind() == "true")
            }
            "else_clause" => statements
                .into_iter()
                .any(|s| assert_test(s).is_some_and(|n| n.kind() == "false")),
            _ => false,
        }
    })
}

fn float_equality(ctx: &FileContext, test: Node<'_>) -> bool {
    if test.kind() != "comparison_operator" {
        return false;
    }
    let mut cursor = test.walk();
    let mut previous_eq = false;
    for token in test.children(&mut cursor).filter(|n| !n.is_extra()) {
        if token.is_named()
            && previous_eq
            && expr(token).kind() == "float"
            && !ctx.text(expr(token)).ends_with(['j', 'J'])
        {
            return true;
        }
        previous_eq = token.kind() == "==";
    }
    false
}
