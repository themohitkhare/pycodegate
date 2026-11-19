use super::*;

fn task(ctx: &FileContext, mut decorator: Node<'_>) -> bool {
    while let Some(inner) = func(decorator) {
        decorator = inner;
    }
    name(ctx, decorator) == "shared_task"
        || (attr(ctx, decorator) == "task"
            && member(decorator, "object")
                .is_some_and(|obj| matches!(name(ctx, obj), "celery" | "app")))
}

pub(super) fn check(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    let mut names = HashSet::new();
    for &function in nodes
        .iter()
        .filter(|node| node.kind() == "function_definition")
    {
        for decorator in decorators(function)
            .into_iter()
            .filter(|dec| task(ctx, *dec))
        {
            let name = definition_name(ctx, function);
            names.insert(name);
            if first_parameter(ctx, function) == "self"
                && keyword(ctx, decorator, "bind").is_none_or(|v| v.kind() != "true")
            {
                CeleryMissingBind(name).emit(ctx, function, out);
            }
            if let Some(retry) =
                keyword(ctx, decorator, "autoretry_for").filter(|n| n.kind() == "tuple")
                && let Some(exception) = items(retry)
                    .into_iter()
                    .map(|n| super::name(ctx, n))
                    .find(|n| matches!(*n, "Exception" | "BaseException"))
            {
                CeleryBroadAutoretry(name, exception).emit(ctx, retry, out);
            }
        }
    }
    for &node in nodes {
        match node.kind() {
            "except_clause" => {
                for call in walk(node).into_iter().filter(|n| {
                    method(ctx, *n) == "retry"
                        && receiver_name(ctx, *n) == "self"
                        && keyword(ctx, *n, "exc").is_none()
                }) {
                    CeleryRetryNoExc.emit(ctx, call, out);
                }
            }
            "call" if names.contains(bare_call(ctx, node)) => {
                CeleryDirectCall(bare_call(ctx, node)).emit(ctx, node, out)
            }
            _ => (),
        }
    }
}

fn first_parameter<'s>(ctx: &FileContext<'s>, node: Node<'_>) -> &'s str {
    let Some(params) = field(node, "parameters") else {
        return "";
    };
    let params = items(params);
    let start = params
        .iter()
        .position(|n| n.kind() == "positional_separator")
        .map_or(0, |i| i + 1);
    let Some(&first) = params.get(start) else {
        return "";
    };
    match first.kind() {
        "identifier" => ctx.text(first),
        "typed_parameter" => items(first).first().map_or("", |&n| name(ctx, n)),
        "default_parameter" | "typed_default_parameter" => definition_name(ctx, first),
        _ => "",
    }
}
