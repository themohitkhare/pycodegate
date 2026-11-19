use super::*;

pub(super) fn check(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &call in nodes.iter().filter(|n| n.kind() == "call") {
        let method = method(ctx, call);
        let bare = bare_call(ctx, call);
        if (method == "execute" || bare == "text")
            && positional(call)
                .first()
                .is_some_and(|&arg| dynamic_string(ctx, arg))
        {
            SqlaSqlInjection.emit(ctx, call, out);
        }
        if matches!(method, "filter" | "where") {
            for arg in positional(call) {
                for comparison in walk(arg).into_iter().filter(|n| {
                    n.kind() == "comparison_operator" && has_operator(*n, &["is", "is not"])
                }) {
                    SqlaIdentityCompare.emit(ctx, comparison, out);
                }
            }
        }
        if matches!(bare, "Column" | "mapped_column")
            && keyword(ctx, call, "default")
                .is_some_and(|v| matches!(v.kind(), "list" | "dictionary"))
        {
            SqlaMutableDefault.emit(ctx, call, out);
        }
        if bare == "len" {
            let args = positional(call);
            if args.len() == 1 && super::method(ctx, args[0]) == "all" {
                SqlaLenAll.emit(ctx, call, out);
            }
        }
    }
}

fn dynamic_string(ctx: &FileContext, arg: Node<'_>) -> bool {
    if is_fstring(ctx, arg) {
        return has_interpolation(arg);
    }
    if arg.kind() == "binary_operator" {
        let left = member(arg, "left").is_some_and(|n| literal_string(ctx, n));
        let right = member(arg, "right").is_some_and(|n| literal_string(ctx, n));
        return (has_operator(arg, &["+"]) && (left || right))
            || (has_operator(arg, &["%"]) && left);
    }
    method(ctx, arg) == "format" && receiver(arg).is_some_and(|n| literal_string(ctx, n))
}
