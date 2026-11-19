use super::*;

pub(super) fn check(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    let names = bound_names(ctx, nodes, |call| {
        method(ctx, call) == "getLogger" || bare_call(ctx, call) == "getLogger"
    });
    for &call in nodes.iter().filter(|n| n.kind() == "call") {
        let level = method(ctx, call);
        if !matches!(
            level,
            "debug" | "info" | "warning" | "error" | "critical" | "exception"
        ) {
            continue;
        }
        let Some(target) = receiver(call) else {
            continue;
        };
        let target_name = name(ctx, target);
        if !(matches!(
            target_name,
            "logging" | "logger" | "log" | "_logger" | "_log" | "LOG" | "LOGGER"
        ) || names.contains(target_name)
            || matches!(attr(ctx, target), "log" | "logger"))
        {
            continue;
        }
        if target_name == "logging" {
            LoggingRootLogger.emit(ctx, call, out);
        }
        if positional(call).first().is_some_and(|&arg| {
            is_fstring(ctx, arg)
                || (method(ctx, arg) == "format"
                    && receiver(arg).is_some_and(|r| {
                        matches!(
                            r.kind(),
                            "string"
                                | "concatenated_string"
                                | "true"
                                | "false"
                                | "none"
                                | "integer"
                                | "float"
                                | "ellipsis"
                        )
                    }))
        }) {
            LoggingFstring.emit(ctx, call, out);
        }
        if !matches!(level, "error" | "warning")
            || keyword(ctx, call, "exc_info").is_some_and(|arg| !false_or_none(ctx, arg))
        {
            continue;
        }
        let mut parent = call.parent();
        while let Some(ancestor) = parent {
            if ancestor.kind() == "except_clause" {
                LoggingErrorNoExcInfo.emit(ctx, call, out);
            }
            parent = ancestor.parent();
        }
    }
}

fn false_or_none(ctx: &FileContext, value: Node<'_>) -> bool {
    match value.kind() {
        "false" | "none" => true,
        "integer" | "float" => {
            let number = ctx.text(value).to_ascii_lowercase().replace('_', "");
            let number = number.trim_end_matches('j');
            if let Some(digits) = number
                .strip_prefix("0x")
                .or_else(|| number.strip_prefix("0o"))
                .or_else(|| number.strip_prefix("0b"))
            {
                digits.chars().all(|c| c == '0')
            } else {
                number.parse::<f64>() == Ok(0.0)
            }
        }
        _ => false,
    }
}
