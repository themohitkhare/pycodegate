use super::*;

pub(super) fn check(ctx: &FileContext, nodes: Nodes<'_>, out: &mut Vec<Diagnostic>) {
    for &node in nodes {
        match node.kind() {
            "import_from_statement"
                if field(node, "module_name").is_some_and(|module| {
                    ctx.text(module).trim_start_matches('.') == "pydantic"
                }) =>
            {
                let mut cursor = node.walk();
                for import in node.children_by_field_name("name", &mut cursor) {
                    let original = field(import, "name").unwrap_or(import);
                    if ctx.text(original) == "validator" {
                        PydanticV1Validator.emit(ctx, node, out);
                    }
                }
            }
            "class_definition"
                if field(node, "superclasses").is_some_and(|bases| {
                    items(bases)
                        .into_iter()
                        .any(|n| name(ctx, n) == "BaseModel")
                }) =>
            {
                if let Some(body) = field(node, "body") {
                    for statement in items(body) {
                        check_member(ctx, statement, out);
                    }
                }
            }
            _ => (),
        }
    }
}

fn check_member(ctx: &FileContext, statement: Node<'_>, out: &mut Vec<Diagnostic>) {
    let node = match statement.kind() {
        "decorated_definition" => field(statement, "definition").unwrap_or(statement),
        "expression_statement" => items(statement).into_iter().next().unwrap_or(statement),
        _ => statement,
    };
    match node.kind() {
        "assignment"
            if field(node, "right").is_none()
                && member(node, "type").is_some_and(|n| optional(ctx, n)) =>
        {
            let name = member(node, "left")
                .filter(|n| n.kind() == "identifier")
                .map_or("?", |n| ctx.text(n));
            PydanticOptionalNoDefault(name).emit(ctx, node, out);
        }
        "class_definition" if definition_name(ctx, node) == "Config" => {
            PydanticV1Config.emit(ctx, node, out)
        }
        "function_definition" => function(ctx, node, out),
        _ => (),
    }
}

fn optional(ctx: &FileContext, node: Node<'_>) -> bool {
    match node.kind() {
        "generic_type" | "subscript" => items(node)
            .first()
            .is_some_and(|n| name(ctx, *n) == "Optional"),
        "binary_operator" | "union_type" if has_operator(node, &["|"]) => {
            let parts = items(node);
            let (Some(left), Some(right)) = (parts.first(), parts.last()) else {
                return false;
            };
            let mut tail = *right;
            let mut flattened = false;
            loop {
                while tail.kind() == "type" {
                    let Some(value) = items(tail).into_iter().next() else {
                        return false;
                    };
                    tail = value;
                }
                if !matches!(tail.kind(), "binary_operator" | "union_type")
                    || !has_operator(tail, &["|"])
                {
                    break;
                }
                let Some(last) = items(tail).into_iter().last() else {
                    return false;
                };
                tail = last;
                flattened = true;
            }
            expr(tail).kind() == "none" || (!flattened && expr(*left).kind() == "none")
        }
        _ => false,
    }
}

fn function(ctx: &FileContext, node: Node<'_>, out: &mut Vec<Diagnostic>) {
    let name = definition_name(ctx, node);
    let mut validator = false;
    let mut field_validator = false;
    let mut classmethod = false;
    for decorator in decorators(node) {
        let bare = super::name(ctx, func(decorator).unwrap_or(decorator));
        match bare {
            "validator" => {
                PydanticV1Validator.emit(ctx, decorator, out);
                validator = true;
            }
            "model_validator" => validator = true,
            "field_validator" => {
                validator = true;
                field_validator = true;
            }
            "classmethod" if decorator.kind() == "identifier" => classmethod = true,
            _ => (),
        }
    }
    if validator
        && !walk(node)
            .into_iter()
            .any(|n| n.kind() == "return_statement" && !items(n).is_empty())
    {
        PydanticValidatorNoReturn(name).emit(ctx, node, out);
    }
    if field_validator && !classmethod {
        PydanticValidatorNoClassmethod(name).emit(ctx, node, out);
    }
    if name == "__init__"
        && !is_async(node)
        && !walk(node).into_iter().any(|call| {
            method(ctx, call) == "__init__"
                && receiver(call).is_some_and(|obj| bare_call(ctx, obj) == "super")
        })
    {
        PydanticInitOverride.emit(ctx, node, out);
    }
}
