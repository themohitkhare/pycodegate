use super::unparenthesized;
use crate::syntax::{children, field};
use crate::types::FileContext;
use tree_sitter::Node;

pub(super) fn string_assignment(mut node: Node<'_>) -> Option<(Vec<Node<'_>>, Node<'_>)> {
    if node
        .parent()
        .is_some_and(|parent| parent.kind() == "assignment")
    {
        return None;
    }
    let mut targets = Vec::new();
    while node.kind() == "assignment" {
        if field(node, "type").is_some() {
            return None;
        }
        let left = unparenthesized(field(node, "left")?);
        if left.kind() == "identifier" {
            targets.push(left);
        }
        node = unparenthesized(field(node, "right")?);
    }
    (!targets.is_empty() && matches!(node.kind(), "string" | "concatenated_string"))
        .then_some((targets, node))
}

pub(super) fn is_string(ctx: &FileContext, node: Node) -> bool {
    if node.kind() == "concatenated_string" {
        return children(node)
            .into_iter()
            .filter(|child| child.kind() == "string")
            .all(|child| is_string(ctx, child));
    }
    let raw = ctx.text(node);
    raw.find(['\'', '"']).is_some_and(|index| {
        raw[..index]
            .chars()
            .all(|ch| matches!(ch.to_ascii_lowercase(), 'r' | 'u'))
    })
}

pub(crate) fn string_value(ctx: &FileContext, node: Node) -> Option<String> {
    if !is_string(ctx, node) {
        return None;
    }
    if node.kind() == "concatenated_string" {
        return children(node)
            .into_iter()
            .filter(|child| child.kind() == "string")
            .map(|child| string_value(ctx, child))
            .collect();
    }
    let raw = ctx.text(node);
    let open = raw.find(['\'', '"'])?;
    let quoted = &raw[open..];
    let width = if quoted.starts_with("\"\"\"") || quoted.starts_with("'''") {
        3
    } else {
        1
    };
    let content = &quoted[width..quoted.len() - width];
    if raw[..open].eq_ignore_ascii_case("r") || !content.contains('\\') {
        return Some(content.to_owned());
    }
    Some(unescape(content))
}

pub(crate) fn unescape(content: &str) -> String {
    let mut chars = content.chars().peekable();
    let mut value = String::with_capacity(content.len());
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            value.push(ch);
            continue;
        }
        let Some(escape) = chars.next() else { break };
        match escape {
            '\n' => {}
            '\'' | '"' | '\\' => value.push(escape),
            'a' => value.push('\x07'),
            'b' => value.push('\x08'),
            'f' => value.push('\x0c'),
            'n' => value.push('\n'),
            'r' => value.push('\r'),
            't' => value.push('\t'),
            'v' => value.push('\x0b'),
            'x' | 'u' | 'U' => {
                let length = match escape {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let hex: String = chars.by_ref().take(length).collect();
                value.push(
                    u32::from_str_radix(&hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .unwrap_or(char::REPLACEMENT_CHARACTER),
                );
            }
            '0'..='7' => {
                let mut number = escape.to_digit(8).unwrap_or_default();
                for _ in 0..2 {
                    let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(8)) else {
                        break;
                    };
                    number = number * 8 + digit;
                    chars.next();
                }
                value.push(char::from_u32(number).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            _ => {
                value.push('\\');
                value.push(escape);
            }
        }
    }
    value
}
