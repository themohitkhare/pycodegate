use crate::types::FileContext;
use std::{cell::RefCell, collections::HashSet};
use tree_sitter::{Node, Parser, Tree};

thread_local! {
    static PARSER: RefCell<Parser> = RefCell::new({
        let mut parser = Parser::new();
        parser.set_language(&tree_sitter_python::LANGUAGE.into()).expect("Python grammar ABI");
        parser
    });
}

/// Parses with Tree-sitter's Python grammar, which covers multiple Python versions.
/// Rejects common legacy productions and malformed suites that Tree-sitter accepts.
/// Version-specific and contextual CPython syntax checks can still differ.
pub fn parse(source: &str) -> Option<Tree> {
    if source.as_bytes().contains(&0) || source.starts_with('\u{feff}') {
        return None;
    }
    let tree = PARSER.with(|parser| parser.borrow_mut().parse(source, None))?;
    let root = tree.root_node();
    (!root.has_error() && named_nodes(root).all(|node| python3_node(source, node))).then_some(tree)
}

fn python3_node(source: &str, node: Node) -> bool {
    match node.kind() {
        "module" | "block" => valid_suite(source, node),
        "exec_statement" => false,
        "print_statement" => children(node).iter().any(|child| child.kind() == "chevron"),
        "raise_statement" => !children(node)
            .iter()
            .any(|child| child.kind() == "expression_list"),
        "try_statement" => children(node)
            .iter()
            .any(|child| matches!(child.kind(), "except_clause" | "finally_clause")),
        "tuple_pattern" => !node.parent().is_some_and(|parent| {
            matches!(
                parent.kind(),
                "parameters" | "lambda_parameters" | "default_parameter"
            )
        }),
        "named_expression" => !node
            .parent()
            .is_some_and(|parent| parent.kind() == "expression_statement"),
        "integer" => valid_integer(&source[node.byte_range()]),
        "string_start" => valid_string_prefix(&source[node.byte_range()]),
        "comparison_operator" => {
            let mut cursor = node.walk();
            node.children(&mut cursor).all(|child| child.kind() != "<>")
        }
        "import_statement" | "import_from_statement" | "future_import_statement" => {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .filter(|child| !child.is_extra())
                .last()
                .is_none_or(|last| last.kind() != ",")
        }
        _ => true,
    }
}

fn valid_integer(number: &str) -> bool {
    if number.ends_with(['l', 'L', '_']) {
        return false;
    }
    let bytes = number.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'0' || number.ends_with(['j', 'J']) {
        return true;
    }
    if matches!(bytes[1], b'b' | b'B' | b'o' | b'O' | b'x' | b'X') {
        return true;
    }
    bytes.iter().all(|ch| matches!(ch, b'0' | b'_'))
}

fn valid_string_prefix(delimiter: &str) -> bool {
    let Some(index) = delimiter.find(['\'', '"']) else {
        return false;
    };
    matches!(
        delimiter[..index].to_ascii_lowercase().as_str(),
        "" | "u" | "r" | "f" | "b" | "t" | "rf" | "fr" | "rb" | "br" | "rt" | "tr"
    )
}

fn valid_suite(source: &str, suite: Node) -> bool {
    let module = suite.kind() == "module";
    let mut expected = module.then_some((0, 0));
    let mut has_statement = false;
    let mut cursor = suite.walk();
    for statement in suite
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        has_statement = true;
        let Some(indent) = indentation(source, statement) else {
            continue;
        };
        if expected.is_some_and(|level| level != indent) {
            return false;
        }
        expected = Some(indent);
    }
    module || has_statement
}

fn indentation(source: &str, node: Node) -> Option<(usize, usize)> {
    let end = node.start_byte();
    let start = end - node.start_position().column;
    if start >= 2 && source.as_bytes()[start - 2] == b'\\' {
        return None;
    }
    let mut columns = 0;
    let mut chars = 0;
    for byte in &source.as_bytes()[start..end] {
        match byte {
            b' ' => columns += 1,
            b'\t' => columns += 8 - columns % 8,
            b'\x0c' => {
                columns = 0;
                chars = 0;
                continue;
            }
            _ => return None,
        }
        chars += 1;
    }
    Some((columns, chars))
}

pub fn field<'tree>(node: Node<'tree>, name: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name)
}

pub fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn named_nodes(root: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = root.walk();
    let mut first = true;
    std::iter::from_fn(move || {
        loop {
            if !first && !cursor.goto_first_child() {
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        return None;
                    }
                }
            }
            first = false;
            let node = cursor.node();
            if node.is_named() {
                return Some(node);
            }
        }
    })
}

pub fn walk(root: Node<'_>) -> Vec<Node<'_>> {
    named_nodes(root).collect()
}

pub fn imports(ctx: &FileContext, root: Node<'_>) -> HashSet<String> {
    let mut modules = HashSet::new();
    for node in named_nodes(root) {
        match node.kind() {
            "future_import_statement" => {
                modules.insert("__future__".into());
            }
            "import_statement" => {
                let mut cursor = node.walk();
                for name in node.children_by_field_name("name", &mut cursor) {
                    let name = field(name, "name").unwrap_or(name);
                    insert_root(ctx, name, &mut modules);
                }
            }
            "import_from_statement" => {
                if let Some(name) = field(node, "module_name") {
                    insert_root(ctx, name, &mut modules);
                }
            }
            _ => {}
        }
    }
    modules
}

fn insert_root(ctx: &FileContext, name: Node, modules: &mut HashSet<String>) {
    if name.kind() != "dotted_name" {
        return;
    }
    let mut cursor = name.walk();
    if let Some(base) = name
        .named_children(&mut cursor)
        .find(|child| child.kind() == "identifier")
    {
        modules.insert(ctx.text(base).to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_common_legacy_and_malformed_syntax() {
        for source in [
            "print 'old'\n",
            "exec code in globals\n",
            "a = `b`",
            "raise X, message",
            "def f((a,b)): pass",
            "x = ur'old'",
            "value = 0x20L",
            "value = 010",
            "a <> b",
            "import x,",
            "from a import x,",
            "def f():\n",
            "try: pass",
            "if x:\npass",
            "    assert True",
            "if x:\n  pass\n   pass",
            "x = 1\n# null \0",
            "\u{feff}x = 1",
        ] {
            assert!(parse(source).is_none(), "accepted {source:?}");
        }
    }

    #[test]
    fn accepts_python3_lookalikes_and_indentation() {
        for source in [
            "print('ok'); exec(statement)",
            "print >> output, value",
            "x = 001j",
            "x = 0_00",
            "x = 0o10",
            "x = r'print y'",
            "for (a,b) in rows: pass",
            "raise (X, message)",
            "try: pass\nexcept ValueError, TypeError: pass",
            "from a import (x,)",
            "a=1;\\\n  b=2",
            "x = (y := 1)",
            "if a:\n\t# comment\n\tpass\n\tpass",
            "def f(): pass; pass",
            "if (a\n  or b):\n    pass",
            "if a:\r\n    pass\r\n",
        ] {
            assert!(parse(source).is_some(), "rejected {source:?}");
        }
    }

    #[test]
    fn detects_only_absolute_import_roots() {
        let source = "from __future__ import annotations\nimport pandas . api as pd, django\\\n  .db\nfrom requests.sessions import Session\nfrom .numpy import x\nfrom . import flask";
        let tree = parse(source).unwrap();
        let ctx = FileContext {
            source,
            filename: "imports.py",
        };
        let expected = ["__future__", "pandas", "django", "requests"].map(String::from);
        assert_eq!(imports(&ctx, tree.root_node()), HashSet::from(expected));
    }
}
