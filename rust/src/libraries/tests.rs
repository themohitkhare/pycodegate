use super::*;
use crate::syntax::{imports, parse};

fn rules(source: &str) -> Vec<(String, usize, usize)> {
    let ctx = FileContext {
        source,
        filename: "sample.py",
    };
    let tree = parse(source).unwrap();
    let root = tree.root_node();
    let mut findings = Vec::new();
    check(&ctx, root, &imports(&ctx, root), &mut findings);
    findings
        .into_iter()
        .map(|d| (d.rule, d.line, d.column))
        .collect()
}

#[test]
fn generic_optional_annotations_use_python_operator_associativity() {
    let source = "from pydantic import BaseModel\nclass Model(BaseModel):\n    a: list[int] | None\n    b: list[str] | int | None\n    c: list[int] | None | str\n    d: list[int] | (None | str)\n    e: list[str] | None = None";
    assert_eq!(
        rules(source),
        vec![
            ("pydantic-optional-no-default".into(), 3, 4),
            ("pydantic-optional-no-default".into(), 4, 4),
        ]
    );
}

#[test]
fn sql_fstrings_only_consider_decoded_literal_segments() {
    let source = r#"import flask
query = ('SEL' f'ECT\n{x}')
debug = f"{'SELECT x'}"
plain = f"SELECT "
"#;
    assert_eq!(rules(source), vec![("no-sql-string-format".into(), 2, 9)]);
}

#[test]
fn numpy_boolean_comparison_respects_explicit_grouping() {
    let source = "import numpy as np\nif a and b and x == np.array([1]): pass\nif a and (b and x == np.array([1])): pass\nif a and (x == np.array([1])): pass";
    assert_eq!(
        rules(source),
        vec![
            ("numpy-array-equality".into(), 2, 15),
            ("numpy-array-equality".into(), 4, 10),
        ]
    );
}

#[test]
fn relative_import_does_not_activate_requests_rules() {
    assert!(rules("from . import requests\nrequests.get(url)").is_empty());
    assert_eq!(
        rules("import requests\nrequests.get(url)"),
        vec![("http-missing-timeout".into(), 2, 0)]
    );
}

#[test]
fn pytest_ignores_imaginary_constants_and_exception_groups() {
    let source = "import pytest\ndef test_numbers():\n    assert result == 1.5j\n    assert result == (1.5)\n    try: work()\n    except* ValueError: pass";
    assert_eq!(rules(source), vec![("pytest-float-equality".into(), 4, 4)]);
}
