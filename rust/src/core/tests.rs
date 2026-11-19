use super::check;
use crate::{
    syntax::parse,
    types::{Diagnostic, FileContext},
};

fn findings(source: &str) -> Vec<Diagnostic> {
    let ctx = FileContext {
        source,
        filename: "fixture.py",
    };
    let tree = parse(source).expect("fixture should parse");
    let mut out = Vec::new();
    check(&ctx, tree.root_node(), &mut out);
    out
}

fn rules(source: &str) -> Vec<String> {
    findings(source).into_iter().map(|diag| diag.rule).collect()
}

#[test]
fn recognizes_only_direct_unsafe_calls() {
    let risky = "eval(x)\nexec(x)\npickle.loads(x)\nyaml.load(x)\nhashlib.sha1(x)\nos.system(x)\nsubprocess.run(x, shell=(True))\ntempfile.mktemp()\n";
    assert_eq!(
        rules(risky),
        [
            "no-eval",
            "no-exec",
            "no-pickle-load",
            "no-unsafe-yaml-load",
            "no-weak-hash",
            "no-os-system",
            "no-subprocess-shell",
            "no-tempfile-race"
        ]
    );
    let safe = "ast.literal_eval(x)\nobj.eval(x)\nobj.pickle.load(x)\nyaml.load(x, Loader=Loader)\nhashlib.md5(x, usedforsecurity=False)\nsubprocess.run(x, shell=flag)\ntempfile.mkstemp()";
    assert!(rules(safe).is_empty());
}

#[test]
fn filters_placeholders_and_inexact_string_literals() {
    let source = r#"
password = "example-password"
token = b"abcdefg"
api_key = f"abcdefg"
auth_token = "abc"
secret = "ab" "ab" "ab" "ab"
token = "sam\x70le-value"
api_key = password = "Ab" "cdefg"
"#;
    let diagnostics = findings(source);
    assert_eq!(diagnostics.len(), 2);
    for diag in diagnostics {
        assert_eq!(
            (diag.rule.as_str(), diag.line, diag.column),
            ("no-hardcoded-secret", 8, 0)
        );
    }
}

#[test]
fn respects_exception_types_and_function_scopes() {
    let source = r#"
class Example:
    def __init__(self, items=([],), *, options: dict = {}):
        def child(): return 1
        try:
            assert options
        except ValueError: pass
        except: return 1
"#;
    assert_eq!(
        rules(source),
        [
            "no-mutable-default",
            "no-assert-in-production",
            "no-bare-except",
            "no-return-in-init"
        ]
    );
    assert!(rules("async def __init__(self, items=()): return 1\n").is_empty());
}

#[test]
fn distinguishes_loop_and_variable_scopes() {
    let source = r#"
from ..models import *
text = ""
for x in items:
    text += x
    def count():
        for value in items:
            text += value
blob = b""
for part in parts:
    blob += part
"#;
    let diagnostics = findings(source);
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(
        diagnostics[0].message,
        "Star import from models pollutes namespace and hides dependencies"
    );
    assert_eq!(diagnostics[1].line, 5);
}

#[test]
fn respects_thresholds_and_parameter_kinds() {
    assert!(rules("def f(self, a, b, c, *, d, e, f, g, **extra): pass").is_empty());
    let bad = "def f(self, /, a, b, c, *, d, e, f, g, **extra): pass";
    assert_eq!(rules(bad), ["too-many-arguments"]);
    let branches = format!("def f():\n{}", "    if value: pass\n".repeat(15));
    assert_eq!(rules(&branches), ["high-complexity"]);
    let clean = format!("def f():\n{}", "    if value: pass\n".repeat(14));
    assert!(rules(&clean).is_empty());
    let critical = format!("def f():\n{}", "    if value: pass\n".repeat(25));
    assert_eq!(rules(&critical), ["critical-complexity"]);
}

#[test]
fn counts_nested_blocks_and_excludes_trailing_comments_from_function_length() {
    let nested = "if a:\n if b:\n  if c:\n   if d:\n    if e: pass";
    assert_eq!(rules(nested), ["no-deep-nesting"]);
    let chain = "if a:\n if b:\n  if c:\n   if d: pass\n   elif e: pass\n   else:\n    if f: pass";
    assert!(rules(chain).is_empty());
    let short = format!(
        "def f():\n    pass\n{}",
        "    # trailing comment\n".repeat(50)
    );
    assert!(rules(&short).is_empty());
    let long = format!("def f():\n{}    pass\n", "\n".repeat(49));
    assert_eq!(rules(&long), ["no-god-function"]);
    assert_eq!(rules(&"\n".repeat(500)), ["no-giant-module"]);
}
