use super::imports::top_level_imports;
use crate::{
    syntax::{children, field, walk},
    types::{Diagnostic, FileContext},
};
use std::{fs, path::Path};
use tree_sitter::Node;

pub struct FileSummary {
    pub(super) filename: String,
    pub(super) imports: Vec<String>,
    lines: usize,
    valid_utf8: bool,
    is_test: bool,
    functions: usize,
    annotated: usize,
}

fn is_test(filename: &str) -> bool {
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    stem.starts_with("test_") || stem.ends_with("_test") || filename.contains("/tests/")
}

fn annotated(ctx: &FileContext, function: Node) -> bool {
    if field(function, "return_type").is_some() {
        return true;
    }
    let Some(parameters) = field(function, "parameters") else {
        return false;
    };
    children(parameters)
        .into_iter()
        .filter(|param| field(*param, "type").is_some())
        .any(|param| {
            let Some(name) = field(param, "name").or_else(|| param.named_child(0)) else {
                return false;
            };
            let name = if matches!(
                name.kind(),
                "list_splat_pattern" | "dictionary_splat_pattern"
            ) {
                name.named_child(0).unwrap_or(name)
            } else {
                name
            };
            !matches!(ctx.text(name), "self" | "cls")
        })
}

fn line_count(source: &str) -> usize {
    let is_break = |ch| {
        matches!(
            ch,
            '\r' | '\n' | '\u{b}' | '\u{c}' | '\u{1c}'
                ..='\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
        )
    };
    let mut last = None;
    let mut count = 0;
    for ch in source.chars() {
        if is_break(ch) && !(ch == '\n' && last == Some('\r')) {
            count += 1;
        }
        last = Some(ch);
    }
    count + usize::from(last.is_some_and(|ch| !is_break(ch)))
}

impl FileSummary {
    pub fn from_source(ctx: &FileContext, tree: Option<Node>, valid_utf8: bool) -> Self {
        let mut summary = Self {
            filename: ctx.filename.into(),
            imports: Vec::new(),
            lines: line_count(ctx.source),
            valid_utf8,
            is_test: is_test(ctx.filename),
            functions: 0,
            annotated: 0,
        };
        if let Some(tree) = tree.filter(|_| valid_utf8) {
            summary.imports = top_level_imports(ctx, tree);
            if !summary.is_test {
                for function in walk(tree)
                    .into_iter()
                    .filter(|node| node.kind() == "function_definition")
                {
                    summary.functions += 1;
                    summary.annotated += usize::from(annotated(ctx, function));
                }
            }
        }
        summary
    }
}

fn warning(
    filename: &str,
    rule: &str,
    message: impl Into<String>,
    help: &str,
    cost: f64,
) -> Diagnostic {
    Diagnostic::new(
        filename,
        rule,
        "warning",
        "Structure",
        message,
        help,
        0,
        0,
        cost,
    )
}

fn test_ratio(root: &str, files: &[FileSummary]) -> Option<Diagnostic> {
    if !files.iter().any(|file| file.is_test) {
        return Some(warning(
            root,
            "structure/no-tests",
            "No test files found",
            "Add tests to improve code reliability",
            3.0,
        ));
    }
    let src_lines: usize = files
        .iter()
        .filter(|file| !file.is_test)
        .map(|file| file.lines)
        .sum();
    if src_lines == 0 {
        return None;
    }
    let test_lines: usize = files
        .iter()
        .filter(|file| file.is_test)
        .map(|file| file.lines)
        .sum();
    let ratio = test_lines as f64 / src_lines as f64;
    if ratio >= 0.3 {
        return None;
    }
    Some(warning(
        root,
        "structure/low-test-ratio",
        format!("Test:source ratio is {ratio:.1} (< 0.3)"),
        "Add more tests to improve coverage",
        if ratio < 0.1 { 2.0 } else { 1.0 },
    ))
}

fn config_checks(root: &Path) -> Vec<Diagnostic> {
    let path = root.to_string_lossy();
    let mut diagnostics = Vec::new();
    let manifest = fs::read_to_string(root.join("pyproject.toml")).unwrap_or_default();
    let files_exist = |names: &[&str]| names.iter().any(|name| root.join(name).exists());
    if !files_exist(&["README.md", "README.rst", "README", "readme.md"]) {
        diagnostics.push(warning(
            &path,
            "structure/no-readme",
            "No README file found",
            "Add a README.md describing your project",
            1.0,
        ));
    }
    if !files_exist(&["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"]) {
        diagnostics.push(warning(
            &path,
            "structure/no-license",
            "No LICENSE file found",
            "Add a LICENSE file to clarify usage terms",
            0.5,
        ));
    }
    if !files_exist(&[".gitignore"]) {
        diagnostics.push(warning(
            &path,
            "structure/no-gitignore",
            "No .gitignore file found",
            "Add a .gitignore to exclude build artifacts and secrets",
            0.5,
        ));
    }
    if !files_exist(&["ruff.toml", ".flake8"])
        && !["[tool.ruff]", "[tool.flake8]", "[tool.pylint]"]
            .iter()
            .any(|tag| manifest.contains(tag))
    {
        diagnostics.push(warning(
            &path,
            "structure/no-linter-config",
            "No linter configuration found",
            "Add ruff or flake8 config to enforce code style",
            0.5,
        ));
    }
    if !files_exist(&["mypy.ini", "pyrightconfig.json", ".mypy.ini"])
        && !["[tool.mypy]", "[tool.pyright]"]
            .iter()
            .any(|tag| manifest.contains(tag))
    {
        diagnostics.push(warning(
            &path,
            "structure/no-type-checker",
            "No type checker configuration found",
            "Add mypy or pyright config for type safety",
            0.5,
        ));
    }
    diagnostics
}

pub fn structure_from(root: &Path, files: &[FileSummary]) -> Vec<Diagnostic> {
    if files.is_empty() {
        return Vec::new();
    }
    let mut diagnostics: Vec<_> = files
        .iter()
        .filter(|file| file.valid_utf8 && file.lines > 1000)
        .map(|file| {
            Diagnostic::new(
                &file.filename,
                "structure/large-file",
                "warning",
                "Structure",
                format!("File is {} lines (max 1000)", file.lines),
                "Split into smaller, focused modules",
                1,
                0,
                1.0,
            )
        })
        .collect();
    diagnostics.extend(test_ratio(&root.to_string_lossy(), files));
    diagnostics.extend(config_checks(root));
    let total: usize = files.iter().map(|file| file.functions).sum();
    let annotated: usize = files.iter().map(|file| file.annotated).sum();
    if total > 0 && annotated * 2 < total {
        let percentage = annotated as f64 / total as f64 * 100.0;
        diagnostics.push(warning(
            "project",
            "structure/low-type-coverage",
            format!("Only {percentage:.0}% of functions have type annotations (< 50%)"),
            "Add return type and parameter annotations to functions",
            1.0,
        ));
    }
    diagnostics
}
