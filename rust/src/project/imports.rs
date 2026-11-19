use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use super::{
    Config, FileSummary,
    files::{pattern_matches, relative, resolved_relative},
};
use crate::{
    syntax::{children, field, walk},
    types::{Diagnostic, FileContext},
};
use tree_sitter::Node;

fn dotted_name(ctx: &FileContext, name: Node) -> String {
    if name.kind() == "aliased_import"
        && let Some(original) = field(name, "name")
    {
        return dotted_name(ctx, original);
    }
    if name.kind() == "dotted_name" {
        return children(name)
            .into_iter()
            .filter(|part| part.kind() == "identifier")
            .map(|part| ctx.text(part))
            .collect::<Vec<_>>()
            .join(".");
    }
    ctx.text(name).to_owned()
}

fn import_names(ctx: &FileContext, node: Node) -> Vec<String> {
    let mut cursor = node.walk();
    let mut names: Vec<_> = node
        .children_by_field_name("name", &mut cursor)
        .map(|name| dotted_name(ctx, name))
        .collect();
    if children(node)
        .into_iter()
        .any(|child| child.kind() == "wildcard_import")
    {
        names.push("*".into());
    }
    names
}

fn absolute_from(ctx: &FileContext, node: Node, path: Option<&Path>) -> Option<String> {
    if node.kind() == "future_import_statement" {
        return Some("__future__".into());
    }
    let name = field(node, "module_name")?;
    if name.kind() != "relative_import" {
        return Some(dotted_name(ctx, name));
    }
    let mut package: Vec<_> = path?
        .parent()?
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .collect();
    if package.first() == Some(&"src") {
        package.remove(0);
    }
    let parts = children(name);
    let level = parts
        .iter()
        .find(|part| part.kind() == "import_prefix")
        .map(|part| ctx.text(*part).bytes().filter(|byte| *byte == b'.').count())?;
    if level == 0 || level > package.len() {
        return None;
    }
    package.truncate(package.len() - level + 1);
    let mut module = package.join(".");
    if let Some(dotted) = parts.into_iter().find(|part| part.kind() == "dotted_name") {
        module.push('.');
        module.push_str(&dotted_name(ctx, dotted));
    }
    Some(module)
}

pub(super) fn top_level_imports(ctx: &FileContext, root: Node) -> Vec<String> {
    let mut modules = Vec::new();
    for node in children(root) {
        match node.kind() {
            "import_statement" => modules.extend(import_names(ctx, node)),
            "import_from_statement" | "future_import_statement" => {
                modules.extend(absolute_from(ctx, node, None))
            }
            _ => {}
        }
    }
    modules
}

fn boundary_names(ctx: &FileContext, node: Node, path: &Path) -> Vec<String> {
    match node.kind() {
        "import_statement" => import_names(ctx, node),
        "import_from_statement" | "future_import_statement" => {
            let Some(module) = absolute_from(ctx, node, Some(path)) else {
                return Vec::new();
            };
            let mut names = vec![module.clone()];
            names.extend(
                import_names(ctx, node)
                    .into_iter()
                    .map(|name| format!("{module}.{name}")),
            );
            names
        }
        _ => Vec::new(),
    }
}

pub fn check_boundaries(
    ctx: &FileContext,
    tree: Node,
    root: &Path,
    config: &Config,
) -> Vec<Diagnostic> {
    if config.import_boundaries.is_empty() {
        return Vec::new();
    }
    let Some(path) = resolved_relative(Path::new(ctx.filename), root) else {
        return Vec::new();
    };
    let path_text = path
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/");
    let boundaries: Vec<_> = config
        .import_boundaries
        .iter()
        .filter(|boundary| {
            boundary
                .files
                .iter()
                .any(|pattern| pattern_matches(pattern, &path_text))
        })
        .collect();
    if boundaries.is_empty() {
        return Vec::new();
    }
    let mut diagnostics = Vec::new();
    for node in walk(tree) {
        let modules = boundary_names(ctx, node, &path);
        for boundary in &boundaries {
            let forbidden = modules.iter().find(|module| {
                boundary.forbidden.iter().any(|prefix| {
                    module == &prefix
                        || module
                            .strip_prefix(prefix)
                            .is_some_and(|suffix| suffix.starts_with('.'))
                })
            });
            if let Some(module) = forbidden {
                let pos = node.start_position();
                diagnostics.push(Diagnostic::new(
                    ctx.filename,
                    "imports/boundary",
                    "error",
                    "Imports",
                    format!("Import '{module}' violates an import boundary"),
                    &boundary.message,
                    pos.row + 1,
                    pos.column,
                    1.0,
                ));
            }
        }
    }
    diagnostics
}

fn module_name(path: &Path, root: &Path) -> Option<String> {
    let path = relative(path, root)?;
    let path = path.to_str()?.strip_suffix(".py")?;
    let module = path
        .strip_suffix("__init__")
        .unwrap_or(path)
        .trim_end_matches(std::path::MAIN_SEPARATOR);
    if module.is_empty() {
        return None;
    }
    Some(module.replace(std::path::MAIN_SEPARATOR, "."))
}

pub fn imports_from(root: &Path, summaries: &[FileSummary]) -> Vec<Diagnostic> {
    let graph: HashMap<_, _> = summaries
        .iter()
        .filter_map(|summary| Some((module_name(Path::new(&summary.filename), root)?, summary)))
        .collect();
    let mut seen = HashSet::new();
    let mut diagnostics = Vec::new();
    for summary in summaries.iter().filter(|file| !file.imports.is_empty()) {
        let Some(module) = module_name(Path::new(&summary.filename), root) else {
            continue;
        };
        for other in &summary.imports {
            let Some(other_file) = graph.get(other) else {
                continue;
            };
            if !other_file.imports.contains(&module)
                || module
                    .strip_prefix(other)
                    .is_some_and(|suffix| suffix.starts_with('.'))
                || other
                    .strip_prefix(&module)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            {
                continue;
            }
            let pair = if module < *other {
                (module.clone(), other.clone())
            } else {
                (other.clone(), module.clone())
            };
            if !seen.insert(pair) {
                continue;
            }
            diagnostics.push(Diagnostic::new(
                &summary.filename,
                "imports/circular",
                "error",
                "Imports",
                format!("Circular import between '{module}' and '{other}'"),
                "Break the cycle by moving shared code to a third module",
                1,
                0,
                3.0,
            ));
        }
    }
    diagnostics
}
