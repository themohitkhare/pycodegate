use super::config::strings;
use regex::Regex;
use serde_json::{Value as Json, json};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use toml::Value;

fn manifest(root: &Path) -> Value {
    fs::read_to_string(root.join("pyproject.toml"))
        .ok()
        .and_then(|text| toml::from_str(&text).ok())
        .unwrap_or_else(|| Value::Table(Default::default()))
}

fn dep_name(dep: &str) -> String {
    dep.split(|ch: char| "><=!~[;@".contains(ch) || ch.is_whitespace())
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

fn profile_dep_name(dep: &str) -> String {
    dep.split(['[', '>', '<', '=', '!'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

fn requirements(root: &Path, names: &[&str], normalize: fn(&str) -> String) -> HashSet<String> {
    let mut deps = HashSet::new();
    for name in names {
        if let Ok(text) = fs::read_to_string(root.join(name)) {
            deps.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with(['#', '-']))
                    .map(normalize),
            );
        }
    }
    deps
}

fn dependencies(root: &Path, manifest: &Value) -> HashSet<String> {
    let mut deps = requirements(
        root,
        &[
            "requirements.txt",
            "requirements-dev.txt",
            "requirements_dev.txt",
        ],
        dep_name,
    );
    let project = manifest.get("project");
    deps.extend(strings(project.and_then(|p| p.get("dependencies"))).map(dep_name));
    if let Some(groups) = project
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(Value::as_table)
    {
        for group in groups.values() {
            deps.extend(strings(Some(group)).map(dep_name));
        }
    }
    if let Some(poetry) = manifest.get("tool").and_then(|tool| tool.get("poetry")) {
        let mut add_deps = |table: &Value| {
            if let Some(deps_table) = table.get("dependencies").and_then(Value::as_table) {
                deps.extend(deps_table.keys().map(|name| name.to_lowercase()));
            }
        };
        add_deps(poetry);
        if let Some(groups) = poetry.get("group").and_then(Value::as_table) {
            groups.values().for_each(add_deps);
        }
    }
    deps
}

fn frameworks(deps: &HashSet<String>) -> Vec<&'static str> {
    let names: &[(&str, &[&str])] = &[
        (
            "django",
            &["django", "django-rest-framework", "djangorestframework"],
        ),
        ("fastapi", &["fastapi"]),
        ("flask", &["flask"]),
        ("pydantic", &["pydantic"]),
        ("sqlalchemy", &["sqlalchemy"]),
        ("celery", &["celery"]),
        ("requests", &["requests", "httpx"]),
        ("pandas", &["pandas"]),
        ("pytest", &["pytest"]),
        ("numpy", &["numpy"]),
    ];
    names
        .iter()
        .filter(|(_, triggers)| triggers.iter().any(|trigger| deps.contains(*trigger)))
        .map(|(framework, _)| *framework)
        .collect()
}

pub fn metadata(root: &Path, all_files: &[PathBuf]) -> Json {
    let manifest = manifest(root);
    let deps = dependencies(root, &manifest);
    let frameworks = frameworks(&deps);
    let framework = frameworks
        .iter()
        .copied()
        .find(|name| matches!(*name, "django" | "fastapi" | "flask"));
    let manager = [
        ("uv.lock", "uv"),
        ("poetry.lock", "poetry"),
        ("Pipfile.lock", "pipenv"),
        ("requirements.txt", "pip"),
        ("pyproject.toml", "pip"),
    ]
    .iter()
    .find(|(file, _)| root.join(file).exists())
    .map(|(_, name)| *name);
    static VERSION: OnceLock<Regex> = OnceLock::new();
    let version = manifest
        .get("project")
        .and_then(|project| project.get("requires-python"))
        .and_then(Value::as_str)
        .and_then(|text| {
            VERSION
                .get_or_init(|| Regex::new(r"\d+\.\d+").unwrap())
                .find(text)
        })
        .map(|matched| matched.as_str());
    let test_framework = ["pytest", "unittest"]
        .into_iter()
        .find(|name| deps.contains(*name));
    json!({"path": root, "framework": framework, "frameworks": frameworks, "python_version": version,
        "package_manager": manager, "test_framework": test_framework, "source_file_count": all_files.len(),
        "has_type_hints": root.join("py.typed").exists() || root.join("mypy.ini").exists()})
}

pub fn detect_profile(root: &Path) -> String {
    let manifest = manifest(root);
    let project = manifest.get("project");
    let mut deps = requirements(
        root,
        &["requirements.txt", "requirements-dev.txt"],
        profile_dep_name,
    );
    deps.extend(strings(project.and_then(|p| p.get("dependencies"))).map(profile_dep_name));
    if [
        "flask",
        "django",
        "fastapi",
        "starlette",
        "tornado",
        "aiohttp",
        "sanic",
        "bottle",
    ]
    .iter()
    .any(|pkg| deps.contains(*pkg))
    {
        return "web".into();
    }
    let has_scripts = project
        .and_then(|p| p.get("scripts"))
        .and_then(Value::as_table)
        .is_some_and(|scripts| !scripts.is_empty());
    if has_scripts
        || ["click", "typer", "fire", "cement", "cliff", "argparse"]
            .iter()
            .any(|pkg| deps.contains(*pkg))
    {
        return "cli".into();
    }
    let is_package = ["__init__.py", "src/__init__.py", "lib/__init__.py"]
        .iter()
        .any(|name| root.join(name).exists());
    let top_level_python = fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "py"))
        .take(6)
        .count();
    if manifest.get("build-system").is_some() || is_package || top_level_python > 5 {
        "library".into()
    } else {
        "script".into()
    }
}
