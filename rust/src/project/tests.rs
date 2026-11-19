use super::*;
use crate::{
    syntax::parse,
    types::{Diagnostic, FileContext},
};
use std::{fs, path::Path, process::Command};
use tempfile::tempdir;

fn summary(path: &str, source: &str) -> FileSummary {
    let tree = parse(source);
    FileSummary::from_source(
        &FileContext {
            filename: path,
            source,
        },
        tree.as_ref().map(|tree| tree.root_node()),
        true,
    )
}

fn finding(file: &str, rule: &str, category: &str, cost: f64) -> Diagnostic {
    Diagnostic::new(file, rule, "warning", category, "", "", 1, 0, cost)
}

#[test]
fn config_precedence_and_relative_import_boundaries() {
    let folder = tempdir().unwrap();
    let root = folder.path();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pycodegate]\nprofile='web'",
    )
    .unwrap();
    assert_eq!(load_config(root).unwrap().profile.as_deref(), Some("web"));
    fs::write(root.join("pycodegate.toml"), "[[import-boundaries]]\nfiles=['*/domain/*.py']\nforbidden=['app.infrastructure']\nmessage='Use a domain port'").unwrap();
    let config = load_config(root).unwrap();
    assert!(config.profile.is_none());
    let path = root.join("src/app/domain/service.py");
    let filename = path.to_str().unwrap();
    let source = "def load():\n    from .. import infrastructure\n    from .. import infrastructure_extra\n    from . import infrastructure\n";
    let tree = parse(source).unwrap();
    let findings = check_boundaries(
        &FileContext { filename, source },
        tree.root_node(),
        root,
        &config,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!((findings[0].line, findings[0].column), (2, 4));
    assert_eq!(findings[0].help, "Use a domain port");
    fs::write(
        root.join("pycodegate.toml"),
        "[[import-boundaries]]\nfiles=['*.py']\nforbidden=['app.*']",
    )
    .unwrap();
    assert!(
        load_config(root)
            .unwrap_err()
            .contains("dotted module names")
    );
}

#[test]
fn discovery_handles_project_optional_poetry_and_profiles() {
    let folder = tempdir().unwrap();
    let root = folder.path();
    fs::write(root.join("pyproject.toml"), "[project]\nrequires-python='>=3.11'\ndependencies=['click', 'httpx[http2]']\n[project.optional-dependencies]\ntest=['pytest']\n[tool.poetry.group.web.dependencies]\nDjango='*'\n").unwrap();
    fs::write(root.join("uv.lock"), "").unwrap();
    let project = metadata(root, &[]);
    assert_eq!(project["framework"], "django");
    assert_eq!(
        project["frameworks"],
        serde_json::json!(["django", "requests", "pytest"])
    );
    assert_eq!(project["package_manager"], "uv");
    assert_eq!(project["python_version"], "3.11");
    assert_eq!(detect_profile(root), "cli");
    fs::write(root.join("requirements-dev.txt"), "starlette>=1.0").unwrap();
    assert_eq!(detect_profile(root), "web");
}

#[test]
fn file_discovery_and_diff_preserve_unusual_names_and_skip_exclusions() {
    let folder = tempdir().unwrap();
    let root = folder.path();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(root)
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    };
    git(&["init", "-q"]);
    for name in ["production.py", "tab\tquote\".py", "ignored.py"] {
        fs::write(root.join(name), "pass\n").unwrap();
    }
    fs::create_dir(root.join("vendor")).unwrap();
    fs::write(root.join("vendor/dep.py"), "").unwrap();
    fs::write(root.join(".gitignore"), "ignored.py\n").unwrap();
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@example.org",
        "commit",
        "-qm",
        "base",
    ]);
    let full = files(root, None);
    assert_eq!(full.len(), 2);
    assert!(full.contains(&root.join("tab\tquote\".py")));
    fs::write(root.join("production.py"), "print(42)\n").unwrap();
    assert_eq!(files(root, Some("HEAD")), vec![root.join("production.py")]);
    assert_eq!(files(root, Some("missing-revision")), full);
}

#[test]
fn real_cycles_exclude_parent_packages_and_conditional_imports() {
    let files = [
        summary("pkg/__init__.py", "import pkg.a"),
        summary("pkg/a.py", "import pkg\nfrom pkg.b import run\n"),
        summary("pkg/b.py", "import pkg.a as sibling\nimport pkg.lazy\n"),
        summary("pkg/lazy.py", "def work():\n    import pkg.b\n"),
    ];
    let findings = imports_from(Path::new("."), &files);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "Circular import between 'pkg.a' and 'pkg.b'"
    );
}

#[test]
fn type_coverage_excludes_self_and_counts_all_parameter_kinds() {
    let root = tempdir().unwrap();
    let coverage = |source| {
        structure_from(root.path(), &[summary("src/model.py", source)])
            .into_iter()
            .find(|finding| finding.rule == "structure/low-type-coverage")
    };
    assert_eq!(
        coverage("def method(self: Model, x): pass")
            .unwrap()
            .message,
        "Only 0% of functions have type annotations (< 50%)"
    );
    for source in [
        "def f(x: str, /): pass",
        "def f(*xs: int): pass",
        "def f(**kwargs: int): pass",
        "def f(*, x: int = 0): pass",
        "async def f() -> None: pass",
    ] {
        assert!(coverage(source).is_none(), "{source}");
    }
}

#[test]
fn filter_and_score_observe_profile_custom_caps_and_test_roots() {
    let root = Path::new("/work/tests/example");
    let mut findings = vec![
        finding(
            "/work/tests/example/app.py",
            "no-assert-in-production",
            "Correctness",
            1.0,
        ),
        finding(
            "/work/tests/example/tests/example.py",
            "no-assert-in-production",
            "Correctness",
            1.0,
        ),
        finding(
            "/work/tests/example/cli.py",
            "no-os-system",
            "Security",
            3.0,
        ),
        finding(
            "/work/tests/example/generated/example.py",
            "boundary",
            "Imports",
            1.0,
        ),
        finding("/work/tests/example/service.py", "example", "Requests", 3.0),
    ];
    let mut config = Config::default();
    config
        .per_file_suppress
        .insert("generated/*".into(), vec!["boundary".into()]);
    config.max_deduction.insert("security".into(), 1);
    filter(&mut findings, root, &config, "cli");
    assert_eq!(findings.len(), 2);
    assert_eq!(score(&findings, &config, "cli").0, 98);
    assert_eq!(
        category_breakdown(&findings, &config, "cli")["Security"],
        (0, 1)
    );
    assert_eq!(
        score(
            &[finding("app.py", "example", "Performance", 0.5)],
            &config,
            "cli"
        )
        .0,
        100
    );
}
