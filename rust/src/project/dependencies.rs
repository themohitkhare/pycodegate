use super::files::run;
use crate::types::Diagnostic;
use serde_json::Value;
use std::{env, fs, path::Path, process::Command, time::Duration};

fn audit(requirements: &Path) -> Option<Value> {
    let (_, bytes) = run(
        Command::new("pip-audit")
            .arg("--requirement")
            .arg(requirements)
            .args(["--format", "json", "--output", "-"]),
        Duration::from_secs(60),
    )?;
    serde_json::from_slice(&bytes).ok()
}

fn audit_project(root: &Path) -> Option<Value> {
    let path = env::var_os("PATH")?;
    if !env::split_paths(&path).any(|directory| {
        ["pip-audit", "pip-audit.exe"]
            .iter()
            .any(|name| directory.join(name).is_file())
    }) {
        return None;
    }
    for name in ["requirements.txt", "requirements.lock"] {
        let requirements = root.join(name);
        if requirements.is_file() {
            return audit(&requirements);
        }
    }
    if !root.join("pyproject.toml").is_file() {
        return None;
    }
    let (ok, export) = run(
        Command::new("uv").current_dir(root).args([
            "export",
            "--no-dev",
            "--no-editable",
            "--no-emit-project",
            "--format",
            "requirements-txt",
            "--quiet",
        ]),
        Duration::from_secs(30),
    )?;
    if !ok || export.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let temp = tempfile::tempdir().ok()?;
    let requirements = temp.path().join("requirements.txt");
    fs::write(&requirements, export).ok()?;
    audit(&requirements)
}

fn vulnerabilities(data: &Value) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for dependency in data["dependencies"].as_array().into_iter().flatten() {
        let name = dependency["name"].as_str().unwrap_or("unknown");
        let version = dependency["version"].as_str().unwrap_or("?");
        for vulnerability in dependency["vulns"].as_array().into_iter().flatten() {
            let id = vulnerability["id"].as_str().unwrap_or("unknown");
            let fixes: Vec<_> = vulnerability["fix_versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let suffix = if fixes.is_empty() {
                String::new()
            } else {
                format!(" (fix: {})", fixes.join(", "))
            };
            diagnostics.push(Diagnostic::new(
                "requirements",
                "deps/vulnerability",
                "error",
                "Dependencies",
                format!("{name}=={version} has known vulnerability {id}{suffix}"),
                format!("Upgrade {name} to a patched version"),
                0,
                0,
                3.0,
            ));
        }
    }
    diagnostics
}

pub fn check_dependencies(root: &Path) -> Vec<Diagnostic> {
    audit_project(root)
        .as_ref()
        .map(vulnerabilities)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_records_report_fixes_and_skip_clean_dependencies() {
        let records = serde_json::json!({"dependencies": [
            {"name": "clean", "version": "1", "vulns": []},
            {"name": "example", "version": "2.0", "vulns": [
                {"id": "EXAMPLE-1", "fix_versions": ["2.1", "3.0"]},
                {"id": "EXAMPLE-2", "fix_versions": []}
            ]}
        ]});
        let findings = vulnerabilities(&records);
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings[0].message,
            "example==2.0 has known vulnerability EXAMPLE-1 (fix: 2.1, 3.0)"
        );
        assert_eq!(
            findings[1].message,
            "example==2.0 has known vulnerability EXAMPLE-2"
        );
        assert_eq!(findings[0].line, 0);
        assert_eq!(findings[1].cost, 3.0);
    }
}
