use crate::ScanResult;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn counts(result: &ScanResult) -> (usize, usize) {
    let errors = result
        .diagnostics
        .iter()
        .filter(|d| d.severity == "error")
        .count();
    (errors, result.diagnostics.len() - errors)
}

pub fn json(result: &ScanResult) -> Value {
    let (errors, warnings) = counts(result);
    let mut project = serde_json::Map::new();
    for field in [
        "framework",
        "python_version",
        "package_manager",
        "test_framework",
        "source_file_count",
    ] {
        project.insert(field.into(), result.project[field].clone());
    }
    json!({"version":VERSION, "path":result.path, "score":result.score,"label":result.label,
        "profile":result.profile,"errors":errors,"warnings":warnings,"elapsed_ms":result.elapsed_ms,
        "project":project,"diagnostics":result.diagnostics})
}

pub fn sarif(result: &ScanResult) -> Value {
    let mut seen = HashSet::new();
    let mut rules = Vec::new();
    let mut findings = Vec::new();
    for diagnostic in &result.diagnostics {
        if seen.insert(&diagnostic.rule) {
            rules.push(json!({"id":diagnostic.rule,"name":diagnostic.rule,
                "shortDescription":{"text":diagnostic.message},"helpUri":"","help":{"text":diagnostic.help}}));
        }
        let mut physical = json!({"artifactLocation":{"uri":diagnostic.file_path}});
        if diagnostic.line > 0 {
            physical["region"] =
                json!({"startLine":diagnostic.line,"startColumn":diagnostic.column+1});
        }
        findings.push(json!({"ruleId":diagnostic.rule,"level":diagnostic.severity,
            "message":{"text":diagnostic.message},"locations":[{"physicalLocation":physical}]}));
    }
    json!({"version":"2.1.0","$schema":"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs":[{"tool":{"driver":{"name":"PyCodeGate","version":VERSION,"rules":rules}},"results":findings}]})
}

pub fn badge(score: i64) -> String {
    let color = match score {
        90.. => "brightgreen",
        75.. => "green",
        50.. => "yellow",
        _ => "red",
    };
    format!("![pycodegate score](https://img.shields.io/badge/pycodegate-{score}%2F100-{color})")
}

pub fn terminal(result: &ScanResult, verbose: bool) -> String {
    let mut output = format!(
        "PyCodeGate v{VERSION}\nPath: {}\nProfile: {}\n",
        result.path, result.profile
    );
    for (label, key) in [
        ("Python", "python_version"),
        ("Package manager", "package_manager"),
        ("Test framework", "test_framework"),
    ] {
        if let Some(value) = result.project[key].as_str() {
            writeln!(output, "{label}: {value}").unwrap();
        }
    }
    writeln!(
        output,
        "Source files: {}\n",
        result.project["source_file_count"]
    )
    .unwrap();
    let mut groups = BTreeMap::new();
    for diagnostic in &result.diagnostics {
        let category = crate::project::parent_category(&diagnostic.category);
        groups
            .entry(category)
            .or_insert_with(BTreeMap::new)
            .entry((&diagnostic.severity, &diagnostic.rule))
            .or_insert_with(Vec::new)
            .push(diagnostic);
    }
    for (category, (earned, maximum)) in &result.category_scores {
        writeln!(output, "{category} ({earned}/{maximum})").unwrap();
        if let Some(rules) = groups.get(category) {
            for ((severity, rule), items) in rules {
                writeln!(output, "  {severity}  {rule} × {}", items.len()).unwrap();
                if verbose {
                    for item in items.iter().take(10) {
                        writeln!(output, "    {}:{}", item.file_path, item.line).unwrap();
                    }
                    if items.len() > 10 {
                        writeln!(output, "    ... and {} more", items.len() - 10).unwrap();
                    }
                }
            }
        } else {
            writeln!(output, "  All clear.").unwrap();
        }
    }
    let (errors, warnings) = counts(result);
    let files: HashSet<_> = result.diagnostics.iter().map(|d| &d.file_path).collect();
    write!(output, "\nScore: {}/100 — {}\n{errors} errors, {warnings} warnings across {} files\nCompleted in {}ms",
        result.score,result.label,files.len(),result.elapsed_ms).unwrap();
    output
}
