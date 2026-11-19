use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

use super::{
    Config,
    files::{pattern_matches, resolved_relative},
};
use crate::types::Diagnostic;

const CATEGORIES: &[(&str, i64)] = &[
    ("Security", 21),
    ("Correctness", 18),
    ("Complexity", 14),
    ("Architecture", 14),
    ("Performance", 9),
    ("Structure", 9),
    ("Imports", 5),
    ("Dependencies", 5),
    ("Dead Code", 5),
];

const TEST_RULES: &[&str] = &[
    "no-assert-in-production",
    "no-god-function",
    "no-giant-module",
    "no-deep-nesting",
    "too-many-arguments",
    "high-complexity",
    "critical-complexity",
    "structure/large-file",
    "no-hardcoded-secret",
    "no-weak-hash",
    "no-pickle-load",
    "no-string-concat-in-loop",
];

pub fn filter(diagnostics: &mut Vec<Diagnostic>, root: &Path, config: &Config, profile: &str) {
    let profile_ignored: &[&str] = match profile {
        "cli" => &["no-os-system", "no-subprocess-shell"],
        "script" => &["structure/no-tests", "structure/no-license"],
        _ => &[],
    };
    let mut paths = HashMap::new();
    diagnostics.retain(|diagnostic| {
        let rule = diagnostic.rule.as_str();
        if profile_ignored.contains(&rule)
            || config.ignore_rules.iter().any(|ignored| ignored == rule)
        {
            return false;
        }
        let suppress_in_tests = TEST_RULES.contains(&rule);
        if !suppress_in_tests
            && config.ignore_files.is_empty()
            && config.per_file_suppress.is_empty()
        {
            return true;
        }
        let relative = paths
            .entry(diagnostic.file_path.clone())
            .or_insert_with(|| {
                let path = Path::new(&diagnostic.file_path);
                resolved_relative(path, root).unwrap_or_else(|| path.to_path_buf())
            });
        if suppress_in_tests && is_test_file(relative) {
            return false;
        }
        let matches = |pattern: &str| {
            pattern_matches(pattern, &relative.to_string_lossy())
                || pattern_matches(pattern, &diagnostic.file_path)
        };
        !config.ignore_files.iter().any(|pattern| matches(pattern))
            && !config.per_file_suppress.iter().any(|(pattern, rules)| {
                rules.iter().any(|ignored| ignored == rule) && matches(pattern)
            })
    });
}

fn is_test_file(path: &Path) -> bool {
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    path.file_name().is_some_and(|name| name == "conftest.py")
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || path.iter().any(|part| part == "tests" || part == "test")
}

fn caps(config: &Config, profile: &str) -> BTreeMap<&'static str, i64> {
    let mut caps: BTreeMap<_, _> = CATEGORIES.iter().copied().collect();
    match profile {
        "cli" => {
            caps.insert("Security", 15);
        }
        "script" => {
            caps.insert("Structure", 5);
        }
        _ => {}
    }
    for (key, value) in &config.max_deduction {
        if let Some((_, cap)) = caps
            .iter_mut()
            .find(|(category, _)| category.eq_ignore_ascii_case(key))
        {
            *cap = (*value).clamp(0, 100);
        }
    }
    caps
}

pub fn parent_category(name: &str) -> &str {
    match name {
        "Django" | "Flask" | "SQLAlchemy" | "Requests" => "Security",
        "FastAPI" | "Pydantic" | "Celery" | "Logging" | "Pandas" | "Pytest" | "NumPy" => {
            "Correctness"
        }
        other => other,
    }
}

fn sum_precisely(numbers: impl Iterator<Item = f64>) -> f64 {
    let mut sum: f64 = 0.0;
    let mut remainder = 0.0;
    for number in numbers {
        let next = sum + number;
        remainder += if sum.abs() >= number.abs() {
            (sum - next) + number
        } else {
            (number - next) + sum
        };
        sum = next;
    }
    sum + remainder
}

fn deductions<'a>(
    diagnostics: &'a [Diagnostic],
    caps: &BTreeMap<&str, i64>,
) -> HashMap<&'a str, f64> {
    let mut categories: HashMap<_, Vec<_>> = HashMap::new();
    for diagnostic in diagnostics {
        categories
            .entry(parent_category(&diagnostic.category))
            .or_default()
            .push(diagnostic.cost);
    }
    categories
        .into_iter()
        .map(|(category, mut costs)| {
            costs.sort_unstable_by(|left, right| right.total_cmp(left));
            let total = sum_precisely(
                costs
                    .into_iter()
                    .enumerate()
                    .map(|(index, cost)| if index < 3 { cost } else { 0.1 * cost }),
            );
            (
                category,
                total.min(*caps.get(category).unwrap_or(&10) as f64),
            )
        })
        .collect()
}

pub fn score(diagnostics: &[Diagnostic], config: &Config, profile: &str) -> (i64, &'static str) {
    let deductions = deductions(diagnostics, &caps(config, profile));
    let value = (100.0 - sum_precisely(deductions.into_values()))
        .round_ties_even()
        .clamp(0.0, 100.0) as i64;
    let label = match value {
        90.. => "Excellent",
        75.. => "Great",
        50.. => "Needs work",
        _ => "Critical",
    };
    (value, label)
}

pub fn category_breakdown(
    diagnostics: &[Diagnostic],
    config: &Config,
    profile: &str,
) -> BTreeMap<&'static str, (i64, i64)> {
    let caps = caps(config, profile);
    let deductions = deductions(diagnostics, &caps);
    caps.into_iter()
        .map(|(name, max)| {
            let deducted = deductions
                .get(name)
                .copied()
                .unwrap_or(0.0)
                .round_ties_even() as i64;
            (name, (max - deducted, max))
        })
        .collect()
}
