use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use tree_sitter::Node;

pub struct FileContext<'a> {
    pub source: &'a str,
    pub filename: &'a str,
}

impl<'a> FileContext<'a> {
    pub fn text(&self, node: Node<'_>) -> &'a str {
        &self.source[node.byte_range()]
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diagnostic {
    pub rule: String,
    pub severity: String,
    pub category: String,
    pub message: String,
    pub help: String,
    pub file_path: String,
    pub line: usize,
    #[serde(skip_serializing)]
    pub column: usize,
    #[serde(skip_serializing)]
    pub cost: f64,
}

impl Diagnostic {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        filename: &str,
        rule: &str,
        severity: &str,
        category: &str,
        message: impl Into<String>,
        help: impl Into<String>,
        line: usize,
        column: usize,
        cost: f64,
    ) -> Self {
        Self {
            file_path: filename.into(),
            rule: rule.into(),
            severity: severity.into(),
            category: category.into(),
            message: message.into(),
            help: help.into(),
            line,
            column,
            cost,
        }
    }
}

#[derive(Default)]
pub struct Options {
    pub no_lint: bool,
    pub no_dead_code: bool,
    pub profile: Option<String>,
    pub diff_base: Option<String>,
}

pub struct ScanResult {
    pub path: String,
    pub score: i64,
    pub label: &'static str,
    pub profile: String,
    pub project: Value,
    pub diagnostics: Vec<Diagnostic>,
    pub elapsed_ms: u128,
    pub category_scores: BTreeMap<&'static str, (i64, i64)>,
}
