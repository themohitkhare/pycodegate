//! Native project scanner for Python source trees.
pub mod core;
mod integrations;
pub mod libraries;
pub mod output;
pub mod project;
pub mod syntax;
pub mod types;

use rayon::prelude::*;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};
use types::{Diagnostic, FileContext};

pub use types::{Options, ScanResult};

fn scan_file(
    path: &Path,
    root: &Path,
    config: &project::Config,
    lint: bool,
) -> (project::FileSummary, Vec<Diagnostic>) {
    let filename = path.to_string_lossy();
    let Ok(bytes) = fs::read(path) else {
        return (
            project::FileSummary::from_source(
                &FileContext {
                    filename: &filename,
                    source: "",
                },
                None,
                false,
            ),
            Vec::new(),
        );
    };
    let decoded = std::str::from_utf8(&bytes);
    let valid_utf8 = decoded.is_ok();
    let source: std::borrow::Cow<'_, str> = match decoded {
        Ok(text) => text.into(),
        Err(_) => bytes
            .utf8_chunks()
            .map(|chunk| chunk.valid())
            .collect::<String>()
            .into(),
    };
    let source = if source.contains('\r') {
        source.replace("\r\n", "\n").replace('\r', "\n").into()
    } else {
        source
    };
    let tree = syntax::parse(&source);
    let ctx = FileContext {
        filename: &filename,
        source: &source,
    };
    let node = tree.as_ref().map(|t| t.root_node());
    let mut findings = Vec::new();
    if let Some(node) = node.filter(|_| lint) {
        core::check(&ctx, node, &mut findings);
        findings.extend(project::check_boundaries(&ctx, node, root, config));
        libraries::check(&ctx, node, &syntax::imports(&ctx, node), &mut findings);
    }
    (
        project::FileSummary::from_source(&ctx, node, valid_utf8),
        findings,
    )
}

pub fn diagnose(root: &Path, options: &Options) -> Result<ScanResult, String> {
    if !root.is_dir() {
        return Err(format!("{} is not a directory", root.display()));
    }
    let start = Instant::now();
    let config = project::load_config(root)?;
    let profile = options
        .profile
        .as_ref()
        .or(config.profile.as_ref())
        .filter(|p| matches!(p.as_str(), "cli" | "library" | "web" | "script"))
        .cloned()
        .unwrap_or_else(|| project::detect_profile(root));
    let all = project::files(root, None);
    let metadata = project::metadata(root, &all);
    let changed: Vec<PathBuf>;
    let paths = if options.diff_base.is_some() {
        changed = project::files(root, options.diff_base.as_deref());
        &changed
    } else {
        &all
    };
    let (diagnostics, dependencies) = rayon::join(
        || analyze_sources(paths, root, &config, options),
        || project::check_dependencies(root),
    );
    let mut diagnostics = diagnostics?;
    diagnostics.extend(dependencies);
    project::filter(&mut diagnostics, root, &config, &profile);
    let (score, label) = project::score(&diagnostics, &config, &profile);
    let category_scores = project::category_breakdown(&diagnostics, &config, &profile);
    Ok(ScanResult {
        path: root.display().to_string(),
        score,
        label,
        profile,
        project: metadata,
        diagnostics,
        elapsed_ms: start.elapsed().as_millis(),
        category_scores,
    })
}

fn analyze_sources(
    paths: &[PathBuf],
    root: &Path,
    config: &project::Config,
    options: &Options,
) -> Result<Vec<Diagnostic>, String> {
    let (scans, unused) = rayon::join(
        || {
            paths
                .par_iter()
                .map(|path| scan_file(path, root, config, !options.no_lint))
                .collect::<Vec<_>>()
        },
        || {
            if options.no_dead_code {
                Ok(Vec::new())
            } else {
                integrations::dead_code(root)
            }
        },
    );
    let (summaries, groups): (Vec<_>, Vec<_>) = scans.into_iter().unzip();
    let mut findings: Vec<_> = groups.into_iter().flatten().collect();
    findings.extend(unused?);
    if !paths.is_empty() {
        findings.extend(project::imports_from(root, &summaries));
        if !options.no_lint {
            findings.extend(project::structure_from(root, &summaries));
        }
    }
    Ok(findings)
}
