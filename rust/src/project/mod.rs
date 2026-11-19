mod config;
mod dependencies;
mod discovery;
mod files;
mod imports;
mod scoring;
mod structure;

pub use config::{Config, ImportBoundary, load_config};
pub use dependencies::check_dependencies;
pub use discovery::{detect_profile, metadata};
pub use files::{files, walk_python_files};
pub use imports::{check_boundaries, imports_from};
pub use scoring::{category_breakdown, filter, parent_category, score};
pub use structure::{FileSummary, structure_from};

#[cfg(test)]
mod tests;
