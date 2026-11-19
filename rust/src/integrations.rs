use crate::types::Diagnostic;
use serde::Deserialize;
use std::{
    env,
    io::{ErrorKind, Seek},
    path::Path,
    process::Command,
};

const VULTURE_ADAPTER: &str = include_str!("../support/vulture_adapter.py");

#[derive(Deserialize)]
struct Unused {
    path: String,
    kind: String,
    name: String,
    line: usize,
    confidence: u8,
}

pub fn dead_code(root: &Path) -> Result<Vec<Diagnostic>, String> {
    let paths = crate::project::walk_python_files(root);
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = tempfile::tempfile().map_err(|error| error.to_string())?;
    serde_json::to_writer(&mut input, &paths).map_err(|error| error.to_string())?;
    input.rewind().map_err(|error| error.to_string())?;
    let interpreter = env::var_os("PYCODEGATE_PYTHON").unwrap_or_else(|| "python3".into());
    let output = match Command::new(interpreter)
        .args(["-I", "-c", VULTURE_ADAPTER])
        .stdin(input)
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            eprintln!("pycodegate: dead-code analysis skipped (Python with Vulture unavailable)");
            return Ok(Vec::new());
        }
        Err(error) => return Err(error.to_string()),
    };
    if output.status.code() == Some(80) {
        eprintln!(
            "pycodegate: dead-code analysis skipped (Vulture unavailable in selected Python)"
        );
        return Ok(Vec::new());
    }
    if !output.status.success() {
        return Err(format!(
            "Vulture failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let unused: Vec<Unused> = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    Ok(unused
        .into_iter()
        .map(|item| {
            Diagnostic::new(
                &item.path,
                "dead-code",
                "warning",
                "Dead Code",
                format!(
                    "Unused {}: '{}' ({}% confidence)",
                    item.kind, item.name, item.confidence
                ),
                "Remove this dead code or add it to a vulture whitelist",
                item.line,
                0,
                0.5,
            )
        })
        .collect())
}
