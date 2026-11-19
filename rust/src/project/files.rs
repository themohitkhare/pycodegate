use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Seek},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;
use walkdir::WalkDir;

pub(super) fn run(command: &mut Command, timeout: Duration) -> Option<(bool, Vec<u8>)> {
    let mut capture: File = tempfile::tempfile().ok()?;
    let output = capture.try_clone().ok()?;
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output)
        .spawn()
        .ok()?;
    let status = match child.wait_timeout(timeout) {
        Ok(Some(status)) => status,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    capture.rewind().ok()?;
    let mut bytes = Vec::new();
    capture.read_to_end(&mut bytes).ok()?;
    Some((status.success(), bytes))
}

fn excluded(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    matches!(
        name,
        ".venv"
            | "venv"
            | "env"
            | ".env"
            | "node_modules"
            | "__pycache__"
            | ".git"
            | ".hg"
            | ".svn"
            | "dist"
            | "build"
            | ".eggs"
            | ".tox"
            | ".nox"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".ruff_cache"
            | "htmlcov"
            | "site-packages"
            | "migrations"
            | "examples"
            | "example"
            | "docs"
            | "docs_src"
            | "vendor"
            | "vendored"
            | "_vendor"
            | "third_party"
    ) || name.ends_with(".egg-info")
}

fn joined(root: &Path, path: &Path) -> PathBuf {
    root.join(path)
        .components()
        .filter(|component| *component != std::path::Component::CurDir)
        .collect()
}

fn git_paths(root: &Path, args: &[&str]) -> Option<Vec<PathBuf>> {
    let (ok, output) = run(
        Command::new("git").current_dir(root).args(args),
        Duration::from_secs(10),
    )?;
    if !ok {
        return None;
    }
    Some(
        output
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(|path| {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    PathBuf::from(OsStr::from_bytes(path))
                }
                #[cfg(not(unix))]
                {
                    PathBuf::from(String::from_utf8_lossy(path).as_ref())
                }
            })
            .collect(),
    )
}

pub fn files(root: &Path, diff: Option<&str>) -> Vec<PathBuf> {
    if let Some(base) = diff.filter(|base| !base.is_empty())
        && let Some(paths) = git_paths(
            root,
            &[
                "diff",
                "--relative",
                "--name-only",
                "-z",
                "--diff-filter=ACMR",
                "--end-of-options",
                base,
                "--",
                "*.py",
            ],
        )
    {
        return paths.iter().map(|path| joined(root, path)).collect();
    }
    if let Some(paths) = git_paths(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.py",
        ],
    ) && !paths.is_empty()
    {
        return paths
            .into_iter()
            .filter(|path| !path.iter().any(excluded))
            .map(|path| joined(root, &path))
            .collect();
    }
    walk_python_files(root)
}

pub fn walk_python_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| entry.depth() == 0 || !excluded(entry.file_name()))
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.depth() > 0
                && !entry.file_type().is_dir()
                && entry.path().extension().is_some_and(|ext| ext == "py")
        })
        .filter_map(|entry| Some(joined(root, entry.path().strip_prefix(root).ok()?)))
        .collect()
}

pub(super) fn relative(path: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel.into());
    }
    if root == Path::new(".") && path.is_relative() {
        return Some(path.into());
    }
    let resolve = |path: &Path| {
        path.canonicalize()
            .or_else(|_| std::path::absolute(path))
            .ok()
    };
    resolve(path)?
        .strip_prefix(resolve(root)?)
        .ok()
        .map(Path::to_path_buf)
}

fn resolve(path: &Path) -> Option<PathBuf> {
    if let Ok(resolved) = path.canonicalize() {
        return Some(resolved);
    }
    let absolute = std::path::absolute(path).ok()?;
    let (parent, mut normalized) = absolute
        .ancestors()
        .find_map(|parent| Some((parent, parent.canonicalize().ok()?)))?;
    for part in absolute.strip_prefix(parent).ok()?.components() {
        if part == std::path::Component::ParentDir {
            normalized.pop();
        } else {
            normalized.push(part);
        }
    }
    Some(normalized)
}

pub(super) fn resolved_relative(path: &Path, root: &Path) -> Option<PathBuf> {
    resolve(path)?
        .strip_prefix(resolve(root)?)
        .ok()
        .map(Path::to_path_buf)
}

pub(super) fn pattern_matches(pattern: &str, path: &str) -> bool {
    // Python fnmatch treats every run of stars identically, including across directories.
    let mut glob = String::new();
    for ch in pattern.chars() {
        if ch != '*' || !glob.ends_with('*') {
            glob.push(ch);
        }
    }
    glob::Pattern::new(&glob).is_ok_and(|pattern| pattern.matches(path))
}
