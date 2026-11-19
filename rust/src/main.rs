use clap::Parser;
use pycodegate::{Options, diagnose, output};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

/// Diagnose your Python project's health.
#[derive(Parser)]
#[command(name = "pycodegate", version, disable_version_flag = true)]
struct Cli {
    #[arg(default_value = ".")]
    directory: PathBuf,
    #[arg(short='v',long,action=clap::ArgAction::Version)]
    version: Option<bool>,
    /// Enable lint checks (default).
    #[arg(long, overrides_with = "no_lint")]
    lint: bool,
    /// Disable lint checks.
    #[arg(long, overrides_with = "lint")]
    no_lint: bool,
    /// Enable Vulture dead-code detection (default).
    #[arg(long, overrides_with = "no_dead_code")]
    dead_code: bool,
    /// Disable Vulture dead-code detection.
    #[arg(long, overrides_with = "dead_code")]
    no_dead_code: bool,
    /// Show file locations for each rule.
    #[arg(long)]
    verbose: bool,
    /// Print only the numeric score.
    #[arg(long)]
    score: bool,
    /// Print results as JSON.
    #[arg(long)]
    json: bool,
    /// Scan files changed against a Git base.
    #[arg(long, value_name = "BASE")]
    diff: Option<String>,
    /// Exit 1 when findings reach the specified severity.
    #[arg(long,default_value="none",value_parser=["error","warning","none"])]
    fail_on: String,
    /// Apply Ruff fixes before scanning.
    #[arg(long)]
    fix: bool,
    /// Override the detected project profile.
    #[arg(long,value_parser=["cli","web","library","script"])]
    profile: Option<String>,
    /// Print a shields.io badge.
    #[arg(long)]
    badge: bool,
    /// Print the GitHub Actions badge workflow.
    #[arg(long)]
    ci: bool,
    /// Install a Git pre-commit score check.
    #[arg(long)]
    pre_commit: bool,
    /// Exit 1 if the score falls below this value.
    #[arg(long, allow_hyphen_values = true)]
    min_score: Option<i64>,
    /// Print a SARIF 2.1.0 report.
    #[arg(long)]
    sarif: bool,
}

fn install_hook(root: &Path, minimum: i64) -> io::Result<String> {
    let dir = root.join(".git/hooks");
    if !dir.is_dir() {
        return Ok("Error: not a git repository".into());
    }
    let path = dir.join("pre-commit");
    let contents =
        include_str!("../support/pre-commit.sh").replace("@MIN_SCORE@", &minimum.to_string());
    let action = match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(contents.as_bytes())?;
            "Installed"
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if !fs::read_to_string(&path)?
                .lines()
                .any(|line| line == "# pycodegate pre-commit hook")
            {
                return Ok(format!(
                    "A pre-commit hook already exists at {}. Leaving it untouched — add `pycodegate . --score` to it manually, or use the pre-commit framework.",
                    path.display()
                ));
            }
            fs::write(&path, contents)?;
            "Updated"
        }
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(format!(
        "{action} pre-commit hook at {} (min-score: {minimum})",
        path.display()
    ))
}

fn apply_fix(root: &Path) {
    match Command::new("ruff")
        .args(["check", "--fix", "--"])
        .arg(root)
        .output()
    {
        Ok(output) => {
            let text = format!(
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let found = regex::Regex::new(r"(\d+) fixed|Fixed (\d+)")
                .unwrap()
                .captures(&text);
            let count = found
                .as_ref()
                .and_then(|cap| cap.get(1).or(cap.get(2)))
                .map(|m| m.as_str())
                .unwrap_or("0");
            eprintln!("Fixed {count} issues via ruff");
        }
        Err(e) => eprintln!("Skipping Ruff fixes: {e}"),
    }
}

fn run(args: Cli) -> Result<ExitCode, String> {
    if !args.directory.exists() {
        eprintln!("Path does not exist: {}", args.directory.display());
        return Ok(ExitCode::from(2));
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    let (rendered, status) = if args.ci {
        (
            include_str!("../support/ci.yml").trim_end().to_owned(),
            ExitCode::SUCCESS,
        )
    } else if args.pre_commit {
        (
            install_hook(&args.directory, args.min_score.unwrap_or(50))
                .map_err(|e| e.to_string())?,
            ExitCode::SUCCESS,
        )
    } else {
        if args.fix {
            apply_fix(&args.directory);
        }
        let options = Options {
            no_lint: args.no_lint,
            no_dead_code: args.no_dead_code,
            profile: args.profile,
            diff_base: args.diff,
        };
        let result = diagnose(&args.directory, &options)?;
        let text = if args.badge {
            output::badge(result.score)
        } else if args.sarif {
            serde_json::to_string_pretty(&output::sarif(&result)).map_err(|e| e.to_string())?
        } else if args.json {
            serde_json::to_string_pretty(&output::json(&result)).map_err(|e| e.to_string())?
        } else if args.score {
            result.score.to_string()
        } else {
            output::terminal(&result, args.verbose)
        };
        let failed = match args.fail_on.as_str() {
            "warning" => !result.diagnostics.is_empty(),
            "error" => result
                .diagnostics
                .iter()
                .any(|diag| diag.severity == "error"),
            _ => false,
        };
        let below = args.min_score.filter(|minimum| result.score < *minimum);
        if let Some(minimum) = below.filter(|_| !failed) {
            eprintln!(
                "pycodegate: score {} is below minimum {minimum}",
                result.score
            );
        }
        (
            text,
            if failed || below.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            },
        )
    };
    if let Err(error) = writeln!(out, "{rendered}").and_then(|()| out.flush())
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(error.to_string());
    }
    Ok(status)
}

fn main() -> ExitCode {
    run(Cli::parse()).unwrap_or_else(|error| {
        eprintln!("pycodegate: {error}");
        ExitCode::FAILURE
    })
}
