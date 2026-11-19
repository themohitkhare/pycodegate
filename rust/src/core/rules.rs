use crate::types::{Diagnostic, FileContext};
use tree_sitter::Node;

pub(super) struct Rule {
    name: &'static str,
    severity: &'static str,
    category: &'static str,
    message: &'static str,
    help: &'static str,
    cost: f64,
}

impl Rule {
    pub(super) fn emit(&self, ctx: &FileContext, node: Node, out: &mut Vec<Diagnostic>) {
        self.emit_message(ctx, node, self.message, out);
    }

    pub(super) fn emit_message(
        &self,
        ctx: &FileContext,
        node: Node,
        message: impl Into<String>,
        out: &mut Vec<Diagnostic>,
    ) {
        let position = node.start_position();
        self.emit_at(ctx, position.row + 1, position.column, message, out);
    }

    pub(super) fn emit_at(
        &self,
        ctx: &FileContext,
        line: usize,
        column: usize,
        message: impl Into<String>,
        out: &mut Vec<Diagnostic>,
    ) {
        out.push(Diagnostic::new(
            ctx.filename,
            self.name,
            self.severity,
            self.category,
            message,
            self.help,
            line,
            column,
            self.cost,
        ));
    }
}

pub(super) const NO_OS_SYSTEM: Rule = Rule {
    name: "no-os-system",
    severity: "error",
    category: "Security",
    message: "os.system() is vulnerable to shell injection",
    help: "Use subprocess.run() with a list of arguments instead",
    cost: 4.0,
};

pub(super) const NO_SUBPROCESS_SHELL: Rule = Rule {
    name: "no-subprocess-shell",
    severity: "error",
    category: "Security",
    message: "subprocess called with shell=True is a security risk",
    help: "Pass arguments as a list and remove shell=True",
    cost: 4.0,
};

pub(super) const NO_TEMPFILE_RACE: Rule = Rule {
    name: "no-tempfile-race",
    severity: "warning",
    category: "Security",
    message: "tempfile.mktemp() is deprecated and vulnerable to race conditions",
    help: "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile()",
    cost: 2.0,
};

pub(super) const NO_EVAL: Rule = Rule {
    name: "no-eval",
    severity: "error",
    category: "Security",
    message: "Avoid eval() — it executes arbitrary code",
    help: "Use ast.literal_eval() for safe parsing of literals",
    cost: 3.0,
};

pub(super) const NO_HARDCODED_SECRET: Rule = Rule {
    name: "no-hardcoded-secret",
    severity: "error",
    category: "Security",
    message: "",
    help: "Use os.environ or a .env file via python-dotenv",
    cost: 3.0,
};

pub(super) const NO_WEAK_HASH: Rule = Rule {
    name: "no-weak-hash",
    severity: "warning",
    category: "Security",
    message: "",
    help: "Use hashlib.sha256() or hashlib.sha3_256() instead",
    cost: 1.0,
};

pub(super) const NO_EXEC: Rule = Rule {
    name: "no-exec",
    severity: "error",
    category: "Security",
    message: "Avoid exec() — it executes arbitrary code",
    help: "Refactor to avoid dynamic code execution",
    cost: 3.0,
};

pub(super) const NO_PICKLE_LOAD: Rule = Rule {
    name: "no-pickle-load",
    severity: "error",
    category: "Security",
    message: "pickle.load() can execute arbitrary code on untrusted data",
    help: "Use JSON or a safe serialization format for untrusted data",
    cost: 3.0,
};

pub(super) const NO_UNSAFE_YAML_LOAD: Rule = Rule {
    name: "no-unsafe-yaml-load",
    severity: "error",
    category: "Security",
    message: "yaml.load() without Loader is unsafe — can execute arbitrary code",
    help: "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
    cost: 3.0,
};

pub(super) const NO_BARE_EXCEPT: Rule = Rule {
    name: "no-bare-except",
    severity: "error",
    category: "Correctness",
    message: "Bare except catches all exceptions including SystemExit and KeyboardInterrupt",
    help: "Catch a specific exception type, or at minimum use 'except Exception'",
    cost: 2.0,
};

pub(super) const NO_ASSERT_IN_PRODUCTION: Rule = Rule {
    name: "no-assert-in-production",
    severity: "warning",
    category: "Correctness",
    message: "assert statements are stripped with python -O flag",
    help: "Use explicit if/raise for production validation",
    cost: 1.0,
};

pub(super) const NO_MUTABLE_DEFAULT: Rule = Rule {
    name: "no-mutable-default",
    severity: "error",
    category: "Correctness",
    message: "Mutable default argument — shared across all calls",
    help: "Use None as default and create the mutable inside the function body",
    cost: 2.0,
};

pub(super) const NO_RETURN_IN_INIT: Rule = Rule {
    name: "no-return-in-init",
    severity: "error",
    category: "Correctness",
    message: "__init__ should not return a value",
    help: "Remove the return value — __init__ must return None",
    cost: 2.0,
};

pub(super) const NO_GIANT_MODULE: Rule = Rule {
    name: "no-giant-module",
    severity: "warning",
    category: "Architecture",
    message: "",
    help: "Extract related functions into separate modules",
    cost: 1.0,
};

pub(super) const NO_DEEP_NESTING: Rule = Rule {
    name: "no-deep-nesting",
    severity: "warning",
    category: "Architecture",
    message: "",
    help: "Extract nested logic into helper functions or use early returns",
    cost: 1.0,
};

pub(super) const TOO_MANY_ARGUMENTS: Rule = Rule {
    name: "too-many-arguments",
    severity: "warning",
    category: "Architecture",
    message: "",
    help: "Group related arguments into a dataclass or TypedDict",
    cost: 1.0,
};

pub(super) const NO_GOD_FUNCTION: Rule = Rule {
    name: "no-god-function",
    severity: "warning",
    category: "Architecture",
    message: "",
    help: "Break into smaller functions with single responsibilities",
    cost: 1.0,
};

pub(super) const CRITICAL_COMPLEXITY: Rule = Rule {
    name: "critical-complexity",
    severity: "error",
    category: "Complexity",
    message: "",
    help: "Break into smaller functions or simplify conditional logic",
    cost: 3.0,
};

pub(super) const HIGH_COMPLEXITY: Rule = Rule {
    name: "high-complexity",
    severity: "warning",
    category: "Complexity",
    message: "",
    help: "Break into smaller functions or simplify conditional logic",
    cost: 1.5,
};

pub(super) const NO_STRING_CONCAT_IN_LOOP: Rule = Rule {
    name: "no-string-concat-in-loop",
    severity: "warning",
    category: "Performance",
    message: "String concatenation in a loop — O(n^2) memory",
    help: "Collect items in a list and use ''.join() at the end",
    cost: 0.5,
};

pub(super) const NO_STAR_IMPORT: Rule = Rule {
    name: "no-star-import",
    severity: "warning",
    category: "Performance",
    message: "",
    help: "Import specific names instead",
    cost: 0.5,
};
