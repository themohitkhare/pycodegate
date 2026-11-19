# Precision benchmark

[Large-repository usefulness study](results/large-repo-study.md) compares five tagged Git projects and reviews 50 findings against their source. It includes per-project counts, the individual review decisions and commands to reproduce the sample.

A quality gate is only useful if it stays quiet on good code. This benchmark runs
PyCodeGate against the source of widely used, idiomatic PyPI packages and reports
the findings per rule. A rule that fires heavily here is a false-positive suspect.

```bash
uv run --frozen python benchmarks/run_corpus.py
uv run --frozen python benchmarks/run_corpus.py --with-dead-code
uv run --frozen python benchmarks/run_corpus.py flask django
```

Source distributions are fetched from PyPI into `benchmarks/.corpus/` (git-ignored)
and cached between runs. No GitHub access is required.

## How to read the output

The per-package table shows the score and finding count; the tail aggregates
findings by rule across the whole corpus. When triaging a rule with a high count,
open a few of the flagged files — if the pattern is idiomatic and correct, the rule
needs to be narrowed, suppressed in the relevant context (e.g. test files), or
removed. Genuine issues (a 100-branch function, `verify=False`) should remain.

The precision fixes derived from this benchmark are locked in by
`tests/test_precision.py` and the per-rule unit tests under `tests/rules/`.

## Release validation

[0.5.0 validation](results/0.5.0.md) records the Python test matrix, packaging
checks, configured boundary checks, and an exact baseline comparison across the
29-package corpus. Machine-readable results are saved alongside the report.

## Scan performance and output parity

The Rust CLI comparison includes default and lint-only timings, a five-repository diagnostic comparison and a replay of 29 pinned packages. [Rust CLI benchmark](results/rust-cli.md)

Run the comparison on a quiet machine with Git, uv, and network access. The
default compares the scanner at tag `v0.5.0` with a snapshot of the working
`src/` tree. Pass `--candidate-ref` and `--baseline-ref` to select commits.
Use the Python version recorded in a result when reproducing its timings.

```bash
uv run --frozen --python 3.12 python benchmarks/compare_scans.py --output /tmp/scan-performance.json
```

The [benchmark report](results/shared-lint-ast.md) includes a shareable chart,
raw samples and output comparisons against v0.5.0. To include the default
dead-code pass in a timing run, add `--with-dead-code`.

The [manifest](scan_corpus.json) pins five PyPI source archives by URL and
SHA-256. The runner verifies each download and extracts it into a temporary
directory. Each sample launches a fresh Python process and runs the CLI with
`--json --no-dead-code`. Both scanners use the same interpreter, dependencies,
input files, and Python hash seed. Their subprocess PATH exposes only Git,
which keeps optional network dependency auditing out of the measurements.

Each scanner gets one untimed warmup per package. The runner then collects
four measured pairs by default, alternating which scanner goes first. Wall time
covers process startup through JSON output and process exit. It excludes corpus
download, setup, and output comparison. The result includes every sample,
per-package medians, the baseline-to-candidate median ratio, scanner source
hashes, and environment details. To change the workload or repetitions, pass
`--packages requests pytest` or `--pairs 8`.

Every warmup and measured run must match the first baseline scan's JSON,
including scores, project metadata, and the full list of reported diagnostics.
The comparison sorts diagnostics and omits the version and elapsed-time fields.
A mismatch fails the command. This checks compatibility with the baseline.
Assessing the precision of the findings requires labeled examples.

To check output parity across the full corpus without collecting timings,
run the current harness against both scanner revisions using the same cached
sources and Python environment. The published run used Python 3.12.16 with
the optional `pip-audit` executable absent from PATH.

```bash
baseline_checkout=$(mktemp -d)
git worktree add --detach "$baseline_checkout" v0.5.0
PYTHONPATH="$baseline_checkout/src" uv run --frozen python benchmarks/run_corpus.py --snapshot /tmp/corpus-baseline.json
uv run --frozen python benchmarks/run_corpus.py --snapshot /tmp/corpus-candidate.json
diff -u /tmp/corpus-baseline.json /tmp/corpus-candidate.json
git worktree remove "$baseline_checkout"
```

The snapshot records each extracted distribution's name, score, source file
count, finding count, and SHA-256 of its normalized CLI JSON. Paths under the
scan root are project-relative, diagnostics retain duplicates and are sorted,
and only the scanner version and elapsed time are omitted. The full-corpus
runner reuses the source versions already present in its cache.

To reproduce a saved snapshot after new package versions have been released,
pass that snapshot to `--replay`. The runner fetches metadata for the recorded
PyPI versions, verifies each archive's SHA-256, and unpacks a fresh copy for
scanning. Verified archives are cached under `benchmarks/.corpus/.archives/`.
Replay inherits the snapshot's dead-code setting. You can pass package names
to replay a subset.

```bash
uv run --frozen python benchmarks/run_corpus.py --replay /tmp/corpus-baseline.json --snapshot /tmp/corpus-replay.json
diff -u /tmp/corpus-baseline.json /tmp/corpus-replay.json
```
