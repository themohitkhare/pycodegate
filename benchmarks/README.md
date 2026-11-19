# Precision benchmark

A quality gate is only useful if it stays quiet on good code. This benchmark runs
PyCodeGate against the source of widely used, idiomatic PyPI packages and reports
the findings per rule. A rule that fires heavily here is a false-positive suspect.

```bash
python benchmarks/run_corpus.py                 # default corpus, lint only
python benchmarks/run_corpus.py --with-dead-code
python benchmarks/run_corpus.py flask django    # a custom package list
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

Run the comparison on a quiet machine with Git, uv, and network access. The
default compares the scanner at tag `v0.5.0` with a snapshot of the working
`src/` tree. Pass `--candidate-ref` and `--baseline-ref` to select commits.
Use the Python version recorded in a result when reproducing its timings.

```bash
uv run --frozen --python 3.12 python benchmarks/compare_scans.py --output /tmp/scan-performance.json
```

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
