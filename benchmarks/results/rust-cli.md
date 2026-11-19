# Rust CLI performance and compatibility

On an Apple M4, the Rust CLI took **1.60 seconds** across five pinned Python packages with the default checks, including Vulture. The Python CLI took **8.75 seconds** on the same workloads. That is a **5.47× speedup**, calculated from the sum of per-package medians. With Vulture disabled, scan time fell from **7.37 seconds to 0.257 seconds**, a **28.7× speedup**. The scores, project metadata and complete diagnostic contents matched in every timed pair.

| Source distribution | Files | Default Python | Default Rust | Without Vulture, Python | Without Vulture, Rust |
| --- | ---: | ---: | ---: | ---: | ---: |
| Requests 2.34.2 | 35 | 0.617 s | 0.129 s | 0.526 s | 0.035 s |
| Flask 3.1.3 | 65 | 0.845 s | 0.160 s | 0.729 s | 0.032 s |
| Click 8.5.1 | 76 | 1.403 s | 0.256 s | 1.189 s | 0.048 s |
| HTTPX 0.28.1 | 60 | 0.954 s | 0.186 s | 0.815 s | 0.032 s |
| pytest 9.2.0 | 253 | 4.928 s | 0.868 s | 4.115 s | 0.111 s |

The November 19, 2026 run compared the Python scanner at `5a0a1ed`, which already shares parsed syntax trees, with the release build of the Rust scanner at `4b3a4de`. It used macOS 27.2.1, a 10-core Apple M4, rustc 1.100.0, CPython 3.12.16 and Vulture 2.15. The harness verified each source archive by SHA-256. It launched each CLI once to warm the cache, then measured four fresh-process pairs per package and mode, alternating which CLI ran first. Timings include process startup, scanning, JSON output and exit. The harness isolated executable lookup so optional dependency auditing was disabled for both scanners. [Default samples](rust-cli-default.json) · [Samples with Vulture disabled](rust-cli-lint.json) · [Source pins](../scan_corpus.json)

## Output on larger projects

Across the five tagged Git repositories, Rust reproduced the Python release's normalized JSON for **10,113 files and 19,487 findings** with Vulture disabled. The comparison included every diagnostic's rule, severity, category, message, help text, file and line, as well as the project metadata and score. Both sides used project-relative paths and sorted diagnostics for comparison. [Repository pins and reference digests](large-repo-scan.json) · [Rust results](rust-cli-upstream.json)

| Repository | Python files | Findings | Score in both engines |
| --- | ---: | ---: | ---: |
| Django | 2,603 | 988 | 32 |
| NumPy | 492 | 1,336 | 27 |
| pandas | 1,544 | 3,245 | 20 |
| scikit-learn | 752 | 1,967 | 26 |
| Transformers | 4,722 | 11,951 | 19 |

On a separate replay of 29 source distributions, all file counts and scores matched across **10,338 files**. The normalized diagnostic outputs matched on 28 packages. In Black 26.10.1, Rust reported two additional bare exception handlers at lines 6 and 131 of `tests/data/cases/remove_except_types_parens.py`. CPython 3.12.16 skips this file because line 67 uses Python 3.14 exception syntax. CPython 3.14.10 parses it and identifies both handlers. This difference matters when interpreting results for repositories that contain syntax-version fixtures. [Python reference](shared-lint-ast-corpus.json) · [Rust corpus results](rust-cli-corpus.json)

These comparisons test execution speed and fidelity to the Python implementation. The earlier manual review examines the usefulness of the underlying rules on these repositories. [Large-repository findings review](large-repo-study.md)

## Reproduce

Use the repository root at the scanner revision above with Git, uv and the Rust toolchain available. The timing runner exits on a diagnostic or score mismatch. Omit `--with-dead-code` and choose a second output file to measure scans with Vulture disabled.

```bash
cargo build --release --locked
uv run --frozen --python 3.12.16 python benchmarks/compare_scans.py \
  --baseline-ref 5a0a1ed --candidate-binary target/release/pycodegate \
  --with-dead-code --output /tmp/pycodegate-rust-default.json
uv run --frozen --python 3.12.16 python benchmarks/run_large_repos.py \
  --workspace /tmp/pycodegate-upstream --binary target/release/pycodegate \
  --output /tmp/pycodegate-rust-upstream.json
uv run --frozen --python 3.12.16 python benchmarks/run_corpus.py \
  --binary target/release/pycodegate --replay benchmarks/results/shared-lint-ast-corpus.json \
  --snapshot /tmp/pycodegate-rust-corpus.json
```

For the large-repository replay, compare each project's `normalized_output_sha256` with the reference digest. For the package replay, compare the per-package `output_sha256` values.
