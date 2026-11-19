# Sharing Python syntax trees cuts CLI scan time

PyCodeGate's default CLI scans took **19.0% less wall time** across five pinned Python packages on an Apple M4 after its lint rules began sharing one syntax tree per file. The sum of per-package medians fell from **10.87 s to 8.81 s** compared with v0.5.0. On pytest, the largest workload, a scan of 253 files fell from 6.16 s to 4.96 s. With dead-code analysis disabled, the five-package total fell from 9.15 s to 7.20 s, a **21.3% reduction**. Each scan returned the same scores and findings as the release in its respective mode.

![Paired bars showing median CLI scan times for five projects. All five were faster with shared parsing. Exact values are in the following table.](shared-lint-ast.png)

| Source distribution | Python files | Default v0.5.0 | Default candidate | Time reduction | With dead-code analysis disabled, v0.5.0 → candidate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Requests 2.34.2 | 35 | 0.759 s | 0.621 s | 18.1% | 0.632 → 0.501 s |
| Flask 3.1.3 | 65 | 1.039 s | 0.855 s | 17.7% | 0.867 → 0.696 s |
| Click 8.5.1 | 76 | 1.747 s | 1.411 s | 19.2% | 1.464 → 1.148 s |
| HTTPX 0.28.1 | 60 | 1.167 s | 0.965 s | 17.4% | 0.984 → 0.792 s |
| pytest 9.2.0 | 253 | 6.157 s | 4.955 s | 19.5% | 5.202 → 4.062 s |

## What changed

In v0.5.0, five core rule sets parsed each file independently. The lint pass parsed it again to identify imports, and each active library rule set parsed it again. The candidate hands the same parsed module to these checks and to configured import boundaries. Project-wide import and structure checks still run separately.

## Measurement

The November 19, 2026 runs compared release tag `v0.5.0` (`edcf65b`) with commit `fbca0f9`. Both scanners used CPython 3.12.16 on the same Apple M4 running macOS 27.2.1. Each ran as a fresh CLI process in two configurations. The default run used `--json`, which includes Vulture dead-code analysis. The second used `--json --no-dead-code`. Wall time includes startup, discovery, enabled analysis passes, JSON output and process exit. The optional `pip-audit` executable was absent.

The harness verified the SHA-256 of each source archive, warmed each scanner once per package and mode, then timed four pairs, alternating which scanner ran first. The table gives the median of each scanner's four runs. The headline divides total time saved by the sum of the five baseline medians, so longer scans carry more weight. Default scan time fell by 17.4% to 19.5% across the five packages. Results describe this machine and warm-cache workload. [Raw default timings](shared-lint-ast-default-timings.json) · [Raw timings with dead-code analysis disabled](shared-lint-ast-timings.json) · [Pinned source archives](../scan_corpus.json)

## Reproduce the timings

Run the default-scan comparison from a checkout containing the candidate commit. For the second configuration, omit `--with-dead-code` and choose a different output filename.

```bash
uv run --frozen --python 3.12.16 python benchmarks/compare_scans.py \
  --baseline-ref v0.5.0 \
  --candidate-ref fbca0f90a2487ca8cbd9ce8fba1da5833aba8035 \
  --with-dead-code --output /tmp/shared-lint-ast-default-timings.json
```

## Compatibility across 29 packages

The release and candidate also scanned the same **10,338 Python files** across 29 PyPI source distributions with dead-code analysis disabled. Both reported **19,388 findings**, and the per-package snapshots matched byte for byte. Each snapshot includes the package version, score, file count, finding count and a digest of the CLI JSON. The digest covers rule IDs, messages, help text, severities, locations and project metadata. Paths are project-relative, diagnostic order is normalized, and version and elapsed time are omitted. This checks whether the optimization changed reported results. Assessing whether those findings are correct requires labeled examples. [Full corpus snapshot](shared-lint-ast-corpus.json)

We replayed all 29 recorded package versions from freshly extracted archives and reproduced every digest. To repeat the check for the candidate, run these commands with Python 3.12.16 and the optional `pip-audit` executable absent from PATH.

```bash
uv run --frozen --python 3.12.16 python benchmarks/run_corpus.py \
  --replay benchmarks/results/shared-lint-ast-corpus.json \
  --snapshot /tmp/pycodegate-corpus-replay.json
diff -u benchmarks/results/shared-lint-ast-corpus.json /tmp/pycodegate-corpus-replay.json
```
