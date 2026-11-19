"""Precision benchmark: run pycodegate against a corpus of respected PyPI packages.

A quality gate lives and dies by precision. This harness downloads the source
distributions of widely used, idiomatic Python packages and runs pycodegate over
each, aggregating findings by rule. Any rule that lights up heavily on well-written
code is a false-positive suspect.

Usage:
    python benchmarks/run_corpus.py            # default corpus, lint only
    python benchmarks/run_corpus.py --with-dead-code
    python benchmarks/run_corpus.py flask django sqlalchemy   # custom package list

The corpus is fetched from PyPI (no GitHub needed) into benchmarks/.corpus/ and
cached between runs. Nothing here is imported by the package itself.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

DEFAULT_CORPUS = [
    "requests",
    "flask",
    "click",
    "rich",
    "httpx",
    "sqlalchemy",
    "fastapi",
    "starlette",
    "pydantic",
    "jinja2",
    "werkzeug",
    "urllib3",
    "django",
    "celery",
    "black",
    "isort",
    "pytest",
    "attrs",
    "typer",
    "pyyaml",
    "redis",
    "scrapy",
    "beautifulsoup4",
    "loguru",
    "pandas",
    "numpy",
    "pillow",
    "tornado",
    "aiohttp",
]

CORPUS_DIR = Path(__file__).parent / ".corpus"


def _sdist(pkg: str, version: str | None = None) -> dict | None:
    package = urllib.parse.quote(pkg, safe="")
    release = "/" + urllib.parse.quote(version, safe="") if version else ""
    with urllib.request.urlopen(
        f"https://pypi.org/pypi/{package}{release}/json", timeout=30
    ) as response:
        data = json.load(response)
    return next((entry for entry in data["urls"] if entry["packagetype"] == "sdist"), None)


def _verified_archive(entry: dict) -> bytes:
    checksum = entry["digests"]["sha256"]
    cache = CORPUS_DIR / ".archives" / checksum / Path(entry["filename"]).name
    if cache.is_file():
        blob = cache.read_bytes()
        if hashlib.sha256(blob).hexdigest() == checksum:
            return blob
    with urllib.request.urlopen(entry["url"], timeout=120) as response:
        blob = response.read()
    if hashlib.sha256(blob).hexdigest() != checksum:
        raise ValueError(f"PyPI checksum mismatch for {entry['filename']}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache.parent) as directory:
        staging = Path(directory) / "download"
        staging.write_bytes(blob)
        staging.replace(cache)
    return blob


def _extract(entry: dict, dest: Path) -> None:
    filename = entry["filename"]
    blob = _verified_archive(entry)
    if filename.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
            archive.extractall(dest, filter="data")
    elif filename.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            archive.extractall(dest)
    else:
        raise ValueError(f"Unsupported source archive {filename}")


def _fetch(pkg: str) -> Path | None:
    dest = CORPUS_DIR / pkg
    if dest.exists():
        return dest
    entry = _sdist(pkg)
    if not entry:
        print(f"  no sdist for {pkg}", file=sys.stderr)
        return None
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CORPUS_DIR) as directory:
        staged = Path(directory) / "source"
        _extract(entry, staged)
        try:
            staged.rename(dest)
        except OSError:
            if not dest.is_dir():
                raise
    return dest


def _replay(distribution: str, pkg: str, scratch: Path) -> Path:
    version = distribution.rsplit("-", 1)[-1]
    entry = _sdist(pkg, version)
    if entry is None:
        raise ValueError(f"No source distribution for {pkg} version {version}")
    unpacked = Path(tempfile.mkdtemp(dir=scratch))
    _extract(entry, unpacked)
    roots = [directory.name for directory in unpacked.iterdir() if directory.is_dir()]
    if roots != [distribution]:
        raise ValueError(f"Expected {distribution} in {entry['filename']}, found {roots}")
    return unpacked


def _source_root(pkg_dir: Path) -> Path:
    candidates = [
        parent
        for parent in pkg_dir.rglob("*")
        if parent.is_dir() and (parent / "pyproject.toml").exists()
    ]
    return min(candidates, key=lambda p: len(p.parts)) if candidates else pkg_dir


def _scan(root: Path, with_dead_code: bool, binary: Path | None = None) -> dict:
    executable = (
        [str(binary.resolve(strict=True))] if binary else [sys.executable, "-m", "pycodegate"]
    )
    cmd = [*executable, str(root), "--json"]
    if not with_dead_code:
        cmd.append("--no-dead-code")
    out = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=600,
        check=True,
        env={**os.environ, "PYTHONHASHSEED": "0", "PYCODEGATE_PYTHON": sys.executable},
    )
    return json.loads(out.stdout)


def _snapshot(data: dict, root: Path, package_dir: Path) -> dict:
    distributions = [path.name for path in package_dir.iterdir() if path.is_dir()]
    if len(distributions) != 1:
        raise ValueError(f"Expected one extracted distribution in {package_dir}")
    normalized = {key: value for key, value in data.items() if key not in {"version", "elapsed_ms"}}
    normalized["path"] = Path(data["path"]).relative_to(root).as_posix()
    diagnostics = []
    for diagnostic in data["diagnostics"]:
        path = Path(diagnostic["file_path"])
        if path.is_relative_to(root):
            path = path.relative_to(root)
        diagnostics.append({**diagnostic, "file_path": path.as_posix()})
    normalized["diagnostics"] = sorted(diagnostics, key=lambda row: json.dumps(row, sort_keys=True))
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True).encode()).hexdigest()
    return {
        "source_distribution": distributions[0],
        "score": data["score"],
        "files": data["project"]["source_file_count"],
        "findings": len(diagnostics),
        "output_sha256": digest,
    }


def _run(args, recorded: dict, scratch: Path) -> None:
    rule_counts: Counter[str] = Counter()
    scores: list[int] = []
    snapshots = {}
    print(f"{'package':16s} {'score':>5}  {'files':>6}  findings")
    for pkg in args.packages:
        pkg_dir = (
            _replay(recorded[pkg]["source_distribution"], pkg, scratch)
            if args.replay
            else _fetch(pkg)
        )
        if pkg_dir is None:
            if args.snapshot:
                raise ValueError(f"No source distribution available for {pkg}")
            continue
        root = _source_root(pkg_dir).resolve()
        data = _scan(root, args.with_dead_code, args.binary)
        if args.snapshot:
            snapshots[pkg] = _snapshot(data, root, pkg_dir)
        scores.append(data["score"])
        for diag in data["diagnostics"]:
            rule_counts[diag["rule"]] += 1
        files = data["project"]["source_file_count"]
        print(f"{pkg:16s} {data['score']:>5}  {files:>6}  {len(data['diagnostics'])}")

    print(f"\nmean score: {sum(scores) / len(scores):.1f}" if scores else "no results")
    print("\nfindings by rule:")
    for rule, count in rule_counts.most_common():
        print(f"  {count:6d}  {rule}")
    if args.snapshot:
        args.snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot = {"with_dead_code": args.with_dead_code, "packages": snapshots}
        args.snapshot.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="*")
    parser.add_argument("--binary", type=Path, help="Scan with a native pycodegate executable")
    parser.add_argument("--with-dead-code", action="store_true")
    parser.add_argument(
        "--snapshot", type=Path, help="Write package counts and normalized JSON hashes"
    )
    parser.add_argument("--replay", type=Path, help="Scan source versions from a previous snapshot")
    args = parser.parse_args()
    recorded = {}
    if args.replay:
        previous = json.loads(args.replay.read_text())
        recorded = previous["packages"]
        if args.with_dead_code and not previous["with_dead_code"]:
            parser.error("--with-dead-code conflicts with this snapshot")
        args.with_dead_code = previous["with_dead_code"]
        if missing := set(args.packages) - recorded.keys():
            parser.error(f"Packages missing from snapshot: {', '.join(sorted(missing))}")
    args.packages = args.packages or (list(recorded) if args.replay else DEFAULT_CORPUS)
    with tempfile.TemporaryDirectory(prefix="pycodegate-corpus-") as directory:
        _run(args, recorded, Path(directory))


if __name__ == "__main__":
    main()
