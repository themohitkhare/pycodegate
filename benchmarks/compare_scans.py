"""Compare fresh CLI processes on pinned source distributions and verify output parity."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / "benchmarks/scan_corpus.json").read_text())
DEFAULT_PAIRS = 4
SCAN_TIMEOUT_SECONDS = 600
DOWNLOAD_TIMEOUT_SECONDS = 120


def scanner_snapshot(destination: Path, ref: str | None) -> dict:
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{ref or 'HEAD'}^{{commit}}"], cwd=ROOT, text=True
    ).strip()
    if ref is None:
        shutil.copytree(
            ROOT / "src", destination / "src", ignore=shutil.ignore_patterns("__pycache__")
        )
    else:
        snapshot = subprocess.check_output(["git", "archive", commit, "src"], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
            archive.extractall(destination, filter="data")
    source = destination / "src"
    fingerprint = hashlib.sha256()
    for path in sorted(source.rglob("*.py")):
        fingerprint.update(path.relative_to(source).as_posix().encode() + b"\0")
        fingerprint.update(hashlib.sha256(path.read_bytes()).digest())
    return {
        "ref": ref or "working tree",
        "head_commit": commit,
        "source_sha256": fingerprint.hexdigest(),
    }


def prepare_workload(pin: dict, directory: Path) -> Path:
    filename = pin["url"].rsplit("/", 1)[1]
    with urllib.request.urlopen(pin["url"], timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
        blob = response.read()
    if hashlib.sha256(blob).hexdigest() != pin["sha256"]:
        raise ValueError(f"Source distribution checksum mismatch for {filename}")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        archive.extractall(directory, filter="data")
    workload = directory / filename.removesuffix(".tar.gz")
    if not (workload / "pyproject.toml").is_file():
        raise ValueError(f"Unexpected source layout in {filename}")
    return workload


def scan(workload: Path, scanner: tuple, flags: list[str]) -> tuple[float, dict]:
    executable, scanner_env = scanner
    command = [*executable, workload.name, *flags]
    start = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=workload.parent,
        env=scanner_env,
        capture_output=True,
        timeout=SCAN_TIMEOUT_SECONDS,
    )
    seconds = time.perf_counter() - start
    if completed.returncode:
        raise RuntimeError(
            f"{workload.name} scan failed: {completed.stderr.decode(errors='replace')}"
        )
    output = json.loads(completed.stdout)
    del output["version"], output["elapsed_ms"]
    for diagnostic in output["diagnostics"]:
        path = Path(diagnostic["file_path"])
        if path.is_relative_to(workload):
            diagnostic["file_path"] = path.relative_to(workload.parent).as_posix()
    output["diagnostics"].sort(key=lambda diagnostic: json.dumps(diagnostic, sort_keys=True))
    return seconds, output


def compare(workload: Path, environments: dict, pairs: int, flags: list[str]) -> dict:
    _, reference = scan(workload, environments["baseline"], flags)
    _, candidate = scan(workload, environments["candidate"], flags)
    if reference != candidate:
        raise ValueError(f"Warmup output differs for {workload.name}")
    samples = []
    for index in range(pairs):
        order = list(environments) if index % 2 == 0 else list(reversed(environments))
        times = {}
        for label in order:
            seconds, output = scan(workload, environments[label], flags)
            if output != reference:
                raise ValueError(f"Output differs for {workload.name}, {label}, pair {index + 1}")
            times[label] = seconds
        samples.append({"order": order, "wall_seconds": times})
    times = {
        label: median(pair["wall_seconds"][label] for pair in samples) for label in environments
    }
    return {
        "samples": samples,
        "median_seconds": times,
        "speedup": times["baseline"] / times["candidate"],
        "files": reference["project"]["source_file_count"],
        "score": reference["score"],
        "findings": len(reference["diagnostics"]),
        "output_sha256": hashlib.sha256(json.dumps(reference, sort_keys=True).encode()).hexdigest(),
    }


def machine_info() -> dict:
    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        cpu = subprocess.check_output(
            ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
        ).strip()
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "dependencies": {name: version(name) for name in ("click", "rich", "vulture")},
        "uv_lock_sha256": hashlib.sha256((ROOT / "uv.lock").read_bytes()).hexdigest(),
    }


def run_benchmark(args, scratch: Path) -> dict:
    tools_path = scratch / "bin"
    tools_path.mkdir()
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("Git is required to build scanner snapshots")
    (tools_path / "git").symlink_to(git)
    scanners, environments = {}, {}
    for label, ref in (("baseline", args.baseline_ref), ("candidate", args.candidate_ref)):
        destination = scratch / label
        native = args.candidate_binary if label == "candidate" else None
        if native:
            executable = [str(native.resolve(strict=True))]
            scanners[label] = {"binary_sha256": hashlib.sha256(native.read_bytes()).hexdigest()}
        else:
            executable = [sys.executable, "-m", "pycodegate"]
            scanners[label] = scanner_snapshot(destination, ref)
        environment = {
            "PATH": str(tools_path),
            "PYTHONPATH": str(destination / "src"),
            "PYTHONHASHSEED": "0",
            "PYTHONNOUSERSITE": "1",
            "PYTHONUTF8": "1",
            "GIT_CEILING_DIRECTORIES": str(scratch),
        }
        if native:
            environment["PYCODEGATE_PYTHON"] = sys.executable
        environments[label] = executable, environment
    workloads = scratch / "workloads"
    workloads.mkdir()
    flags = ["--json"] if args.with_dead_code else ["--json", "--no-dead-code"]
    results = {}
    for package in args.packages:
        workload = prepare_workload(PINS[package], workloads)
        print(f"Benchmarking {workload.name}...", flush=True)
        results[package] = {**PINS[package], **compare(workload, environments, args.pairs, flags)}
    return {
        "started_at": args.started_at,
        "environment": machine_info(),
        "scanners": scanners,
        "flags": flags,
        "hash_seed": 0,
        "pip_audit": False,
        "warmups_per_scanner": 1,
        "measured_pairs": args.pairs,
        "packages": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-ref", default="v0.5.0")
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument(
        "--candidate-ref", help="Git ref (default: snapshot of the working src tree)"
    )
    candidates.add_argument("--candidate-binary", type=Path, help="Compare a native executable")
    parser.add_argument("--pairs", type=int, default=DEFAULT_PAIRS)
    parser.add_argument("--with-dead-code", action="store_true", help="Include the Vulture pass")
    parser.add_argument("--packages", nargs="+", choices=PINS, default=list(PINS))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.pairs < 1 or len(set(args.packages)) != len(args.packages):
        parser.error("Select at least one pair and unique packages")
    args.started_at = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix="pycodegate-bench-") as directory:
        results = run_benchmark(args, Path(directory).resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
