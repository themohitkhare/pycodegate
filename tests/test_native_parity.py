"""Compare native and Python CLI contracts on small, offline projects."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

NATIVE = os.environ.get("PYCODEGATE_TEST_BINARY")
pytestmark = pytest.mark.skipif(not NATIVE, reason="Set PYCODEGATE_TEST_BINARY to a Rust build")


def run_engines(root, flags):
    environment = {**os.environ, "PYCODEGATE_PYTHON": sys.executable}
    return [
        subprocess.run(
            [*command, str(root), *flags], env=environment, text=True, capture_output=True
        )
        for command in ([sys.executable, "-m", "pycodegate"], [str(Path(NATIVE).resolve())])
    ]


def sort_records(records):
    return sorted(records, key=lambda item: json.dumps(item, sort_keys=True))


@pytest.fixture
def project(tmp_path):
    (tmp_path / "app.py").write_bytes(
        b'import logging\r\ndef example(settings={}):\r\n    logging.warn("old")\r\n'
        b"    assert settings\r\n    return settings\r\n"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_app.py").write_text("def test_ok():\n    assert True\n")
    return tmp_path


@pytest.mark.parametrize(
    "flags",
    [
        ["--json"],
        ["--no-dead-code", "--json", "--profile", "library"],
        ["--no-lint", "--json"],
        ["--no-dead-code", "--sarif"],
        ["--score", "--min-score", "101"],
        ["--badge"],
        ["--ci"],
    ],
)
def test_native_cli_matches_reference(project, flags):
    reference, native = run_engines(project, flags)
    assert native.returncode == reference.returncode == int("--min-score" in flags)
    assert native.stderr == reference.stderr
    if "--json" in flags:
        results = [json.loads(proc.stdout) for proc in (reference, native)]
        for result in results:
            result.pop("elapsed_ms")
            result["diagnostics"] = sort_records(result["diagnostics"])
        assert results[0] == results[1]
    elif "--sarif" in flags:
        results = [json.loads(proc.stdout) for proc in (reference, native)]
        for result in results:
            run = result["runs"][0]
            run["results"] = sort_records(run["results"])
            driver = run["tool"]["driver"]
            driver["rules"] = sort_records(driver["rules"])
        assert results[0] == results[1]
    else:
        assert native.stdout == reference.stdout


def test_error_gate_returns_report_before_failure(project):
    reference, native = run_engines(
        project, ["--profile", "library", "--no-dead-code", "--score", "--fail-on", "warning"]
    )
    assert native.returncode == reference.returncode == 1
    assert native.stdout == reference.stdout


def test_native_hook_protects_foreign_hooks(tmp_path):
    hooks = tmp_path / ".git/hooks"
    hooks.mkdir(parents=True)
    command = [str(Path(NATIVE).resolve()), str(tmp_path), "--pre-commit", "--min-score", "87"]
    subprocess.run(command, check=True, capture_output=True)
    hook = hooks / "pre-commit"
    assert "87" in hook.read_text()
    original = "#!/bin/sh\n# Already runs a custom pycodegate wrapper\nexit 0\n"
    hook.write_text(original)
    subprocess.run(command, check=True, capture_output=True)
    assert hook.read_text() == original


def test_native_no_dead_code_skips_interpreter(project):
    result = subprocess.run(
        [str(Path(NATIVE).resolve()), str(project), "--no-dead-code", "--json"],
        env={**os.environ, "PYCODEGATE_PYTHON": str(project / "missing-python")},
        capture_output=True,
        check=True,
    )
    assert not result.stderr
    assert "dead-code" not in {item["rule"] for item in json.loads(result.stdout)["diagnostics"]}
