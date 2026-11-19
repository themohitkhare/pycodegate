import json
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import MagicMock, patch

import pytest

from pycodegate.rules.dependencies import DependencyRules


def test_no_pip_audit_returns_empty(tmp_path):
    """When pip-audit is not installed, return empty list."""
    with patch("shutil.which", return_value=None):
        diags = DependencyRules().check_project(str(tmp_path))
    assert diags == []


def test_vulnerability_detected(tmp_path):
    """Mock pip-audit finding a vulnerability."""
    (tmp_path / "requirements.txt").write_text("requests==2.25.0\n")
    mock_result = MagicMock()
    mock_result.stdout = json.dumps(
        {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.25.0",
                    "vulns": [{"id": "CVE-2023-1234", "fix_versions": ["2.31.0"]}],
                }
            ]
        }
    )
    mock_result.returncode = 1
    with (
        patch("shutil.which", return_value="/usr/bin/pip-audit"),
        patch("subprocess.run", return_value=mock_result),
    ):
        diags = DependencyRules().check_project(str(tmp_path))
    assert len(diags) == 1
    assert diags[0].rule == "deps/vulnerability"
    assert "requests" in diags[0].message
    assert "CVE-2023-1234" in diags[0].message


def test_no_vulnerabilities(tmp_path):
    """Clean project should return no diagnostics."""
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    mock_result = MagicMock()
    mock_result.stdout = json.dumps({"dependencies": []})
    mock_result.returncode = 0
    with (
        patch("shutil.which", return_value="/usr/bin/pip-audit"),
        patch("subprocess.run", return_value=mock_result),
    ):
        diags = DependencyRules().check_project(str(tmp_path))
    assert diags == []


def test_no_requirements_file(tmp_path):
    """No requirements.txt and no uv should return empty."""
    with patch("shutil.which") as mock_which:
        mock_which.side_effect = lambda x: "/usr/bin/pip-audit" if x == "pip-audit" else None
        diags = DependencyRules().check_project(str(tmp_path))
    assert diags == []


@pytest.mark.parametrize("filename", ["requirements.txt", "requirements.lock"])
@pytest.mark.parametrize("audit_output", ['{"dependencies": []}', "invalid JSON"])
def test_project_requirements_survive_audit_in_temp_directory(
    tmp_path, monkeypatch, filename, audit_output
):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    requirements = tmp_path / filename
    original = b"requests==2.31.0\r\n"
    requirements.write_bytes(original)
    with (
        patch("shutil.which", return_value="pip-audit"),
        patch("subprocess.run", return_value=MagicMock(stdout=audit_output)),
    ):
        assert DependencyRules().check_project(str(tmp_path)) == []
    assert requirements.read_bytes() == original


def test_overlapping_uv_exports_have_independent_lifetimes(tmp_path, monkeypatch):
    projects = [tmp_path / name for name in ("first", "second")]
    for project in projects:
        project.mkdir()
        (project / "pyproject.toml").touch()
    ready = Barrier(len(projects))
    manifests = []

    def run_command(command, **kwargs):
        if command[0] == "uv":
            dependency = Path(kwargs["cwd"]).name
            return subprocess.CompletedProcess(command, 0, stdout=f"{dependency}==1.0\n")
        manifest = Path(command[command.index("--requirement") + 1])
        manifests.append(manifest)
        ready.wait(timeout=10)
        dependency = manifest.read_text().split("==")[0]
        result = {"dependencies": [{"name": dependency, "vulns": [{"id": "test-advisory"}]}]}
        return subprocess.CompletedProcess(command, 1, stdout=json.dumps(result))

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda name: name)
    monkeypatch.setattr(subprocess, "run", run_command)
    with ThreadPoolExecutor(max_workers=len(projects)) as executor:
        scans = list(executor.map(DependencyRules().check_project, map(str, projects)))
    for project, findings in zip(projects, scans, strict=True):
        assert len(findings) == 1
        assert project.name in findings[0].message
    assert len(set(manifests)) == len(projects)
    assert all(not manifest.exists() for manifest in manifests)
