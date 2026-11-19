import ast
from unittest.mock import patch

from pycodegate.config import Config
from pycodegate.scan import _run_lint, scan_project
from pycodegate.types import ImportBoundary


def test_scan_clean_project(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "clean"\ndependencies = []\n')
    (tmp_path / "app.py").write_text("""
def greet(name: str) -> str:
    return f"Hello, {name}"

print(greet("world"))
""")
    result = scan_project(str(tmp_path), Config())
    assert result.score.value >= 75
    assert result.project.path == str(tmp_path)
    assert result.elapsed_ms >= 0


def test_scan_project_with_issues(tmp_path):
    (tmp_path / "app.py").write_text("""
result = eval(user_input)
exec(code)
API_KEY = "sk-1234567890abcdef1234567890abcdef"
""")
    result = scan_project(str(tmp_path), Config())
    assert result.score.value < 100
    assert len(result.diagnostics) > 0


def test_scan_respects_ignore_rules(tmp_path):
    (tmp_path / "app.py").write_text('result = eval("1+1")')
    config = Config(ignore_rules=["no-eval"])
    result = scan_project(str(tmp_path), config)
    assert not any(d.rule == "no-eval" for d in result.diagnostics)


def test_scan_lint_disabled(tmp_path):
    (tmp_path / "app.py").write_text('result = eval("1+1")')
    config = Config(lint=False, dead_code=False)
    result = scan_project(str(tmp_path), config)
    assert result.diagnostics == []


def test_scan_dead_code_disabled(tmp_path):
    (tmp_path / "app.py").write_text("""
def unused():
    pass
""")
    config = Config(dead_code=False)
    result = scan_project(str(tmp_path), config)
    assert not any(d.rule == "dead-code" for d in result.diagnostics)


def test_lint_parses_each_file_once_for_all_rules(tmp_path):
    service = tmp_path / "service.py"
    service.write_text("import requests\nassert requests.get(url)\n")
    broken = tmp_path / "broken.py"
    broken.write_text("import (")
    config = Config(import_boundaries=[ImportBoundary(("*.py",), ("requests",), "Use a client")])

    with patch.object(ast, "parse", wraps=ast.parse) as parse:
        findings = _run_lint([broken, service], config, str(tmp_path))

    assert parse.call_count == 2
    assert {finding.rule for finding in findings} == {
        "no-assert-in-production",
        "imports/boundary",
        "http-missing-timeout",
    }
