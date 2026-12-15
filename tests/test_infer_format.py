"""Without -o/--format, the report format follows the extension of the -f file (#117)."""
from __future__ import annotations

import json

import pytest
import yaml
from click.testing import CliRunner

from quin_scanner.cli import cli

FAST = ["--no-llm", "--no-vuln-check"]


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    (path / "main.py").write_text('from crewai import Agent\nAgent(name="a", role="r", goal="g", backstory="b")\n')
    (path / "requirements.txt").write_text("crewai\n")
    return path


def _scan(repo, *args):
    return CliRunner().invoke(cli, ["scan", str(repo), *FAST, *args])


def test_json_extension_writes_json(repo, tmp_path):
    out = tmp_path / "x.json"
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert "agents" in json.loads(out.read_text(encoding="utf-8"))
    assert "Note:" not in result.stderr


@pytest.mark.parametrize("name", ["x.yml", "x.yaml"])
def test_yaml_extension_writes_yaml(repo, tmp_path, name):
    out = tmp_path / name
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    text = out.read_text(encoding="utf-8")
    assert not text.lstrip().startswith(("<", "{"))
    assert "agents" in yaml.safe_load(text)


def test_sarif_extension_writes_sarif(repo, tmp_path):
    out = tmp_path / "x.sarif"
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cdx_json_extension_writes_cyclonedx(repo, tmp_path):
    out = tmp_path / "bom.cdx.json"
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert json.loads(out.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


def test_upper_case_extension_is_recognised(repo, tmp_path):
    out = tmp_path / "X.JSON"
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    json.loads(out.read_text(encoding="utf-8"))


def test_explicit_o_wins_and_notes_the_mismatch(repo, tmp_path):
    out = tmp_path / "x.json"
    result = _scan(repo, "-o", "html", "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert out.read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html")
    notes = [line for line in result.stderr.splitlines() if line.startswith("Note:")]
    assert notes == [f"Note: writing html to {out} (-o html); the extension suggests json."]


def test_format_alias_wins_and_notes_the_mismatch(repo, tmp_path):
    out = tmp_path / "x.html"
    result = _scan(repo, "--format", "json", "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert "agents" in json.loads(out.read_text(encoding="utf-8"))
    assert "the extension suggests html" in result.stderr


def test_explicit_o_matching_the_extension_prints_no_note(repo, tmp_path):
    out = tmp_path / "x.sarif"
    result = _scan(repo, "-o", "sarif", "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert "Note:" not in result.stderr


@pytest.mark.parametrize("name", ["x.txt", "report"])
def test_unknown_extension_keeps_the_html_default(repo, tmp_path, name):
    out = tmp_path / name
    result = _scan(repo, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert out.read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html")
    assert "Note:" not in result.stderr


def test_stdout_is_unchanged(repo):
    result = _scan(repo, "-f", "-")
    assert result.exit_code == 0, result.stderr
    assert result.stdout.lstrip().lower().startswith("<!doctype html")


def test_output_dir_is_unchanged(repo, tmp_path):
    out_dir = tmp_path / "reports"
    result = _scan(repo, "-d", str(out_dir))
    assert result.exit_code == 0, result.stderr
    assert [p.suffix for p in out_dir.iterdir()] == [".html"]


@pytest.fixture
def skills_dir(tmp_path):
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: demo\ndescription: Demo skill.\n---\n\nFormat text.\n")
    return tmp_path / "skills"


def _skills_scan(skills_dir, *args):
    return CliRunner().invoke(cli, ["skills", "scan", str(skills_dir), "--no-vuln-check", *args])


def test_skills_scan_json_extension_writes_json(skills_dir, tmp_path):
    out = tmp_path / "x.json"
    result = _skills_scan(skills_dir, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert "skills" in json.loads(out.read_text(encoding="utf-8"))


def test_skills_scan_sarif_extension_writes_sarif(skills_dir, tmp_path):
    out = tmp_path / "x.sarif"
    result = _skills_scan(skills_dir, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_skills_scan_explicit_o_wins_and_notes_the_mismatch(skills_dir, tmp_path):
    out = tmp_path / "x.json"
    result = _skills_scan(skills_dir, "-o", "sarif", "-f", str(out))
    assert result.exit_code == 0, result.stderr
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert f"Note: writing sarif to {out} (-o sarif); the extension suggests json." in result.stderr


@pytest.mark.parametrize("name", ["x.txt", "x.html", "x.yaml"])
def test_skills_scan_other_extensions_keep_the_terminal_default(skills_dir, tmp_path, name):
    out = tmp_path / name
    result = _skills_scan(skills_dir, "-f", str(out))
    assert result.exit_code == 0, result.stderr
    text = out.read_text(encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        json.loads(text)
    assert "Note:" not in result.stderr
