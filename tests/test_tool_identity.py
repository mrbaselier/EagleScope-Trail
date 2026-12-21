"""A binary on PATH is only accepted as a scanner when it is ProjectDiscovery's
tool. A different program with the same name is reported as wrong, not used."""
from __future__ import annotations

import stat

import pytest

from eaglescope.scan import tools


def _script(path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


@pytest.fixture()
def pd_httpx(tmp_path):
    return _script(tmp_path / "httpx", 'echo "[INF] Current Version: v1.10.0" >&2')


@pytest.fixture()
def python_httpx(tmp_path):
    # The Python httpx command-line tool rejects -version and prints usage.
    return _script(tmp_path / "httpx-py", 'echo "Usage: httpx [OPTIONS] URL" >&2; exit 2')


def test_projectdiscovery_tool_is_available_with_its_version(monkeypatch, pd_httpx):
    monkeypatch.setattr(tools, "find", lambda name: pd_httpx)
    tool = tools.describe("httpx")
    assert tool.available and tool.version == "1.10.0" and tool.problem == ""


def test_a_look_alike_is_unavailable_and_says_why(monkeypatch, python_httpx):
    monkeypatch.setattr(tools, "find", lambda name: python_httpx)
    tool = tools.describe("httpx")
    assert tool.available is False
    assert tool.path == python_httpx
    assert "not ProjectDiscovery's httpx" in tool.problem


def test_missing_lists_a_look_alike_as_missing(monkeypatch, python_httpx):
    monkeypatch.setattr(tools, "find", lambda name: python_httpx)
    assert "httpx" in tools.missing()


def test_a_tool_that_is_not_installed_has_no_problem(monkeypatch):
    monkeypatch.setattr(tools, "find", lambda name: "")
    tool = tools.describe("httpx")
    assert tool.available is False and tool.problem == ""


def test_the_banner_match_ignores_case(monkeypatch, tmp_path):
    # tlsx prints "Current version" in lower case.
    binary = _script(tmp_path / "tlsx", 'echo "Current version: v1.2.2" >&2')
    monkeypatch.setattr(tools, "find", lambda name: binary)
    assert tools.describe("tlsx").available


def _doctor(monkeypatch, tmp_path, capsys, find):
    """Run `doctor` with the scanner lookup replaced. Returns (exit code, output)."""
    import argparse

    from eaglescope import cli

    monkeypatch.setattr(tools, "find", find)
    monkeypatch.setattr(tools, "browser", lambda: "")
    args = argparse.Namespace(config=None, data=str(tmp_path))
    code = cli.cmd_doctor(args)
    return code, capsys.readouterr().out


def test_doctor_only_warns_when_a_required_scanner_is_absent(monkeypatch, tmp_path, capsys):
    # CI has no ProjectDiscovery tools. That must not fail the build.
    code, out = _doctor(monkeypatch, tmp_path, capsys, lambda name: "")
    assert code == 0
    assert "warnings:" in out and "httpx is missing" in out
    assert "problems:" not in out


def test_doctor_fails_when_a_required_scanner_is_a_look_alike(
        monkeypatch, tmp_path, capsys, python_httpx):
    # A look-alike looks installed, so scans would fail in confusing ways.
    code, out = _doctor(monkeypatch, tmp_path, capsys,
                        lambda name: python_httpx if name == "httpx" else "")
    assert code == 1
    assert "problems:" in out and "not ProjectDiscovery's httpx" in out
