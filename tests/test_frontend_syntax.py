"""Every browser script must parse as an ES module. A syntax error there leaves every page on
'Loading...', so this runs in both editions. Skipped where Node is not installed."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = sorted((ROOT / "eaglescope" / "static" / "app").rglob("*.js"))


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_the_script_parses_as_a_module(path):
    result = subprocess.run(["node", "--input-type=module", "--check"],
                            input=path.read_text(encoding="utf-8"), capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-400:]
