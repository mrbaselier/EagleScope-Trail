"""Shared test setup.

Every test runs with the disclaimer already accepted, so the suite exercises the application rather
than the first-start screen. The browser tests share one server for a whole module, which is why the
patch lasts for the session. Tests of the disclaimer itself put the real rule back (see
test_disclaimer.py, which keeps the real function).
"""
import pytest

from eaglescope import disclaimer


def _accepted(conn):
    return {"required": False, "major": disclaimer.major(), "accepted_by": "tests",
            "accepted_at": "2026-01-01T00:00:00Z", "title": disclaimer.TITLE,
            "paragraphs": disclaimer.PARAGRAPHS}


@pytest.fixture(autouse=True, scope="session")
def _disclaimer_accepted():
    patch = pytest.MonkeyPatch()
    patch.setattr(disclaimer, "status", _accepted)
    yield
    patch.undo()
