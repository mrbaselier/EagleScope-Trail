"""The documents a user can read in the app, rendered to HTML for the Docs page.

The files are the ones shipped with the code: the manual and the changelog at the top of the
install, the upgrade manual and the data security note under docs/. Only the ids listed here can
be read, so the route cannot be used to open any other file.
"""
from __future__ import annotations

from pathlib import Path

import markdown

DOCS: dict[str, tuple[str, str]] = {
    "manual": ("Manual", "manual.md"),
    "upgrade": ("Upgrade manual", "docs/upgrade-manual.md"),
    "changes": ("Changelog", "changes.md"),
}


def catalogue() -> list[dict[str, str]]:
    return [{"id": key, "title": title} for key, (title, _) in DOCS.items()]


def render(root: Path, name: str) -> str | None:
    """The document as HTML, or None when the id is unknown or its file is missing."""
    if name not in DOCS:
        return None
    path = root / DOCS[name][1]
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    return markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])
