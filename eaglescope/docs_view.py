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
    "api": ("API reference", "docs/api-intro.md"),
    "upgrade": ("Upgrade manual", "docs/upgrade-manual.md"),
    "changes": ("Changelog", "changes.md"),
}
# Routes that the API reference leaves out: the documents themselves and the HTTP extras.
_SKIP_PREFIXES = ("/api/docs", "/api/sign/")


def catalogue() -> list[dict[str, str]]:
    return [{"id": key, "title": title} for key, (title, _) in DOCS.items()]


def _cell(text: str) -> str:
    """One table cell: no line breaks, and a pipe cannot end the cell early."""
    return " ".join(text.split()).replace("|", "\\|")


# The last word of a route that acts on one item (for example /revoke), not a collection under it.
_ACTIONS = {"activate", "amend", "approve", "archive", "automatic", "cancel", "disable", "enable",
            "link", "preview", "recheck", "retry", "revoke", "run", "start", "stop", "unarchive",
            "unlock", "accept", "reset", "refresh", "test", "sign"}


def _describe(view, method: str, path: str) -> str:
    """The first line of the route's docstring. Without one, a short description from the method
    and the path: "List agreements", "Get run", "Create project", "Revoke agreement"."""
    doc = (view.__doc__ or "").strip().splitlines()
    if doc and doc[0].strip():
        return doc[0].strip()
    segs = [seg for seg in path.split("/")[2:] if seg]
    if not segs:
        return view.__name__.replace("_", " ").capitalize()
    is_param = [seg.startswith("<") for seg in segs]
    words = lambda seg: seg.replace("-", " ")  # noqa: E731
    if not is_param[-1] and len(segs) >= 2 and is_param[-2] and segs[-1] in _ACTIONS:
        # An action on one item: /api/<things>/<id>/<action>
        thing = next((words(segs[i]) for i in range(len(segs) - 3, -1, -1) if not is_param[i]), "item")
        thing = thing[:-1] if thing.endswith("s") and not thing.endswith("ss") else thing
        return f"{words(segs[-1]).capitalize()} {thing}"
    if is_param[-1]:
        resource = next((words(segs[i]) for i in range(len(segs) - 2, -1, -1) if not is_param[i]), "item")
        verb = {"GET": "Get", "POST": "Update", "PUT": "Update", "PATCH": "Update", "DELETE": "Delete"}
        return f"{verb.get(method, method.title())} {resource[:-1] if resource.endswith('s') else resource}"
    noun = words(segs[-1])
    verb = {"GET": "List", "POST": "Create", "PUT": "Update", "PATCH": "Update", "DELETE": "Delete"}
    return f"{verb.get(method, method.title())} {noun}"


def api_reference(app) -> str:
    """Markdown listing every API route the running app serves.

    The list is read from the app itself, so the Trail shows its own routes and the Pro build shows
    all of them. Who may call each route comes from the same rules the server enforces."""
    from eaglescope.server import _ADMIN_PATHS, _UNGATED_PATHS, _under

    rows: dict[str, list[tuple[str, str, str, str]]] = {}
    for rule in app.url_map.iter_rules():
        path = rule.rule
        if not path.startswith("/api/") or path.startswith(_SKIP_PREFIXES):
            continue
        view = app.view_functions[rule.endpoint]
        if path in _UNGATED_PATHS or path.startswith("/api/sign/"):
            who = "No sign-in"
        elif _under(path, _ADMIN_PATHS):
            who = "Admin"
        else:
            who = "Signed in"
        group = path.split("/")[2].replace("-", " ").capitalize()
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            rows.setdefault(group, []).append((path, method, who, _describe(view, method, path)))

    out = []
    for group in sorted(rows):
        out.append(f"### {group}\n")
        out.append("| Method | Route | Who | What it does |")
        out.append("|---|---|---|---|")
        for path, method, who, text in sorted(rows[group], key=lambda r: (r[0], r[1])):
            out.append(f"| {method} | `{_cell(path)}` | {who} | {_cell(text)} |")
        out.append("")
    return "\n".join(out)


def render(root: Path, name: str, app=None) -> str | None:
    """The document as HTML, or None when the id is unknown or its file is missing.

    The API reference needs the running app, to list the routes it serves."""
    if name not in DOCS:
        return None
    path = root / DOCS[name][1]
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    if name == "api":
        if app is None:
            return None
        text = text + "\n" + api_reference(app)
    return markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])
