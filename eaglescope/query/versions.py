"""Version keys for product and version filters.

A version is turned into a string that sorts the way versions do, so SQL can
compare them with plain `>=` and `<`:

    "7.10"        -> "000007.000010.000000.000000."
    "7.9"         -> "000007.000009.000000.000000."   (7.10 is newer than 7.9)
    "2.4.49 (Debian)" -> "000002.000004.000049.000000."

Only the leading numeric part is used: "2.4.49 (Debian)" is 2.4.49 and
"5.8-rc1" is 5.8. Anything without a leading number has no key, so it never
matches a range. Only the first four numeric parts are kept.

`vkey` gives the full four-part key, for ordering. `vprefix` gives the key for
exactly the parts a user typed, so `=7.4` matches 7.4.3 but not 7.40.
"""

from __future__ import annotations

import re

_NUMERIC = re.compile(r"\d+(?:\.\d+)*")
_PARTS = 4
_MAX = 999_999


def _parts(value) -> list[int]:
    if value is None:
        return []
    text = str(value).strip().lower()
    if text.startswith("v"):
        text = text[1:]
    match = _NUMERIC.match(text)
    if not match:
        return []
    return [min(int(p), _MAX) for p in match.group(0).split(".")][:_PARTS]


def vkey(value) -> str:
    """Full four-part sort key, or "" when the value has no leading number."""
    parts = _parts(value)
    if not parts:
        return ""
    parts += [0] * (_PARTS - len(parts))
    return ".".join(f"{p:06d}" for p in parts) + "."


def vprefix(value) -> str:
    """Key for the parts given, with a trailing dot, so 7.4 does not match 7.40."""
    parts = _parts(value)
    if not parts:
        return ""
    return ".".join(f"{p:06d}" for p in parts) + "."
