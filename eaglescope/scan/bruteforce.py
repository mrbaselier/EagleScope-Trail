"""Manual DNS brute force, with the operator's own wordlist.

This is the one place EagleScope guesses names. It is deliberately not part of
any preset, not part of a schedule, and off until someone chooses it for a scan
with a wordlist. Every guess is a DNS query to the scan's own domain's name
servers, so it is limited on three fronts:

* **Scope.** Only the domains the operator typed are brute-forced. Never an
  address, never a name that subfinder found.
* **Size.** A wordlist is cleaned, de-duplicated and capped at MAX_WORDS. An
  over-long list is refused, not silently truncated, so the count is what it
  says it is.
* **Rate.** The query rate is set by the operator, bounded by RATE_LIMITS, and
  passed to dnsx as a hard limit.

dnsx filters wildcard zones itself in brute mode, so a domain that answers
every name does not flood the results.

Wordlists are plain text, one label per line. `#` starts a comment. Stored
wordlists live under the data directory (`wordlists/`) and are only ever named
by a validated file name, never by a path the browser supplies.
"""

from __future__ import annotations

import re
from pathlib import Path

MAX_WORDS = 50_000
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
RATE_LIMITS = (1, 500)
DEFAULT_RATE = 50
WORDLIST_DIR = "wordlists"

# One DNS label: letters, digits, hyphen, underscore, no leading or trailing hyphen.
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_STORED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.txt$")


class WordlistError(ValueError):
    """A wordlist that cannot be used, with the reason for the operator."""


def clean_words(text: str) -> tuple[list[str], int]:
    """Return (usable labels, number of lines skipped).

    Lines are lower-cased, comments and blanks are dropped, duplicates removed.
    A line that is not a valid DNS label is skipped and counted, so the operator
    can see how much of their list was unusable.
    """
    words: list[str] = []
    seen: set[str] = set()
    skipped = 0
    for raw in text.splitlines():
        word = raw.split("#", 1)[0].strip().lower().rstrip(".")
        if not word:
            continue
        if not _LABEL.match(word):
            skipped += 1
            continue
        if word not in seen:
            seen.add(word)
            words.append(word)
    if not words:
        raise WordlistError("the wordlist has no usable names (one DNS label per line)")
    if len(words) > MAX_WORDS:
        raise WordlistError(
            f"the wordlist has {len(words)} usable names; the limit is {MAX_WORDS}. "
            "Split it, or keep the most likely names.")
    return words, skipped


def load_wordlist(path: str | Path) -> list[str]:
    """Read and clean a wordlist from a file on the scanner's disk."""
    p = Path(path)
    if not p.is_file():
        raise WordlistError(f"no wordlist file at {p}")
    if p.stat().st_size > MAX_UPLOAD_BYTES:
        raise WordlistError(f"the wordlist is larger than {MAX_UPLOAD_BYTES // 1024 // 1024} MB")
    words, _ = clean_words(p.read_text(encoding="utf-8", errors="replace"))
    return words


def _dir(data_dir: Path) -> Path:
    return Path(data_dir) / WORDLIST_DIR


def _check_name(name: str) -> str:
    name = str(name or "").strip()
    if not _STORED.match(name):
        raise WordlistError(
            "a wordlist name is letters, digits, dot, dash or underscore, ending in .txt")
    return name


def store_wordlist(data_dir: Path, name: str, raw: bytes) -> dict:
    """Validate an uploaded wordlist and keep its cleaned form. Returns a summary."""
    name = _check_name(name)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise WordlistError(f"the wordlist is larger than {MAX_UPLOAD_BYTES // 1024 // 1024} MB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise WordlistError("the wordlist must be plain UTF-8 text") from None
    words, skipped = clean_words(text)
    folder = _dir(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text("\n".join(words) + "\n", encoding="utf-8")
    return {"name": name, "words": len(words), "skipped": skipped}


def list_wordlists(data_dir: Path) -> list[dict]:
    folder = _dir(data_dir)
    if not folder.is_dir():
        return []
    out = []
    for path in sorted(folder.glob("*.txt")):
        count = sum(1 for _ in path.open(encoding="utf-8", errors="replace"))
        out.append({"name": path.name, "words": count})
    return out


def delete_wordlist(data_dir: Path, name: str) -> bool:
    path = _dir(data_dir) / _check_name(name)
    if not path.is_file():
        return False
    path.unlink()
    return True


def resolve_wordlist(data_dir: Path, name: str) -> str:
    """The server path of a stored wordlist, given its validated name."""
    path = _dir(data_dir) / _check_name(name)
    if not path.is_file():
        raise WordlistError(f"no stored wordlist named {name!r}")
    return str(path)


def rate_ok(rate: int) -> int:
    low, high = RATE_LIMITS
    if not low <= rate <= high:
        raise WordlistError(f"the query rate must be between {low} and {high} per second")
    return rate
