"""Read a list of scan targets from a .txt, .csv or .xlsx file.

Each cell or line that is a domain, an IP address or a CIDR range is taken. Anything
else (a header, a note, an empty cell) is counted as skipped, not guessed at. The
xlsx reader is the standard library only: an xlsx is a zip of XML, and the reader
refuses anything too large to be a plausible target list, so a crafted file cannot
exhaust memory.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import zipfile
from xml.etree import ElementTree

from eaglescope.scan import disabled as disabled_names

MAX_BYTES = 5 * 1024 * 1024
MAX_UNCOMPRESSED = 25 * 1024 * 1024
MAX_TARGETS = 5000
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


class ImportError_(ValueError):
    """A file that cannot be read as a target list. The message is shown to the operator."""


def _as_target(text: str) -> str | None:
    """A domain, an IP address or a CIDR range, normalised; None for anything else."""
    value = (text or "").strip()
    if not value or value.startswith("#"):
        return None
    if "/" in value:
        try:
            return str(ipaddress.ip_network(value, strict=True))
        except ValueError:
            return None
    try:
        return disabled_names.normalise(value)
    except disabled_names.DisabledError:
        return None


def _from_txt(data: bytes) -> list[str]:
    return list(data.decode("utf-8-sig", errors="replace").splitlines())


def _from_csv(data: bytes) -> list[str]:
    text = data.decode("utf-8-sig", errors="replace")
    cells: list[str] = []
    for row in csv.reader(io.StringIO(text)):
        cells.extend(row)
    return cells


def _xlsx_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ElementTree.fromstring(zf.read("xl/sharedStrings.xml"))
    return ["".join(t.text or "" for t in si.iter(f"{_NS}t")) for si in root.iter(f"{_NS}si")]


def _from_xlsx(data: bytes) -> list[str]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ImportError_("this is not a valid .xlsx file") from exc
    with zf:
        infos = zf.infolist()
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED:
            raise ImportError_("the workbook is too large to be a target list")
        strings = _xlsx_strings(zf)
        cells: list[str] = []
        for info in infos:
            if not re.fullmatch(r"xl/worksheets/sheet\d+\.xml", info.filename):
                continue
            root = ElementTree.fromstring(zf.read(info))
            for c in root.iter(f"{_NS}c"):
                kind = c.get("t")
                if kind == "s":
                    v = c.find(f"{_NS}v")
                    if v is not None and v.text and v.text.isdigit() and int(v.text) < len(strings):
                        cells.append(strings[int(v.text)])
                elif kind == "inlineStr":
                    cells.append("".join(t.text or "" for t in c.iter(f"{_NS}t")))
                else:
                    v = c.find(f"{_NS}v")
                    if v is not None and v.text:
                        cells.append(v.text)
        return cells


def read(filename: str, data: bytes, *, disabled: frozenset[str] = frozenset()) -> dict:
    """The targets in a file, with the lines that were skipped and the ones that are
    disabled for the project. Nothing here starts a scan."""
    if len(data) > MAX_BYTES:
        raise ImportError_("the file is larger than 5 MB")
    name = (filename or "").lower()
    if name.endswith(".txt"):
        raw = _from_txt(data)
    elif name.endswith(".csv"):
        raw = _from_csv(data)
    elif name.endswith(".xlsx"):
        raw = _from_xlsx(data)
    else:
        raise ImportError_("import a .txt, .csv or .xlsx file")

    targets: list[str] = []
    skipped = 0
    for cell in raw:
        text = (cell or "").strip()
        if not text or text.startswith("#"):
            continue  # blank lines and comments are not entries
        # One line or cell is one entry, unless it holds several separated by commas or
        # semicolons. A line with spaces in it is one entry, and it is skipped as a whole.
        for part in re.split(r"[,;]+", text):
            part = part.strip()
            if not part:
                continue
            value = _as_target(part)
            if value is None:
                skipped += 1
            elif value not in targets:
                targets.append(value)
    if len(targets) > MAX_TARGETS:
        raise ImportError_(f"{len(targets)} targets is more than the {MAX_TARGETS} one import takes")
    return {
        "targets": targets,
        "skipped": skipped,
        "disabled": [t for t in targets if disabled_names.is_disabled(t, disabled)],
    }
