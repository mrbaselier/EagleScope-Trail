"""Export and import of the whole installation, for backup and for moving to a new version.

An export is a zip with a manifest that lists every file with its SHA-256. The database is copied
with SQLite's backup API, so it is consistent even while the server runs. The setup key (auth.key) is
not exported: a new installation keeps its own. The export holds password hashes, MFA secrets and API
tokens, so treat it like a password.

An import is checked before anything changes: the format and version, every checksum, every path (no
absolute paths, no "..", only known folders), the database's integrity, and that the export was not made
by a newer version than this one. Before the swap the current data is exported to exports/pre-import-*.zip,
so a bad import can be undone by importing that file.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT = "eaglescope-export"
FORMAT_VERSION = 1
DB_NAME = "eaglescope.sqlite"
MANIFEST = "manifest.json"
# Folders under the data folder that belong to the installation. Anything else is not exported and
# is refused on import.
DATA_FOLDERS = ("reports", "raw", "evidence", "wordlists")
EXCLUDED_FILES = {"auth.key"}
EXPORT_FOLDER = "exports"
_MIGRATION_RE = re.compile(r"^(\d+)_.*\.sql$")


class BackupError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def schema_version() -> int:
    """The highest migration number this build knows. An export made by a newer build cannot be imported."""
    folder = Path(__file__).parent / "db" / "migrations"
    numbers = [int(m.group(1)) for p in folder.glob("*.sql") if (m := _MIGRATION_RE.match(p.name))]
    return max(numbers, default=0)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _data_files(data_dir: Path) -> list[tuple[str, Path]]:
    """Every file to export, as (name inside the archive, path on disk). The database is handled separately."""
    found: list[tuple[str, Path]] = []
    for folder in DATA_FOLDERS:
        base = data_dir / folder
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and not path.is_symlink():
                found.append((path.relative_to(data_dir).as_posix(), path))
    return found


def _snapshot_db(db_path: Path, target: Path) -> None:
    src = sqlite3.connect(str(db_path))
    try:
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def export_to(data_dir: Path, db_path: Path, out_path: Path) -> dict[str, Any]:
    """Write the whole installation to out_path (a zip). Returns the manifest."""
    work = Path(tempfile.mkdtemp(prefix=".export-", dir=data_dir))
    try:
        snapshot = work / DB_NAME
        if db_path.exists():
            _snapshot_db(db_path, snapshot)
        else:
            raise BackupError("there is no database to export yet", 409)
        entries: list[dict[str, Any]] = [{"path": DB_NAME, "sha256": _sha256(snapshot),
                                          "size": snapshot.stat().st_size}]
        files = _data_files(data_dir)
        for name, path in files:
            entries.append({"path": name, "sha256": _sha256(path), "size": path.stat().st_size})
        manifest = {
            "format": FORMAT, "format_version": FORMAT_VERSION, "schema_version": schema_version(),
            "created_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "files": entries,
        }
        tmp_out = out_path.with_suffix(out_path.suffix + ".part")
        with zipfile.ZipFile(tmp_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(MANIFEST, json.dumps(manifest, indent=2))
            zf.write(snapshot, DB_NAME)
            for name, path in files:
                zf.write(path, name)
        os.replace(tmp_out, out_path)
        return manifest
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _safe_name(name: str) -> PurePosixPath:
    """A name from the archive, checked: relative, no '..', and inside a folder we know."""
    if not name or name.startswith("/") or "\\" in name or ":" in name:
        raise BackupError(f"the export has an unsafe path: {name!r}")
    path = PurePosixPath(name)
    if any(part in ("", ".", "..") for part in path.parts):
        raise BackupError(f"the export has an unsafe path: {name!r}")
    if path.parts[0] == DB_NAME and len(path.parts) == 1:
        return path
    if path.parts[0] in DATA_FOLDERS:
        return path
    raise BackupError(f"the export contains a file this installation does not keep: {name!r}")


def read_manifest(zip_path: Path) -> dict[str, Any]:
    """The checked manifest of an export. Raises BackupError if the archive is not one we can import."""
    if not zipfile.is_zipfile(zip_path):
        raise BackupError("that file is not an EagleScope export (not a zip)")
    with zipfile.ZipFile(zip_path) as zf:
        try:
            manifest = json.loads(zf.read(MANIFEST))
        except (KeyError, ValueError) as exc:
            raise BackupError("that export has no readable manifest") from exc
        if manifest.get("format") != FORMAT or manifest.get("format_version") != FORMAT_VERSION:
            raise BackupError("that file is not an EagleScope export of a version this build reads")
        if int(manifest.get("schema_version", 0)) > schema_version():
            raise BackupError("this export was made by a newer EagleScope. Update EagleScope first, then import it.")
        files = manifest.get("files")
        if not isinstance(files, list) or not files:
            raise BackupError("that export lists no files")
        listed = set()
        for entry in files:
            name = str(entry.get("path", ""))
            _safe_name(name)
            listed.add(name)
            if name not in zf.namelist():
                raise BackupError(f"the export is missing {name!r}")
        extra = set(zf.namelist()) - listed - {MANIFEST}
        if extra:
            raise BackupError(f"the export holds files its manifest does not list: {sorted(extra)[:3]}")
    return manifest


def verify(zip_path: Path) -> dict[str, Any]:
    """Read the manifest and check every checksum and the database. Nothing is written."""
    manifest = read_manifest(zip_path)
    with tempfile.TemporaryDirectory(prefix=".verify-") as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(zip_path) as zf:
            for entry in manifest["files"]:
                name = entry["path"]
                target = tmp_path / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(name) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                if _sha256(target) != entry.get("sha256"):
                    raise BackupError(f"the checksum of {name!r} does not match. The export is damaged.")
        _check_db(tmp_path / DB_NAME)
    return manifest


def _check_db(path: Path) -> None:
    try:
        conn = sqlite3.connect(str(path))
        try:
            result = conn.execute("PRAGMA integrity_check").fetchone()
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"the database in the export is not readable: {exc}") from exc
    if not result or result[0] != "ok":
        raise BackupError("the database in the export failed its integrity check")


def apply(data_dir: Path, db_path: Path, zip_path: Path) -> dict[str, Any]:
    """Replace the installation's data with the export. The caller has checked that nothing is running.
    Returns the manifest. The current data is first saved to exports/pre-import-*.zip."""
    manifest = verify(zip_path)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    exports = data_dir / EXPORT_FOLDER
    exports.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        export_to(data_dir, db_path, exports / f"pre-import-{stamp}.zip")
    stage = Path(tempfile.mkdtemp(prefix=".import-", dir=data_dir))
    set_aside = data_dir / f".replaced-{stamp}"
    moved: list[tuple[Path, Path]] = []  # (where the old item now is, where it was)
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for entry in manifest["files"]:
                name = entry["path"]
                target = stage / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(name) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
        set_aside.mkdir()
        for item in [DB_NAME, *DATA_FOLDERS]:
            live = db_path if item == DB_NAME else data_dir / item
            if live.exists():
                if item == DB_NAME:
                    for suffix in ("-wal", "-shm"):
                        extra = Path(str(live) + suffix)
                        if extra.exists():
                            os.replace(extra, set_aside / extra.name)
                            moved.append((set_aside / extra.name, extra))
                os.replace(live, set_aside / item)
                moved.append((set_aside / item, live))
            new = stage / item
            if new.exists():
                os.replace(new, live)
        # The imported database may be older than this build: bring it up to date.
        from eaglescope.db.connection import connect
        from eaglescope.db.migrate import migrate
        conn = connect(db_path)
        try:
            migrate(conn)
        finally:
            conn.close()
    except Exception as exc:
        # Put the old data back, then report.
        for old, live in reversed(moved):
            if live.exists():
                if live.is_dir():
                    shutil.rmtree(live, ignore_errors=True)
                else:
                    live.unlink(missing_ok=True)
            os.replace(old, live)
        raise BackupError(f"the import failed and the old data was put back: {exc}", 500) from exc
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    shutil.rmtree(set_aside, ignore_errors=True)
    return manifest
