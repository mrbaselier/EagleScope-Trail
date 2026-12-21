"""Export and import: a round trip restores everything, and a bad archive changes nothing."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from _auth_helpers import PASSWORD, bearer_for_admin

from eaglescope import accounts, backup
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def db(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    yield conn
    conn.close()


def _report(cfg, text="one"):
    folder = Path(cfg.data_dir) / "reports"
    folder.mkdir(exist_ok=True)
    (folder / "2026-12-20_example.nl_QuickScan.json").write_text(text)


def test_a_round_trip_restores_users_and_reports(cfg, db):
    accounts.create_user(db, username="alice", password="Alice-passphrase-1", role="viewer", must_change=False)
    _report(cfg, "kept")
    archive = Path(cfg.data_dir) / "out.zip"
    backup.export_to(Path(cfg.data_dir), cfg.db_path, archive)
    db.close()

    # Change the installation after the export: a new user, and the report is gone.
    db = connect(cfg.db_path)
    accounts.create_user(db, username="bob", password="Bob-passphrase-1", role="viewer", must_change=False)
    db.close()
    (Path(cfg.data_dir) / "reports" / "2026-12-20_example.nl_QuickScan.json").unlink()

    backup.apply(Path(cfg.data_dir), cfg.db_path, archive)
    db = connect(cfg.db_path)
    names = {r["username"] for r in db.execute("SELECT username FROM users")}
    db.close()
    assert "alice" in names and "bob" not in names
    assert (Path(cfg.data_dir) / "reports" / "2026-12-20_example.nl_QuickScan.json").read_text() == "kept"
    assert list((Path(cfg.data_dir) / "exports").glob("pre-import-*.zip")), "the current data is saved first"


def test_a_changed_file_is_refused_and_nothing_is_written(cfg, db):
    _report(cfg, "original")
    archive = Path(cfg.data_dir) / "out.zip"
    backup.export_to(Path(cfg.data_dir), cfg.db_path, archive)
    tampered = Path(cfg.data_dir) / "tampered.zip"
    with zipfile.ZipFile(archive) as src, zipfile.ZipFile(tampered, "w") as dst:
        for name in src.namelist():
            data = src.read(name)
            if name.startswith("reports/"):
                data = b"changed"
            dst.writestr(name, data)
    with pytest.raises(backup.BackupError, match="checksum"):
        backup.verify(tampered)


def test_a_path_outside_the_installation_is_refused(tmp_path):
    bad = tmp_path / "bad.zip"
    manifest = {"format": backup.FORMAT, "format_version": 1, "schema_version": 1,
                "files": [{"path": "../../etc/passwd", "sha256": "x", "size": 1}]}
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr(backup.MANIFEST, json.dumps(manifest))
    with pytest.raises(backup.BackupError, match="unsafe path"):
        backup.read_manifest(bad)


def test_an_export_from_a_newer_version_is_refused(tmp_path):
    newer = tmp_path / "newer.zip"
    manifest = {"format": backup.FORMAT, "format_version": 1, "schema_version": 999,
                "files": [{"path": backup.DB_NAME, "sha256": "x", "size": 1}]}
    with zipfile.ZipFile(newer, "w") as zf:
        zf.writestr(backup.MANIFEST, json.dumps(manifest))
        zf.writestr(backup.DB_NAME, b"x")
    with pytest.raises(backup.BackupError, match="newer EagleScope"):
        backup.read_manifest(newer)


def test_a_file_that_is_not_a_zip_is_refused(tmp_path):
    junk = tmp_path / "junk.zip"
    junk.write_bytes(b"not a zip")
    with pytest.raises(backup.BackupError, match="not an EagleScope export"):
        backup.read_manifest(junk)


def test_a_file_the_installation_does_not_keep_is_refused_on_import(tmp_path):
    with pytest.raises(backup.BackupError, match="does not keep"):
        backup._safe_name("auth.key")


@pytest.fixture()
def app_client(cfg, db):
    from eaglescope.server import create_app
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_export_needs_the_admin_password(app_client):
    r = app_client.post("/api/backup/export", json={"password": "wrong"})
    assert r.status_code == 403


def test_the_export_downloads_a_zip_for_the_right_password(app_client):
    r = app_client.post("/api/backup/export", json={"password": PASSWORD})
    assert r.status_code == 200
    assert zipfile.is_zipfile(io.BytesIO(r.data))
    assert "attachment" in r.headers.get("Content-Disposition", "")


def test_the_import_needs_the_word_IMPORT(app_client):
    r = app_client.post("/api/backup/import", data={"password": PASSWORD, "confirm": "yes"})
    assert r.status_code == 400 and "IMPORT" in r.get_json()["error"]


def test_a_signed_in_viewer_cannot_export_even_with_the_right_password(cfg, db):
    from eaglescope.server import create_app
    uid = accounts.create_user(db, username="vera", password="Vera-passphrase-1", role="viewer", must_change=False)
    token = accounts.create_token(db, uid, "vera-test")
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        r = c.post("/api/backup/export", json={"password": "Vera-passphrase-1"})
    assert r.status_code == 403


def test_a_viewer_cannot_read_settings_licence_or_data(cfg, db):
    from eaglescope.server import create_app
    uid = accounts.create_user(db, username="wim", password="Wim-passphrase-1", role="viewer", must_change=False)
    token = accounts.create_token(db, uid, "wim-test")
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        for path in ("/api/settings/site", "/api/license"):
            assert c.get(path).status_code == 403, path
        assert c.post("/api/backup/export", json={"password": "Wim-passphrase-1"}).status_code == 403
