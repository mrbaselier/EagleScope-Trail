"""The disclaimer: asked on the first start and after a major upgrade, enforced by the server, and
the Docs routes that serve the user documents. These tests see the real rule."""
import pytest
from _auth_helpers import bearer_for_admin

from eaglescope import disclaimer, docs_view
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.server import create_app

pytestmark = pytest.mark.disclaimer
# Captured when the module is collected, before any test has patched the rule.
_REAL_STATUS = disclaimer.status


@pytest.fixture(autouse=True)
def _the_real_rule(monkeypatch):
    monkeypatch.setattr(disclaimer, "status", _REAL_STATUS)


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def client(cfg):
    app = create_app(cfg)
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture()
def token(cfg):
    return bearer_for_admin(cfg)


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_a_new_installation_asks_for_the_disclaimer(cfg, token):
    conn = connect(cfg.db_path)
    migrate(conn)
    assert disclaimer.pending(conn)
    conn.close()


def test_the_api_refuses_everything_else_until_it_is_accepted(client, token):
    r = client.get("/api/projects", headers=_auth(token))
    assert r.status_code == 428
    assert r.get_json()["disclaimer"] is True


def test_the_disclaimer_and_the_docs_stay_reachable(client, token):
    assert client.get("/api/disclaimer", headers=_auth(token)).status_code == 200
    assert client.get("/api/docs", headers=_auth(token)).status_code == 200


def test_accepting_records_who_and_lets_the_app_run(client, token, cfg):
    r = client.post("/api/disclaimer/accept", headers=_auth(token), json={})
    assert r.status_code == 200 and r.get_json()["required"] is False
    assert client.get("/api/projects", headers=_auth(token)).status_code == 200
    conn = connect(cfg.db_path)
    row = conn.execute("SELECT disclaimer_by, disclaimer_major FROM site_settings WHERE id = 1").fetchone()
    assert row[0] == "test-admin" and row[1] == disclaimer.major()
    audit = conn.execute("SELECT action FROM audit_events WHERE action = 'disclaimer.accept'").fetchone()
    assert audit is not None
    conn.close()


def test_a_later_major_version_asks_again_but_a_minor_one_does_not(client, token, monkeypatch):
    client.post("/api/disclaimer/accept", headers=_auth(token), json={})
    monkeypatch.setattr(disclaimer, "__version__", "1.4.2")
    assert client.get("/api/projects", headers=_auth(token)).status_code == 200
    monkeypatch.setattr(disclaimer, "__version__", "2.0.0")
    assert client.get("/api/projects", headers=_auth(token)).status_code == 428


def test_the_disclaimer_text_is_the_agreed_text(client, token):
    body = client.get("/api/disclaimer", headers=_auth(token)).get_json()
    assert body["title"] == "EagleScope – Disclaimer & Acceptance"
    assert len(body["paragraphs"]) == 6
    assert "available on our website" in body["paragraphs"][0]
    assert body["paragraphs"][-1] == "By proceeding, you confirm that you have read and agree to these conditions."


def test_the_docs_list_and_read_only_known_documents(client, token):
    ids = [d["id"] for d in client.get("/api/docs", headers=_auth(token)).get_json()["docs"]]
    assert ids == ["manual", "api", "upgrade", "changes"]
    for name in ids:
        r = client.get(f"/api/docs/{name}", headers=_auth(token))
        assert r.status_code == 200, name
        assert "<h1" in r.get_json()["html"] or "<h2" in r.get_json()["html"]
    assert client.get("/api/docs/..%2Fconfig", headers=_auth(token)).status_code == 404
    assert client.get("/api/docs/nope", headers=_auth(token)).status_code == 404


def test_the_docs_render_tables_and_code(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "upgrade-manual.md").write_text("# Up\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```\nx\n```\n")
    html = docs_view.render(tmp_path, "upgrade")
    assert "<table>" in html and "<pre>" in html
    assert docs_view.render(tmp_path, "manual") is None


def test_every_document_in_the_docs_list_is_copied_into_the_image():
    """A document missing from the Dockerfile opens as 'no such document' in the browser."""
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    copied = set()
    for line in dockerfile.splitlines():
        if line.startswith("COPY ") and "--from" not in line:
            parts = line.split()[1:-1]
            copied.update(parts)
    for _title, path in docs_view.DOCS.values():
        assert path in copied or any(path.startswith(c.rstrip("/") + "/") for c in copied), (
            f"{path} is not copied into the image")
