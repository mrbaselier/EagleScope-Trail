"""Which build this is, and what each build allows.

These tests are shared. In EagleScope Pro the Trail-only checks skip, and in EagleScope Trail the
Pro-only checks skip. The Trail build is made from this same file (see tools/make_trail.py).
"""

from __future__ import annotations

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope import edition
from eaglescope.config import load_config
from eaglescope.entitlements import TRIAL, TRIAL_DOMAIN_CAP

TRAIL_BANNER = ("You are using EagleScope Trail. Advanced options, Unlimited domains, Nuclei checks, "
                "security scans and management reports are available in EagleScope Pro.")
TRAIL_ONLY = pytest.mark.skipif(edition.IS_PRO, reason="EagleScope Trail only")
PRO_ONLY = pytest.mark.skipif(not edition.IS_PRO, reason="EagleScope Pro only")


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def client(cfg):
    from eaglescope.server import create_app
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_edition_endpoint_names_the_build(client):
    body = client.get("/api/edition").get_json()
    assert body["edition"] == ("pro" if edition.IS_PRO else "trail")


def test_the_edition_endpoint_needs_no_sign_in(cfg):
    from eaglescope.server import create_app
    with create_app(cfg).test_client() as anonymous:
        assert anonymous.get("/api/edition").status_code == 200


@TRAIL_ONLY
def test_trail_shows_the_agreed_banner_text(client):
    assert client.get("/api/edition").get_json()["banner"] == TRAIL_BANNER


@PRO_ONLY
def test_pro_has_no_banner(client):
    assert client.get("/api/edition").get_json()["banner"] is None


@TRAIL_ONLY
def test_trail_has_the_trial_limits():
    assert TRIAL.mode == "trial"
    assert TRIAL.domain_cap == 1 == TRIAL_DOMAIN_CAP
    assert TRIAL.features == frozenset()


@TRAIL_ONLY
def test_trail_has_no_pro_package_at_all():
    from importlib.util import find_spec
    from pathlib import Path
    assert find_spec("eaglescope.pro") is None
    assert not Path("eaglescope/pro").exists()
    assert not Path("eaglescope/static/app/pro").exists()


@TRAIL_ONLY
@pytest.mark.parametrize("path", [
    "/api/schedules", "/api/verify/templates", "/api/security/scans", "/api/license",
    "/api/reports/management", "/api/settings/ai", "/api/query/ask", "/api/settings/agreements",
])
def test_trail_has_no_route_for_a_pro_feature(client, path):
    assert client.get(path).status_code == 404


@PRO_ONLY
def test_pro_serves_its_routes(client):
    assert client.get("/api/verify/templates").status_code == 200
    assert client.get("/api/license").status_code == 200


def test_the_docs_list_offers_the_api_reference(client):
    ids = [d["id"] for d in client.get("/api/docs").get_json()["docs"]]
    assert "api" in ids


def test_the_api_reference_lists_the_routes_of_this_edition(client):
    page = client.get("/api/docs/api").get_json()["html"]
    assert "/api/projects" in page
    assert "Bearer" in page or "Authorization" in page
    if edition.IS_PRO:
        assert "/api/verify/runs" in page and "/api/security" in page
    else:
        assert "/api/verify" not in page and "/api/security" not in page
        assert "/api/schedules" not in page
