"""The weights editor: changes are kept in the data folder, applied when the rules load, and
refused unless the merged rules validate. rules.yaml itself is never written."""
import shutil
from pathlib import Path

import pytest

from eaglescope.scoring import weights
from eaglescope.scoring.rules import RuleError, load_ruleset

REPO_CONFIG = Path(__file__).resolve().parents[1] / "config"


@pytest.fixture
def config(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    for name in ("rules.yaml", "lifecycle.yaml", "takeover.yaml"):
        shutil.copy(REPO_CONFIG / name, cfg / name)
    return cfg


@pytest.fixture
def data(tmp_path):
    return tmp_path / "data"


def _points(config_dir, data_dir, rule_id):
    return next(r["points"] for r in weights.read_weights(config_dir, data_dir)["rules"] if r["id"] == rule_id)


def test_read_lists_rule_points_and_bucket_caps(config, data):
    data_out = weights.read_weights(config, data)
    assert any(r["id"] == "TAKEOVER_HIGH" for r in data_out["rules"])
    assert {b["key"] for b in data_out["buckets"]} >= {"exposure", "hygiene", "sensitivity"}
    assert data_out["changed"] == 0


def test_save_keeps_rules_yaml_and_applies_the_change(config, data):
    before = (config / "rules.yaml").read_bytes()
    old = _points(config, data, "TAKEOVER_HIGH")
    out = weights.save_weights(config, {"TAKEOVER_HIGH": old + 1}, {"exposure": 25, "hygiene": 30}, data_dir=data)
    assert (config / "rules.yaml").read_bytes() == before
    assert _points(config, data, "TAKEOVER_HIGH") == old + 1
    assert out["changed"] == 3
    caps = {b["key"]: b["cap"] for b in out["buckets"]}
    assert caps["exposure"] == 25 and caps["hygiene"] == 30
    ruleset = load_ruleset(config, data_dir=data)
    assert ruleset.buckets["exposure"]["cap"] == 25


def test_a_second_save_keeps_the_earlier_changes_and_keeps_a_copy(config, data):
    weights.save_weights(config, {"TAKEOVER_HIGH": 33}, {}, data_dir=data)
    weights.save_weights(config, {}, {"hygiene": 30}, data_dir=data)
    assert _points(config, data, "TAKEOVER_HIGH") == 33
    assert (data / "weights.previous.yaml").exists()


def test_the_config_folder_is_not_needed_writable(config, data):
    config.chmod(0o555)
    try:
        weights.save_weights(config, {"TAKEOVER_HIGH": 22}, {}, data_dir=data)
        assert _points(config, data, "TAKEOVER_HIGH") == 22
    finally:
        config.chmod(0o755)


@pytest.mark.parametrize("points, caps, message", [
    ({"TAKEOVER_HIGH": 101}, {}, "between 0 and 100"),
    ({"TAKEOVER_HIGH": -1}, {}, "between 0 and 100"),
    ({"TAKEOVER_HIGH": True}, {}, "whole number"),
    ({"TAKEOVER_HIGH": 2.5}, {}, "whole number"),
    ({"NO_SUCH_RULE": 5}, {}, "not found in rules.yaml"),
    ({}, {"nonsense": 5}, "not found in rules.yaml"),
])
def test_bad_values_are_refused_and_nothing_is_saved(config, data, points, caps, message):
    with pytest.raises(RuleError, match=message):
        weights.save_weights(config, points, caps, data_dir=data)
    assert not (data / "weights.yaml").exists()


def test_a_saved_weight_shows_in_the_rules_api_at_once(tmp_path, monkeypatch):
    """The rules the page reads are cached, so the cache must follow a saved change."""
    from _auth_helpers import bearer_for_admin  # noqa: F401  (ensures the auth helper is importable)

    from eaglescope import accounts
    from eaglescope.config import load_config
    from eaglescope.db.connection import connect
    from eaglescope.db.migrate import migrate
    from eaglescope.server import create_app

    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path / "data")
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: conf)
    db = connect(conf.db_path)
    migrate(db)
    bearer_for_admin(conf)
    uid = accounts.user_by_name(db, "test-admin")["id"]
    cookie, csrf = accounts.create_session(db, uid)
    db.close()

    app = create_app(conf)
    client = app.test_client()
    client.set_cookie("eagle_session", cookie)

    def points_for(rule_id):
        rules = client.get("/api/rules").get_json()["rules"]
        return next(r["points"] for r in rules if r["id"] == rule_id)

    before = points_for("TAKEOVER_HIGH")
    res = client.put("/api/scoring/weights", json={"points": {"TAKEOVER_HIGH": before + 7}},
                     headers={"X-CSRF-Token": csrf})
    assert res.status_code == 200, res.get_json()
    assert points_for("TAKEOVER_HIGH") == before + 7
