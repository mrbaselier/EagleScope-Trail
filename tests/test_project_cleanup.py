"""Deleting a project or resetting the store removes its evidence folders
(screenshots, stored responses, re-check screenshots), and nothing else."""
from __future__ import annotations

from pathlib import Path

import pytest

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline, store

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo-scan.csv"


def _ingest(conn, cfg, project, source=FIXTURE):
    pipeline.ingest(conn, cfg, source, project=project, label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    return conn.execute("SELECT id, project_id, run_key FROM runs "
                        "ORDER BY id DESC LIMIT 1").fetchone()


def _evidence(cfg, run_key, project_id):
    run_dir = cfg.evidence_dir / run_key / "screenshot"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "shot.png").write_bytes(b"png")
    recheck = cfg.evidence_dir / "rechecks" / str(project_id)
    recheck.mkdir(parents=True, exist_ok=True)
    (recheck / "host.png").write_bytes(b"png")
    return run_dir.parent, recheck


def test_deleting_a_project_removes_its_evidence_and_nothing_else(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    doomed = _ingest(conn, cfg, "doomed")
    kept = _ingest(conn, cfg, "kept", source=DEMO)
    assert kept["run_key"] != doomed["run_key"]
    doomed_run, doomed_recheck = _evidence(cfg, doomed["run_key"], doomed["project_id"])
    kept_run, kept_recheck = _evidence(cfg, kept["run_key"], kept["project_id"])

    store.delete_project(conn, doomed["project_id"], raw_dir=cfg.raw_dir,
                         evidence_dir=cfg.evidence_dir)
    conn.close()

    assert not doomed_run.exists()
    assert not doomed_recheck.exists()
    assert kept_run.exists() and (kept_run / "screenshot" / "shot.png").exists()
    assert kept_recheck.exists()


def test_reset_clears_all_evidence(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    run = _ingest(conn, cfg, "any")
    run_dir, recheck = _evidence(cfg, run["run_key"], run["project_id"])
    store.reset_all(conn, raw_dir=cfg.raw_dir, evidence_dir=cfg.evidence_dir)
    conn.close()
    assert not run_dir.exists() and not recheck.exists()
    assert cfg.evidence_dir.is_dir() and not any(cfg.evidence_dir.iterdir())
