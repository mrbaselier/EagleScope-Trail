"""Admin edits to the scoring weights: each rule's points, and each bucket's cap.

The changes are kept in weights.yaml in the data folder, not in config/rules.yaml. The
config folder is often read-only to the app, and the team's rules file stays as written.
Loading the rules applies the changes on top of rules.yaml (see scoring.rules).

A change is checked first: the merged rules must load and validate. The previous changes
are kept as weights.previous.yaml. Existing scores do not change by themselves; they are
re-derived by `eaglescope rescore`, and new scans use the new numbers straight away.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import yaml

from eaglescope.scoring.rules import (
    RuleError,
    load_ruleset,
    load_weight_overrides,
    weights_path,
)

MAX_POINTS = 100


def read_weights(config_dir: Path, data_dir: Path | None = None) -> dict:
    """The numbers in effect now (rules.yaml with the admin's changes applied), with names to show them."""
    ruleset = load_ruleset(config_dir, data_dir=data_dir)
    raw_buckets = ((yaml.safe_load((config_dir / "rules.yaml").read_text(encoding="utf-8")) or {})
                   .get("buckets") or {})
    buckets = [{"key": key, "label": (ruleset.buckets.get(key) or {}).get("label", key),
                "cap": int((ruleset.buckets.get(key) or {}).get("cap", 0))}
               for key in raw_buckets]
    rules = [{"id": r.id, "title": r.title, "bucket": r.bucket, "family": r.family,
              "severity": r.severity, "points": r.points}
             for r in ruleset.rules if r.points is not None]
    changed = load_weight_overrides(data_dir)
    return {"buckets": buckets, "rules": rules, "max_points": MAX_POINTS,
            "changed": len(changed["points"]) + len(changed["caps"])}


def _check_ints(points: dict, caps: dict) -> None:
    for label, value in [*((f"rule {k}", v) for k, v in points.items()),
                         *((f"bucket {k}", v) for k, v in caps.items())]:
        if isinstance(value, bool) or not isinstance(value, int):
            raise RuleError(f"{label}: the value must be a whole number")
        if not 0 <= value <= MAX_POINTS:
            raise RuleError(f"{label}: the value must be between 0 and {MAX_POINTS}")


def save_weights(config_dir: Path, points: dict, caps: dict, data_dir: Path | None = None) -> dict:
    """Keep the new numbers if the merged rules load and validate. Raises RuleError otherwise."""
    points = {str(k): v for k, v in (points or {}).items()}
    caps = {str(k): v for k, v in (caps or {}).items()}
    _check_ints(points, caps)

    base = load_ruleset(config_dir, overrides={"points": {}, "caps": {}})
    known_rules = {r.id for r in base.rules if r.points is not None}
    unknown = (set(points) - known_rules) | (set(caps) - set(base.buckets))
    if unknown:
        raise RuleError("not found in rules.yaml: " + ", ".join(sorted(unknown)))

    current = load_weight_overrides(data_dir)
    merged = {"points": {**current["points"], **points}, "caps": {**current["caps"], **caps}}
    load_ruleset(config_dir, overrides=merged)  # raises RuleError if the result is invalid

    target = weights_path(data_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.copy(target, target.parent / "weights.previous.yaml")
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".weights-", suffix=".yaml")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        yaml.safe_dump(merged, handle, sort_keys=True)
    os.replace(tmp, target)
    return read_weights(config_dir, data_dir)
