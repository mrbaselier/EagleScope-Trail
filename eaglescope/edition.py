"""Which build is running.

* EagleScope Pro has the `eaglescope.pro` package (the licensed features).
* EagleScope Trail is made without that package (see the Trail sync in the maintainer notes).

Shared code asks this module and never imports `eaglescope.pro` directly, so the same shared files
work in both builds. Only Pro code may import `eaglescope.pro`.
"""
from __future__ import annotations

from importlib.util import find_spec
from typing import Any

from eaglescope.entitlements import TRIAL, Entitlements

IS_PRO: bool = find_spec("eaglescope.pro") is not None
EDITION = "pro" if IS_PRO else "trail"

TRAIL_BANNER = ("You are using EagleScope Trail. Advanced options, Unlimited domains, Nuclei checks, "
                "security scans and management reports are available in EagleScope Pro.")


def entitlements(conn) -> Entitlements:
    """What this installation may do right now. Trail is always the trial limits."""
    if not IS_PRO:
        return TRIAL
    from eaglescope.pro.licensing import current
    return current(conn)


def info() -> dict[str, Any]:
    return {"edition": EDITION, "banner": None if IS_PRO else TRAIL_BANNER}
