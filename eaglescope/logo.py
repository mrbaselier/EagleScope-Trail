"""The EagleScope logo as a data URI, so a page saved or downloaded on its own keeps its logo."""
from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

_LOGO = Path(__file__).resolve().parent / "static" / "img" / "eaglescope.png"


@lru_cache(maxsize=1)
def data_uri() -> str:
    return "data:image/png;base64," + base64.b64encode(_LOGO.read_bytes()).decode("ascii")
