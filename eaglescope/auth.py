"""The setup key.

Named accounts with passwords, MFA and roles are in accounts.py. This module
keeps one thing: the setup key. It is generated once on first container start
and printed once in the logs. It is checked only by /api/auth/setup, which
creates the first admin account, and is refused everywhere else. After that
it does nothing, and can be left in place or removed from the data folder.

`EAGLESCOPE_AUTH_KEY` overrides the stored key, for docker-compose or CI.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

KEY_FILE_NAME = "auth.key"
ENV_VAR = "EAGLESCOPE_AUTH_KEY"


def get_or_create_key(data_dir: Path) -> tuple[str, bool]:
    """The setup key, and whether it was just generated (so the caller logs it
    once, on first creation, and not on every restart that reuses the file).

    `EAGLESCOPE_AUTH_KEY` overrides the stored file entirely — useful for
    docker-compose or CI, where a fixed key set via environment is more
    convenient than reading container logs for a generated one.
    """
    env_key = os.environ.get(ENV_VAR)
    if env_key:
        return env_key, False

    path = data_dir / KEY_FILE_NAME
    if path.exists():
        return path.read_text(encoding="utf-8").strip(), False

    return _write_new_key(path), True


def _write_new_key(path: Path) -> str:
    key = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass  # best-effort — some mounted filesystems (e.g. certain volume
              # drivers) don't support POSIX permission bits at all.
    return key
