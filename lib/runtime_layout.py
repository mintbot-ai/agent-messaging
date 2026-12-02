"""Where this extension keeps its data: its AXP state directory.

The store was written for a host that names its own directories; here both
of its roots are redirected into ``AXP_STATE_DIR`` (see ``paths``).
"""
from __future__ import annotations

import os
from pathlib import Path


def state_dir() -> Path:
    return Path(os.environ["AXP_STATE_DIR"])


def path(default: str) -> Path:
    return state_dir() / "keys" / Path(default).name
