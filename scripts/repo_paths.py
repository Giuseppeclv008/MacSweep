"""Path validation shared by the repository scripts. Reuse it for any path taken from arguments."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))


def inside_repo(raw: str) -> Path:
    """Resolve `raw` (following symlinks) and refuse anything outside the repository."""
    resolved = os.path.realpath(raw)
    if os.path.commonpath([REPO_ROOT, resolved]) != REPO_ROOT:
        raise ValueError(f"path is outside the repository: {raw}")
    return Path(resolved)
