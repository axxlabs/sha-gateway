# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""sha gateway."""

import os
import subprocess
from pathlib import Path

# SPEC §10.2: a build from a release-N tag is "release N" (SHA_RELEASE, set by deploy/update.sh); anything built
# from main is "hot-staging"; both are followed by the commit.
_number = os.environ.get("SHA_RELEASE", "").strip()
RELEASE = f"release {_number}" if _number.isdigit() else "hot-staging"


def _build() -> str:
    """The commit: from the image build (SHA_BUILD), or the source checkout when run from one."""
    if build := os.environ.get("SHA_BUILD", "").strip():
        return build[:12]
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=Path(__file__).parent,
            capture_output=True,
            text=True,
            timeout=2,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


BUILD = _build()
__version__ = f"{RELEASE} ({BUILD})"
