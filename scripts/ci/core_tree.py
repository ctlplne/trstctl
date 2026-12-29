#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Make a copy of the source without ee/ for the two Core proofs.

The copy takes every file that git tracks or would add, except ee/ and the
committed console build (internal/webui/dist): a committed build output could
hold paid screens, so the Core proofs build their own.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED = ("ee/", "internal/webui/dist/")
PLACEHOLDER = "<!doctype html><title>trstctl</title><p>Console not built.</p>\n"


def source_files(root: Path = ROOT) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         cwd=root, check=True, capture_output=True).stdout.decode()
    return sorted(name for name in out.split("\0") if name and (root / name).is_file())


def copy_core(dest: Path, root: Path = ROOT) -> None:
    for name in source_files(root):
        if name.startswith(EXCLUDED):
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, target)
        shutil.copymode(root / name, target)
    if (dest / "ee").exists():
        raise SystemExit("core copy still has ee/")
    dist = dest / "internal" / "webui" / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text(PLACEHOLDER)
