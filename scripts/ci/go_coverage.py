# SPDX-License-Identifier: BUSL-1.1
"""Validate and concatenate atomic Go coverage profiles with bounded memory."""
from pathlib import Path
import shutil
import tempfile


HEADER = "mode: atomic\n"


def valid_profile(path, *, require_rows=False):
    try:
        with path.open(encoding="utf-8") as src:
            return src.readline(len(HEADER) + 1) == HEADER and (not require_rows or bool(src.read(1)))
    except FileNotFoundError:
        return False


def merge_profiles(profiles, output, *, require_rows=False):
    # Publish only after every input has been copied. Scratch and output can
    # reside on different filesystems, so stage alongside the destination.
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".go-coverage-") as staging:
        partial = Path(staging) / "merged"
        with partial.open("w", encoding="utf-8") as dest:
            dest.write(HEADER)
            for path in profiles:
                with path.open(encoding="utf-8") as src:
                    if src.readline(len(HEADER) + 1) != HEADER:
                        raise ValueError(f"non-atomic coverage profile: {path}")
                    first = src.read(1)
                    if require_rows and not first:
                        raise ValueError(f"empty coverage profile: {path}")
                    dest.write(first)
                    shutil.copyfileobj(src, dest, length=256 * 1024)
        partial.replace(output)
