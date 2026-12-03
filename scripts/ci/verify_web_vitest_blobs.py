#!/usr/bin/env python3
"""Require every web test shard before merging its coverage."""

import json
import sys
from pathlib import Path


def verify(directory: Path, count: int) -> None:
    if count < 1 or not directory.is_dir():
        raise ValueError("web test report directory or shard count is invalid")
    expected = {f"web-vitest-shard-{index}.json" for index in range(1, count + 1)}
    actual = {path.name for path in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"web test reports differ: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}")
    for name in sorted(expected):
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"web test report is missing or empty: {name}")
        try:
            content = json.loads(path.read_text())
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"web test report is malformed: {name}") from exc
        if not isinstance(content, list) or not content:
            raise ValueError(f"web test report has no results: {name}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: verify_web_vitest_blobs.py <directory> <shard-count>")
    try:
        verify(Path(sys.argv[1]), int(sys.argv[2]))
    except (ValueError, OSError) as exc:
        raise SystemExit(f"FAIL: {exc}") from exc
    print(f"ok: all {sys.argv[2]} web test shard reports are present")
