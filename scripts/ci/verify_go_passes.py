#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Require one pass for each named case in a single package's go test -json stream."""
import json
import re
import sys


def verify(names, events):
    if not names or len(set(names)) != len(names) or not all(re.fullmatch(r"Test\w+", n) for n in names):
        raise ValueError("expected distinct top-level Go test names")
    actions = {n: [] for n in names}
    package = []
    for event in events:
        name, action = event.get("Test", ""), event["Action"]
        if action not in ("run", "pass", "skip", "fail"):
            continue
        if not name:
            package.append(action)
            continue
        parent, child, _ = name.partition("/")
        if parent not in actions:
            raise ValueError("unexpected test outside the selected cases")
        if not child or action in ("skip", "fail"):
            actions[parent].append(action)
    # Never echo raw CLI output or dynamic subtest names into public CI.
    missing = [name for name in names if actions[name] != ["run", "pass"]]
    if missing:
        raise ValueError("required tests did not each run and pass once: " + ", ".join(missing))
    if package != ["pass"]:
        raise ValueError("missing or unsuccessful package result")
    return names


if __name__ == "__main__":
    try:
        passed = verify(sys.argv[1].split("|"), (json.loads(line) for line in sys.stdin))
    except (KeyError, ValueError) as error:
        raise SystemExit(f"FAIL: {error}") from None
    for case in passed:
        print(f"PASS: {case}")
