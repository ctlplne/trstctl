#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Require one pass for each named case in a single package's go test -json stream."""
import json
import re
import sys


def verify(names, events, children=()):
    if not names or len(set(names)) != len(names) or not all(re.fullmatch(r"Test\w+", n) for n in names):
        raise ValueError("expected distinct top-level Go test names")
    if len(set(children)) != len(children) or not all(
        re.fullmatch(r"Test\w+/\w+", child) and child.split("/", 1)[0] in names
        for child in children
    ):
        raise ValueError("expected distinct named children of selected Go tests")
    actions = {n: [] for n in (*names, *children)}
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
        if child and name in actions:
            actions[name].append(action)
        if not child or action in ("skip", "fail"):
            actions[parent].append(action)
    # Never echo raw CLI output or dynamic subtest names into public CI.
    missing = [name for name, seen in actions.items() if seen != ["run", "pass"]]
    if missing:
        raise ValueError("required tests did not each run and pass once: " + ", ".join(missing))
    if package != ["pass"]:
        raise ValueError("missing or unsuccessful package result")
    return [*names, *children]


if __name__ == "__main__":
    try:
        if len(sys.argv) not in (2, 3):
            raise ValueError("expected parent cases and optional required children")
        children = sys.argv[2].split("|") if len(sys.argv) == 3 else ()
        passed = verify(sys.argv[1].split("|"), (json.loads(line) for line in sys.stdin), children)
    except (KeyError, ValueError) as error:
        raise SystemExit(f"FAIL: {error}") from None
    for case in passed:
        print(f"PASS: {case}")
