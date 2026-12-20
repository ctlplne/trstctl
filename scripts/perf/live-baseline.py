#!/usr/bin/env python3
"""Stamp and compare live receipts from one physical test host.

The absolute SLO gate runs before comparison. This reports baseline deltas
without introducing a new, noise-sensitive performance budget.
"""

import argparse
import hashlib
import json
import os
import pathlib
import platform
import sys


def machine_fingerprint():
    machine = "|".join(
        (platform.node(), platform.machine(), platform.processor(), str(os.cpu_count()))
    )
    return hashlib.sha256(machine.encode()).hexdigest()


def read(path):
    return json.loads(pathlib.Path(path).read_text())


def separate_files(baseline, candidate):
    baseline, candidate = pathlib.Path(baseline), pathlib.Path(candidate)
    if not baseline.is_file():
        raise ValueError("baseline must be an existing file")
    if candidate.exists() and baseline.samefile(candidate):
        raise ValueError("baseline and candidate must be separate files")


def measurements(receipt):
    rows = {}
    for row in receipt["results"]:
        key = row["hot_path"], row["phase"]
        if key in rows:
            raise ValueError(f"duplicate live measurement for {key}")
        if row.get("met", True) is not True or row.get("errors", 0) != 0 or row.get("failures"):
            raise ValueError(f"failed live measurement for {key}")
        rows[key] = row
    summary = receipt["summary"]
    if (not rows or summary.get("measurements", len(rows)) != len(rows)
            or summary.get("met", len(rows)) != len(rows) or summary.get("failed", 0) != 0):
        raise ValueError("live summary disagrees with measurements")
    return rows


def stamp(path):
    receipt = read(path)
    if receipt.get("profile") not in ("live", "live-beta") or receipt.get("summary", {}).get("ok") is not True:
        raise ValueError("only a passing live receipt can become a baseline")
    measurements(receipt)
    receipt["machine_fingerprint_sha256"] = machine_fingerprint()
    pathlib.Path(path).write_text(json.dumps(receipt, indent=2) + "\n")


def compare(baseline_path, candidate_path):
    separate_files(baseline_path, candidate_path)
    baseline, candidate = read(baseline_path), read(candidate_path)
    host = machine_fingerprint()
    if baseline.get("machine_fingerprint_sha256") != host:
        raise ValueError("baseline was not stamped on this machine; capture a same-machine baseline")
    if candidate.get("machine_fingerprint_sha256") != host:
        raise ValueError("candidate was not stamped on this machine")
    if baseline.get("summary", {}).get("ok") is not True or candidate.get("summary", {}).get("ok") is not True:
        raise ValueError("baseline and candidate must both pass the unchanged absolute SLO gate")
    for key in ("profile", "stack_profile", "load_phases"):
        if baseline.get(key) != candidate.get(key):
            raise ValueError(f"incompatible live receipt: {key} differs")
    old, new = measurements(baseline), measurements(candidate)
    if old.keys() != new.keys():
        raise ValueError("live hot-path and phase sets differ")
    deltas = []
    for key in sorted(old):
        before, after = old[key], new[key]
        if before["samples"] != after["samples"]:
            raise ValueError(f"sample count differs for {key}")
        deltas.append(
            {
                "hot_path": key[0],
                "phase": key[1],
                "p99_ms_baseline": before["p99_ms"],
                "p99_ms_candidate": after["p99_ms"],
                "throughput_per_second_baseline": before["throughput_per_second"],
                "throughput_per_second_candidate": after["throughput_per_second"],
            }
        )
    return {"same_machine": True, "absolute_slo_passed": True, "deltas": deltas}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("stamp").add_argument("receipt")
    for command in ("preflight", "compare"):
        comparison = commands.add_parser(command)
        comparison.add_argument("baseline")
        comparison.add_argument("candidate")
    args = parser.parse_args()
    try:
        if args.command == "stamp":
            stamp(args.receipt)
        elif args.command == "preflight":
            separate_files(args.baseline, args.candidate)
        else:
            print(json.dumps(compare(args.baseline, args.candidate), indent=2))
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"live baseline: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
