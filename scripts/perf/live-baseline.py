#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Stamp and compare live receipts from one physical test host.

The absolute SLO gate runs before comparison. This reports baseline deltas
without introducing a new, noise-sensitive performance budget.
"""

import argparse
import datetime
import hashlib
import json
import math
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


POOLS = {
    "api.issuance": "api", "api.inventory": "api", "api.graph_risk": "query",
    "api.secrets": "api", "protocol.enrollment": "protocol_http",
    "revocation.ocsp_crl": "revocation_http", "signer.rpc": "signing",
    "spine.projection_replay": "projections",
}


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing live observation time")
    instant = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        raise ValueError("live observation time needs a timezone")
    return instant


def number(obj, field):
    value = obj.get(field)
    if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid live value for {field}")
    return value


def check_budget(row, run, previous, slo):
    budget = row.get("runtime_budget")
    path = row["hot_path"]
    if (not isinstance(budget, dict) or budget.get("run") != run
            or budget.get("tenant_id") != "11111111-1111-1111-1111-111111111111"
            or budget.get("phase") != row["phase"] or budget.get("hot_path") != path
            or path not in POOLS or budget.get("pool") != POOLS[path]):
        raise ValueError(f"missing or mismatched runtime budget for {path}")
    start, end = timestamp(budget.get("start")), timestamp(budget.get("end"))
    if start < previous or end <= start:
        raise ValueError(f"stale or overlapping runtime budget for {path}")
    # This serial driver finishes the warm-up and every timed request
    # inside the window. datetime may round an RFC3339 instant to microseconds.
    elapsed = row["samples"] / row["throughput_per_second"]
    if elapsed > (end - start).total_seconds() + 1e-6 or row["max_ms"] / 1000 > elapsed + 1e-6:
        raise ValueError(f"impossible live duration for {path}")
    for field in ("queue_capacity", "max_queued", "submitted", "readings", "responses", "failed", "head", "applied"):
        if type(budget.get(field)) is not int or budget[field] < 0:
            raise ValueError(f"invalid runtime budget counter {field}")
    calls = (row["samples"] + 1) * (2 if path == "api.issuance" else 1)
    if (budget["responses"] != calls or budget["failed"] or budget["submitted"] < calls
            or budget["readings"] < 2 or not budget["head"] or budget["head"] < budget["applied"]
            or not budget["queue_capacity"] or budget["max_queued"] > budget["queue_capacity"]):
        raise ValueError(f"incomplete runtime budget for {path}")
    observed = {
        "projection_lag_events": budget["head"] - budget["applied"],
        "queue_saturation": budget["max_queued"] / budget["queue_capacity"],
        "error_budget_percent": 100 * budget["failed"] / calls,
    }
    for field, expected in observed.items():
        if type(row.get(field)) not in (float, int) or row[field] != expected:
            raise ValueError(f"missing or inconsistent live observation {field}")
    if (observed["queue_saturation"] > number(slo, "max_queue_saturation")
            or observed["projection_lag_events"] > number(slo, "max_projection_lag_events")
            or observed["error_budget_percent"] > number(slo, "error_budget_percent")):
        raise ValueError(f"live observation exceeds its budget for {path}")
    return end


def check_timing(row, slo, multiplier, profile):
    latency = [number(row, key) for key in ("p50_ms", "p95_ms", "p99_ms", "max_ms")]
    if not latency[0] or latency != sorted(latency):
        raise ValueError("invalid live latency distribution")
    for field in ("p50_ms", "p95_ms", "p99_ms"):
        if row[field] > number(slo, field):
            raise ValueError(f"live {field} over budget")
    rate = number(slo, "min_throughput_per_second")
    floor = 0 if profile == "live-beta" and row["hot_path"] == "api.issuance" else rate
    if (not rate or number(row, "target_rate_per_second") != multiplier * rate
            or row.get("min_throughput_per_second", 0) != floor
            or not number(row, "throughput_per_second") or row["throughput_per_second"] < floor):
        raise ValueError("inconsistent or failed live throughput")


def measurements(receipt):
    phases = {p["name"]: p["samples"] for p in receipt["load_phases"]}
    multipliers = {"realistic": 1.25, "peak": 2.50}
    slos = {slo["hot_path"]: slo for slo in receipt.get("hot_path_slos", [])}
    if (receipt.get("profile") not in ("live", "live-beta")
            or receipt.get("stack_profile") != "eval-loopback-actual-listener-child-signer-uds"
            or receipt.get("served_stack") is not True or len(receipt["load_phases"]) != 2
            or list(phases) != list(multipliers) or any(type(n) is not int for n in phases.values())
            or phases["realistic"] < 1 or phases["peak"] != 2 * phases["realistic"]
            or set(slos) != set(POOLS) or len(receipt["hot_path_slos"]) != len(POOLS)):
        raise ValueError("incomplete live workload")
    for phase in receipt["load_phases"]:
        for key in ("rate_multiplier", "target_rate_multiplier"):
            if phase.get(key) != multipliers[phase["name"]]:
                raise ValueError("invalid live phase multiplier")
    previous = timestamp(receipt.get("generated_at"))
    rows = {}
    for row in receipt["results"]:
        key = row["hot_path"], row["phase"]
        if key in rows:
            raise ValueError(f"duplicate live measurement for {key}")
        slo = slos.get(row["hot_path"])
        phase = "realistic" if len(rows) < len(POOLS) else "peak"
        if (not slo or not slo.get("id") or row.get("slo_id") != slo["id"] or row["phase"] != phase
                or row.get("met") is not True or type(row.get("errors")) is not int or row["errors"] != 0
                or row.get("failures") or row.get("served_stack") is not True
                or row.get("stack_profile") != receipt["stack_profile"]
                or not isinstance(row.get("transport"), str) or not row["transport"].startswith("served-route: ")
                or type(row.get("samples")) is not int or phases[phase] != row["samples"]):
            raise ValueError(f"failed live measurement for {key}")
        check_timing(row, slo, multipliers[phase], receipt["profile"])
        previous = check_budget(row, receipt["generated_at"], previous, slo)
        rows[key] = row
    summary = receipt["summary"]
    if (summary.get("ok") is not True or summary.get("phases") != list(phases)
            or len(rows) != len(POOLS) * len(phases) or summary.get("hot_paths") != len(POOLS)
            or summary.get("measurements") != len(rows)
            or summary.get("met") != len(rows) or summary.get("failed") != 0):
        raise ValueError("live summary disagrees with measurements")
    return rows


def stamp(path):
    receipt = read(path)
    if receipt.get("profile") not in ("live", "live-beta") or receipt.get("summary", {}).get("ok") is not True:
        raise ValueError("only a passing live receipt can become a baseline")
    measurements(receipt)
    host = machine_fingerprint()
    if receipt.get("machine_fingerprint_sha256", host) != host:
        raise ValueError("cannot re-stamp a receipt from a different machine")
    receipt["machine_fingerprint_sha256"] = host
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
    for key in ("profile", "stack_profile", "load_phases", "hot_path_slos"):
        if baseline.get(key) != candidate.get(key):
            raise ValueError(f"incompatible live receipt: {key} differs")
    old, new = measurements(baseline), measurements(candidate)
    if timestamp(candidate["generated_at"]) < timestamp(baseline["results"][-1]["runtime_budget"]["end"]):
        raise ValueError("candidate must be a separate run after the baseline")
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
            baseline = read(args.baseline)
            if baseline.get("machine_fingerprint_sha256") != machine_fingerprint():
                raise ValueError("baseline was not stamped on this machine")
            measurements(baseline)
        else:
            print(json.dumps(compare(args.baseline, args.candidate), indent=2))
    except (OSError, KeyError, TypeError, ValueError, OverflowError, AttributeError) as exc:
        print(f"live baseline: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
