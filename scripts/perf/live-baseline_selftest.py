#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Contract test for same-machine live receipt comparisons."""

import datetime
import importlib.util
import json
import os
import pathlib
import tempfile


script = pathlib.Path(__file__).with_name("live-baseline.py")
spec = importlib.util.spec_from_file_location("live_baseline", script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

fixture = {
    "profile": "live",
    "stack_profile": "eval-loopback-actual-listener-child-signer-uds",
    "generated_at": "2026-11-15T09:12:00Z",
    "served_stack": True,
    "load_phases": [{"name": "realistic", "samples": 4, "rate_multiplier": 1.25, "target_rate_multiplier": 1.25},
                    {"name": "peak", "samples": 8, "rate_multiplier": 2.5, "target_rate_multiplier": 2.5}],
    "summary": {"ok": True, "hot_paths": 8, "phases": ["realistic", "peak"], "measurements": 16, "met": 16, "failed": 0},
    "results": [],
    "hot_path_slos": [],
}

paths = {
    "api.issuance": "api", "api.inventory": "api", "api.graph_risk": "query",
    "api.secrets": "api", "protocol.enrollment": "protocol_http",
    "revocation.ocsp_crl": "revocation_http", "signer.rpc": "signing",
    "spine.projection_replay": "projections",
}
started = datetime.datetime.fromisoformat("2026-11-15T09:12:00+00:00")
for i, path in enumerate(paths):
    fixture["hot_path_slos"].append({
        "hot_path": path, "id": f"PERF-SLO-{i+1:03d}",
        "p50_ms": 10, "p95_ms": 20, "p99_ms": 40, "min_throughput_per_second": 25,
        "max_queue_saturation": .8, "max_projection_lag_events": 25, "error_budget_percent": .1,
    })
for phase in fixture["load_phases"]:
    for i, (path, pool) in enumerate(paths.items()):
        finished = started + datetime.timedelta(seconds=1)
        calls = (phase["samples"] + 1) * (2 if path == "api.issuance" else 1)
        fixture["results"].append({
            "hot_path": path, "phase": phase["name"], "samples": phase["samples"],
            "slo_id": f"PERF-SLO-{i+1:03d}", "served_stack": True,
            "transport": "served-route: " + path, "stack_profile": fixture["stack_profile"],
            "target_rate_per_second": 25 * phase["rate_multiplier"], "min_throughput_per_second": 25,
            "p50_ms": 5., "p95_ms": 7., "max_ms": 15., "p99_ms": 10.0, "throughput_per_second": 100.0, "met": True, "errors": 0,
            "queue_saturation": 0, "projection_lag_events": 0, "error_budget_percent": 0,
            "runtime_budget": {
                "run": fixture["generated_at"], "tenant_id": "11111111-1111-1111-1111-111111111111",
                "hot_path": path, "phase": phase["name"], "pool": pool,
                "start": started.isoformat(), "end": finished.isoformat(), "readings": 2,
                "queue_capacity": 64, "max_queued": 0, "submitted": calls,
                "responses": calls, "failed": 0, "head": 99, "applied": 99,
            },
        })
        started = finished

def shifted(seconds):
    moved = json.loads(json.dumps(fixture))
    def move(value):
        return (module.timestamp(value) + datetime.timedelta(seconds=seconds)).isoformat()
    moved["generated_at"] = move(moved["generated_at"])
    for row in moved["results"]:
        budget = row["runtime_budget"]
        budget.update(run=moved["generated_at"], start=move(budget["start"]), end=move(budget["end"]))
    return moved


with tempfile.TemporaryDirectory() as directory:
    baseline = pathlib.Path(directory) / "baseline.json"
    candidate = pathlib.Path(directory) / "candidate.json"
    baseline.write_text(json.dumps(fixture))
    candidate.write_text(json.dumps(shifted(30)))
    module.stamp(baseline)
    module.stamp(candidate)
    assert module.compare(baseline, candidate)["absolute_slo_passed"]

    beta = shifted(30)
    beta["profile"] = "live-beta"
    for row in beta["results"]:
        if row["hot_path"] == "api.issuance":
            row.pop("min_throughput_per_second")
            row["throughput_per_second"] = 20
    assert len(module.measurements(beta)) == 16
    beta["profile"] = "live"
    try:
        module.measurements(beta)
    except ValueError:
        pass
    else:
        raise AssertionError("beta issuance exception reached the live gate")

    current = candidate.read_bytes()
    original = baseline.read_bytes()
    for seconds in (0, -30, 5):
        candidate.write_text(json.dumps(shifted(seconds)))
        module.stamp(candidate)
        try:
            module.compare(baseline, candidate)
        except ValueError:
            pass
        else:
            raise AssertionError(f"same, reversed or overlapping run passed at {seconds}s")
    candidate.write_bytes(current)
    # An output path can alias a good baseline through more than its spelling.
    alias = baseline.with_name("link")
    hard = baseline.with_name("hard")
    alias.symlink_to(baseline)
    os.link(baseline, hard)
    module.separate_files(baseline, baseline.with_name("unused"))
    for path in (baseline, alias, hard):
        for check in (module.separate_files, module.compare):
            try:
                check(baseline, path)
            except ValueError as exc:
                assert "separate files" in str(exc)
            else:
                raise AssertionError("baseline reused as candidate")
    assert baseline.read_bytes() == original

    for defect in ("duplicate", "failed", "errors", "wrong-count", "false-string",
                   "absent", "null", "stale", "phase", "path", "tenant", "time",
                   "missing-counter", "wrong-ratio", "unobserved", "missing-path", "order",
                   "multiplier", "lag-breach", "queue-breach", "missing-route", "profile",
                   "rate", "latency", "non-finite", "summary-phases", "null-samples", "unserved",
                   "short-window", "short-runtime"):

        changed = json.loads(current)
        row = changed["results"][0]
        budget = row["runtime_budget"]
        if defect == "short-runtime":
            row["throughput_per_second"] = 1000.0
        elif defect == "short-window":
            budget["end"] = (module.timestamp(budget["start"]) + datetime.timedelta(microseconds=2)).isoformat()
        elif defect == "order":
            changed["load_phases"].reverse()
        elif defect == "multiplier":
            changed["load_phases"][1]["rate_multiplier"] = 1.25
        elif defect == "summary-phases":
            changed["summary"]["phases"].reverse()
        elif defect == "null-samples":
            changed["load_phases"][0]["samples"] = None
        elif defect == "lag-breach":
            budget["head"] += 26
            row["projection_lag_events"] = 26
        elif defect == "queue-breach":
            budget["max_queued"] = 64
            row["queue_saturation"] = 1
        elif defect == "missing-route":
            row.pop("transport")
        elif defect == "profile":
            row["stack_profile"] = "unknown"
        elif defect == "unserved":
            row.pop("served_stack")
        elif defect == "latency":
            row.update(p99_ms=41, max_ms=41)
        elif defect == "rate":
            row.update(throughput_per_second=24)
        elif defect == "non-finite":
            row.update(throughput_per_second=float("inf"))
        elif defect == "duplicate":
            changed["results"].append(changed["results"][0].copy())
        elif defect == "failed":
            changed["results"][0]["met"] = False
        elif defect == "errors":
            changed["results"][0]["errors"] = 1
        elif defect == "wrong-count":
            changed["summary"]["measurements"] = 2
        elif defect == "false-string":
            changed["summary"]["ok"] = "false"
        elif defect == "absent":
            del row["runtime_budget"]
        elif defect == "null":
            row["queue_saturation"] = None
        elif defect == "stale":
            budget["run"] = "2024-11-15T09:12:00Z"
        elif defect == "phase":
            budget["phase"] = "peak"
        elif defect == "path":
            budget["hot_path"] = "api.secrets"
        elif defect == "tenant":
            budget["tenant_id"] = "wrong"
        elif defect == "time":
            budget["end"] = budget["start"]
        elif defect == "missing-counter":
            del budget["head"]
        elif defect == "wrong-ratio":
            budget["max_queued"] = 1
        elif defect == "unobserved":
            budget["readings"] = 0
        elif defect == "missing-path":
            changed["results"].pop()
            changed["summary"].update(measurements=15, met=15)
        candidate.write_text(json.dumps(changed))
        saved = candidate.read_bytes()
        for check, args in ((module.stamp, (candidate,)), (module.compare, (baseline, candidate))):
            try:
                check(*args)
            except ValueError:
                pass
            else:
                raise AssertionError(f"{defect} receipt accepted")
        assert saved == candidate.read_bytes()
    candidate.write_bytes(current)

    changed = json.loads(candidate.read_text())
    changed["machine_fingerprint_sha256"] = "different-host"
    candidate.write_text(json.dumps(changed))
    try:
        module.compare(baseline, candidate)
    except ValueError as exc:
        assert "not stamped on this machine" in str(exc)
    else:
        raise AssertionError("different-machine candidate passed")

    saved = candidate.read_bytes()
    try:
        module.stamp(candidate)
    except ValueError:
        pass
    else:
        raise AssertionError("foreign receipt re-stamped")
    assert candidate.read_bytes() == saved
    candidate.write_bytes(current)
    changed = json.loads(candidate.read_text())
    changed["load_phases"][0]["samples"] = 8
    candidate.write_text(json.dumps(changed))
    try:
        module.compare(baseline, candidate)
    except ValueError as exc:
        assert "load_phases differs" in str(exc)
    else:
        raise AssertionError("incompatible phase passed")

print("live baseline self-test passed")
