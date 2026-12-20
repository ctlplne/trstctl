#!/usr/bin/env python3
"""Contract test for same-machine live receipt comparisons."""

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
    "load_phases": [{"name": "realistic", "samples": 4}],
    "summary": {"ok": True},
    "results": [
        {
            "hot_path": "api.issuance",
            "phase": "realistic",
            "samples": 4,
            "p99_ms": 10.0,
            "throughput_per_second": 100.0,
        }
    ],
}

with tempfile.TemporaryDirectory() as directory:
    baseline = pathlib.Path(directory) / "baseline.json"
    candidate = pathlib.Path(directory) / "candidate.json"
    baseline.write_text(json.dumps(fixture))
    candidate.write_text(json.dumps(fixture))
    module.stamp(baseline)
    module.stamp(candidate)
    assert module.compare(baseline, candidate)["absolute_slo_passed"]

    # An output path can alias a good baseline through more than its spelling.
    original = baseline.read_bytes()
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

    for defect in ("duplicate", "failed", "errors", "wrong-count", "false-string"):
        changed = json.loads(original)
        if defect == "duplicate":
            changed["results"].append(changed["results"][0].copy())
        elif defect == "failed":
            changed["results"][0]["met"] = False
        elif defect == "errors":
            changed["results"][0]["errors"] = 1
        elif defect == "wrong-count":
            changed["summary"]["measurements"] = 2
        else:
            changed["summary"]["ok"] = "false"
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
    candidate.write_bytes(original)

    changed = json.loads(candidate.read_text())
    changed["machine_fingerprint_sha256"] = "different-host"
    candidate.write_text(json.dumps(changed))
    try:
        module.compare(baseline, candidate)
    except ValueError as exc:
        assert "not stamped on this machine" in str(exc)
    else:
        raise AssertionError("different-machine candidate passed")

    module.stamp(candidate)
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
