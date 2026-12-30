#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Exercise the Makefile control, substituting only the analyzer build and process."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


# Synthetic process output. The native leak fixture runs in the captured-soak job.
def rejection():
    trends = []
    for name in ("rss_bytes", "heap_bytes", "goroutine", "fd", "projection_lag", "outbox_lag", "storage"):
        trends.append(dict(metric=name + "_growth", kind="leak-slope", slope_per_min=2, observed=2, limit=1, ok=False))
    for name in ("queue_rejects_rate", "signer_restarts_rate"):
        trends.append(dict(metric=name, kind="counter-rate", observed=2, limit=1, ok=False))
    for name in ("rss_bytes", "heap_bytes", "goroutines", "open_fds", "projection_lag_events",
                 "outbox_lag_items", "p95_ms", "p99_ms", "db_pool_utilization"):
        trends.append(dict(metric=name, kind="gauge-ceiling", observed=2, peak=2, limit=1, ok=False))
    return dict(schema_version=1, profile="selftest-fail", samples=120, duration_sec=7140,
                trends=trends, summary=dict(ok=False, metrics=len(trends), breached=len(trends)))


class LeakControl(unittest.TestCase):
    def run_control(self, report, status, expected, healthy=0):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "soak.json"
            leak = Path(str(out) + ".fail")
            # A prior run's valid report must never excuse a missing report.
            leak.write_text(json.dumps(dict(rejection(), marker="stale")))
            stub = Path(directory) / "go"
            stub.write_text("""#!/bin/sh
if [ "$1" = build ] && [ "$2" = -o ]; then
  cp "$0" "$3" && chmod 700 "$3" || exit 90
  exit 0
fi
case " $* " in
  *' --selftest-fail '*) printf '%s' "$NEGATIVE_REPORT"; exit "$NEGATIVE_STATUS" ;;
  *' --selftest-ok '*) echo 'healthy invoked'; exit "$HEALTHY_STATUS" ;;
  *) exit 99 ;;
esac
""")
            stub.chmod(0o700)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"],
                       SOAK_OUT=str(out), SOAK_SAMPLES="120", SOAK_STEP_SECONDS="60",
                       NEGATIVE_REPORT=report, NEGATIVE_STATUS=str(status), HEALTHY_STATUS=str(healthy))
            env.pop("MAKEFLAGS", None)
            result = subprocess.run(["make", "--no-print-directory", "soak"],
                                    cwd=Path(__file__).resolve().parents[2], env=env,
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)
            self.assertEqual("healthy invoked" in result.stdout, expected or healthy != 0)
            if expected:
                self.assertEqual(json.loads(leak.read_bytes()), json.loads(report))

    def test_rejects_wrong_reason(self):
        valid = rejection()
        wrong = rejection()
        wrong["trends"][0]["metric"] = "unrelated"
        flat = rejection()
        flat["trends"][0]["observed"] = 0
        malformed = rejection()
        malformed["trends"][0]["limit"] = True
        truncated = rejection()
        truncated["trends"].pop(-2)
        truncated["summary"].update(metrics=17, breached=17)
        incomplete = rejection()
        incomplete["summary"]["breached"] -= 1
        for label, data, status in [
            ("startup failed", "", 1), ("parse failed", "broken", 1),
            ("unexpected success", json.dumps(valid), 0), ("runtime failed", json.dumps(valid), 42),
            ("wrong cause", json.dumps(wrong), 1), ("no RSS leak", json.dumps(flat), 1),
            ("inconsistent result", json.dumps(incomplete), 1),
            ("truncated trends", json.dumps(truncated), 1),
            ("malformed limit", json.dumps(malformed), 1),
            ("wrong profile", json.dumps(dict(valid, profile="selftest-ok")), 1),
        ]:
            with self.subTest(label=label):
                self.run_control(data, status, False)

    def test_requires_both_controls(self):
        self.run_control(json.dumps(rejection()), 1, True)
        self.run_control(json.dumps(rejection()), 1, False, healthy=1)


if __name__ == "__main__":
    unittest.main()
