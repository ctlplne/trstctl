#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Verify why the native soak analyzer rejected its synthetic leak fixture."""

import json
import math
import sys


def verify(report, profile, samples, step):
    expected = "selftest-fail" if profile == "soak" else profile
    if (report["schema_version"] != 1 or report["profile"] != expected
            or report["samples"] != samples or report["duration_sec"] != (samples - 1) * step):
        raise ValueError("wrong leak fixture or time series")
    trends = report["trends"]
    summary = report["summary"]
    if (summary["ok"] is not False or summary["metrics"] != len(trends)
            or summary["breached"] != sum(t["ok"] is False for t in trends)):
        raise ValueError("inconsistent leak verdict")
    by_name = {t["metric"]: t for t in trends}
    if len(by_name) != len(trends):
        raise ValueError("duplicate trend")
    # The analyzer owns the numeric budgets. Require each intended failure,
    # even when an unrelated latency ceiling would also reject the series.
    required = {
        "leak-slope": ("rss_bytes_growth", "heap_bytes_growth", "goroutine_growth", "fd_growth",
                       "projection_lag_growth", "outbox_lag_growth", "storage_growth"),
        "gauge-ceiling": ("rss_bytes", "heap_bytes", "goroutines", "open_fds", "projection_lag_events",
                          "outbox_lag_items", "p95_ms", "p99_ms", "db_pool_utilization"),
        "counter-rate": ("queue_rejects_rate", "signer_restarts_rate"),
    }
    for kind, names in required.items():
        for name in names:
            row = by_name[name]
            observed, limit = row["observed"], row["limit"]
            if (row["kind"] != kind or type(row["ok"]) is not bool
                    or not all(type(x) in (float, int) and math.isfinite(x) for x in (observed, limit))
                    or limit <= 0 or (kind == "leak-slope" and row["slope_per_min"] != observed)):
                raise ValueError(f"invalid {kind} trend for {name}")
            if kind != "gauge-ceiling" or name == "db_pool_utilization":
                if row["ok"] or observed <= limit:
                    raise ValueError(f"missing induced {kind} breach for {name}")


if __name__ == "__main__":
    try:
        verify(json.load(sys.stdin), sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        sys.exit(f"invalid induced leak result: {error}")
    print(">> soak: verified induced leak and saturation breaches")
