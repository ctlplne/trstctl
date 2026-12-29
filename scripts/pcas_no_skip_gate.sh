#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# PCAS no-skip gate (INT-INV-4): a gate/e2e test that t.Skip()s over missing
# infrastructure is not a gate. This fails if any PCAS gate package contains a
# t.Skip, so the full-stack conformance/e2e path (INT-20) cannot silently degrade
# to in-memory when real PostgreSQL / NATS / WASM are absent.
#
# BLOCKING: INT-20/23 require real gate tests to fail, not skip, when infra is missing.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 2

# Packages whose tests are release GATES and must run over real infrastructure.
# Every release-GATE and real-infra WIRE-GATE package: a t.Skip in any of these
# is a gate that silently degrades when its substrate is absent (TEST-NOSKIP-001).
GATE_DIRS="internal/succession/conformance internal/succession/signerwiring internal/agentid/intwire internal/decommission/intwire internal/reconcile/intwire"

read -r -a suites <<< "$GATE_DIRS"
python3 -I - "${suites[@]}" <<'PY'
from pathlib import Path
import os
import re
import sys


def fail(error):
    raise SystemExit(f"FAIL: unable to inspect PCAS gate tests: {error}")


# Retain the original t.Skip prohibition. Also catch arbitrary receiver
# names, method values and selectors split by whitespace or a Go comment.
skip = re.compile(r't\.Skip|\.(?:\s|//[^\n]*\n|/\*.*?\*/)*Skip(?:f|Now)?\b', re.DOTALL)
if not sys.argv[1:]:
    raise SystemExit("FAIL: no PCAS gate packages")
for package in sys.argv[1:]:
    count = 0
    for directory, _, files in os.walk(package, onerror=fail):
        for filename in sorted(files):
            if not filename.endswith("_test.go"):
                continue
            path = Path(directory, filename)
            source = path.read_text(encoding="utf-8")
            count += 1
            if match := skip.search(source):
                line = source.count("\n", 0, match.start()) + 1
                raise SystemExit(f"FAIL: {path}:{line}: a PCAS gate test cannot skip")
    if not count:
        raise SystemExit(f"FAIL: no tests found in PCAS gate package {package}")
PY
echo ">> no t.Skip in PCAS gate packages ($GATE_DIRS)"
exit 0
