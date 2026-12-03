#!/usr/bin/env bash
# verify-scheduled-gates_selftest.sh — prove the scheduled-gates freshness
# promotion fails closed (OPS-CI-105/106/107). Exercises the verifier against
# committed-style fixtures: a fresh green nightly PASSES; a stale run, a red
# run, a missing run, and a silently-skipped promoted job all FAIL.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
verifier="${here}/verify-scheduled-gates.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

now="2026-07-12T12:00:00Z"
fresh="2026-07-12T02:00:00Z"   # 10h old
stale="2026-07-09T02:00:00Z"   # >26h old

runs() { # $1 = updated_at, $2 = conclusion
	cat > "$tmp/runs.json" <<EOF
{"workflow_runs":[{"id":4242,"event":"schedule","status":"completed","conclusion":"$2","updated_at":"$1"}]}
EOF
}

jobs_all_green() {
	cat > "$tmp/jobs.json" <<'EOF'
{"jobs":[
  {"name":"captured soak / leak gate","conclusion":"success"},
  {"name":"spine burst / replay-outbox gate","conclusion":"success"},
  {"name":"branch protection / live policy drift","conclusion":"success"},
  {"name":"perf live / served hot-path load gate","conclusion":"success"}
]}
EOF
}

jobs_missing_one() {
	cat > "$tmp/jobs.json" <<'EOF'
{"jobs":[
  {"name":"captured soak / leak gate","conclusion":"success"},
  {"name":"spine burst / replay-outbox gate","conclusion":"success"},
  {"name":"branch protection / live policy drift","conclusion":"success"}
]}
EOF
}

jobs_one_red() {
	cat > "$tmp/jobs.json" <<'EOF'
{"jobs":[
  {"name":"captured soak / leak gate","conclusion":"failure"},
  {"name":"spine burst / replay-outbox gate","conclusion":"success"},
  {"name":"branch protection / live policy drift","conclusion":"success"},
  {"name":"perf live / served hot-path load gate","conclusion":"success"}
]}
EOF
}

run_verifier() {
	TRSTCTL_SCHEDULED_GATES_RUNS_JSON="$tmp/runs.json" \
	TRSTCTL_SCHEDULED_GATES_JOBS_JSON="$tmp/jobs.json" \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	TRSTCTL_SCHEDULED_GATES_RECEIPT="$tmp/receipt.json" \
	bash "$verifier"
}

# 1. Fresh green nightly with every promoted gate green PASSES.
runs "$fresh" success; jobs_all_green
run_verifier >/dev/null || { echo "FAIL: fresh green nightly was rejected" >&2; exit 1; }
jq -e '.failures == 0 and .run_id == 4242' "$tmp/receipt.json" >/dev/null \
	|| { echo "FAIL: green receipt is wrong" >&2; exit 1; }

# A manually dispatched full CI run executes the same promoted gates and can
# refresh their evidence after a canceled nightly.
printf '{"workflow_runs":[{"id":4243,"event":"workflow_dispatch","status":"completed","conclusion":"success","updated_at":"%s"}]}' "$fresh" > "$tmp/runs.json"
jobs_all_green
run_verifier >/dev/null || { echo "FAIL: fresh green dispatched gates were rejected" >&2; exit 1; }
jq -e '.failures == 0 and .run_id == 4243' "$tmp/receipt.json" >/dev/null \
	|| { echo "FAIL: dispatched gate receipt is wrong" >&2; exit 1; }
jobs_missing_one
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: dispatched run with a missing promoted gate was accepted" >&2; exit 1
fi
jobs_all_green
printf '{"workflow_runs":[{"id":4243,"event":"workflow_dispatch","status":"in_progress","conclusion":null,"updated_at":"%s"}]}' "$fresh" > "$tmp/runs.json"
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: incomplete dispatched run was accepted" >&2; exit 1
fi
printf '{"workflow_runs":[{"id":4243,"event":"workflow_dispatch","status":"completed","conclusion":"failure","updated_at":"%s"}]}' "$fresh" > "$tmp/runs.json"
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: failed dispatched run was accepted" >&2; exit 1
fi

# 2. Stale nightly FAILS.
runs "$stale" success; jobs_all_green
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: stale nightly was accepted" >&2; exit 1
fi

# 3. Red nightly run FAILS.
runs "$fresh" failure; jobs_all_green
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: red nightly run was accepted" >&2; exit 1
fi

# 4. A silently-skipped promoted gate FAILS.
runs "$fresh" success; jobs_missing_one
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: nightly that skipped a promoted gate was accepted" >&2; exit 1
fi

# 5. A red promoted gate FAILS even when the run somehow concluded success.
runs "$fresh" success; jobs_one_red
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: nightly with a red promoted gate was accepted" >&2; exit 1
fi

# 6. No scheduled run at all FAILS (bootstrap is explicit, not silent).
printf '{"workflow_runs":[]}' > "$tmp/runs.json"; jobs_all_green
if run_verifier >/dev/null 2>&1; then
	echo "FAIL: missing nightly run was accepted" >&2; exit 1
fi

# 7. Live job lookup must explicitly GET a paginated jobs array.
mkdir "$tmp/bin"
cat > "$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$#" -eq 2 && "$1" == api ]]; then
	case "$2" in
		repos/example/repo/actions/workflows/ci.yml/runs\?event=schedule\&status=completed\&per_page=10)
			cat "$TRSTCTL_SCHEDULED_GATES_LIVE_SCHEDULED_JSON"; exit 0 ;;
		repos/example/repo/actions/workflows/ci.yml/runs\?event=workflow_dispatch\&status=completed\&per_page=10)
			cat "$TRSTCTL_SCHEDULED_GATES_LIVE_DISPATCHED_JSON"; exit 0 ;;
	esac
fi
[[ "$#" -eq 7 && "$1" == api && "$2" == --paginate &&
   ("$3" == repos/example/repo/actions/runs/4242/jobs || "$3" == repos/example/repo/actions/runs/4243/jobs) && "$4" == -X &&
   "$5" == GET && "$6" == -f && "$7" == per_page=100 ]] || exit 2
cat "$TRSTCTL_SCHEDULED_GATES_LIVE_JOBS_JSON"
EOF
chmod 700 "$tmp/bin/gh"
runs "$fresh" success; jobs_all_green
TRSTCTL_SCHEDULED_GATES_LIVE_JOBS_JSON="$tmp/jobs.json" \
	TRSTCTL_SCHEDULED_GATES_RUNS_JSON="$tmp/runs.json" \
	TRSTCTL_SCHEDULED_GATES_REPO=example/repo \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	PATH="$tmp/bin:$PATH" bash "$verifier" >/dev/null || {
	echo "FAIL: live GET jobs lookup rejected valid pages" >&2; exit 1;
}
printf '{"message":"Not Found","status":"404"}\n' > "$tmp/jobs.json"
if TRSTCTL_SCHEDULED_GATES_LIVE_JOBS_JSON="$tmp/jobs.json" \
	TRSTCTL_SCHEDULED_GATES_RUNS_JSON="$tmp/runs.json" \
	TRSTCTL_SCHEDULED_GATES_REPO=example/repo \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	PATH="$tmp/bin:$PATH" bash "$verifier" >/dev/null 2>&1; then
	echo "FAIL: malformed jobs response was accepted" >&2; exit 1
fi

# The live lookup must fetch both event types and use the newest completed
# full-gate run, including a dispatched run after a canceled schedule.
printf '{"workflow_runs":[{"id":4242,"event":"schedule","status":"completed","conclusion":"cancelled","updated_at":"%s"}]}' "$stale" > "$tmp/scheduled.json"
printf '{"workflow_runs":[{"id":4243,"event":"workflow_dispatch","status":"completed","conclusion":"success","updated_at":"%s"}]}' "$fresh" > "$tmp/dispatched.json"
jobs_all_green
TRSTCTL_SCHEDULED_GATES_LIVE_SCHEDULED_JSON="$tmp/scheduled.json" \
	TRSTCTL_SCHEDULED_GATES_LIVE_DISPATCHED_JSON="$tmp/dispatched.json" \
	TRSTCTL_SCHEDULED_GATES_LIVE_JOBS_JSON="$tmp/jobs.json" \
	TRSTCTL_SCHEDULED_GATES_REPO=example/repo \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	TRSTCTL_SCHEDULED_GATES_RECEIPT="$tmp/receipt.json" \
	PATH="$tmp/bin:$PATH" bash "$verifier" >/dev/null || {
	echo "FAIL: live dispatched gate lookup rejected a complete green run" >&2; exit 1;
}
jq -e '.run_id == 4243 and .failures == 0' "$tmp/receipt.json" >/dev/null \
	|| { echo "FAIL: live dispatched gate receipt is wrong" >&2; exit 1; }
printf '{"message":"Not Found","status":"404"}\n' > "$tmp/dispatched.json"
if TRSTCTL_SCHEDULED_GATES_LIVE_SCHEDULED_JSON="$tmp/scheduled.json" \
	TRSTCTL_SCHEDULED_GATES_LIVE_DISPATCHED_JSON="$tmp/dispatched.json" \
	TRSTCTL_SCHEDULED_GATES_REPO=example/repo \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	PATH="$tmp/bin:$PATH" bash "$verifier" >/dev/null 2>&1; then
	echo "FAIL: malformed CI runs response was accepted" >&2; exit 1
fi

# Live run metadata can be larger than one process argument. The verifier must
# still check the completed run and every promoted job through the JSON stream.
padding="$(head -c 150000 /dev/zero | tr '\000' x)"
printf '{"workflow_runs":[{"id":4242,"event":"schedule","status":"completed","conclusion":"success","updated_at":"%s"}],"padding":"%s"}\n' \
	"$fresh" "$padding" > "$tmp/scheduled.json"
printf '{"workflow_runs":[]}\n' > "$tmp/dispatched.json"
jobs_all_green
cat > "$tmp/bin/jq" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
	if (( ${#arg} > 100000 )); then
		echo 'process argument exceeds the CI runner budget' >&2
		exit 126
	fi
done
exec "$TRSTCTL_SCHEDULED_GATES_TEST_JQ" "$@"
EOF
chmod 700 "$tmp/bin/jq"
TRSTCTL_SCHEDULED_GATES_LIVE_SCHEDULED_JSON="$tmp/scheduled.json" \
	TRSTCTL_SCHEDULED_GATES_LIVE_DISPATCHED_JSON="$tmp/dispatched.json" \
	TRSTCTL_SCHEDULED_GATES_LIVE_JOBS_JSON="$tmp/jobs.json" \
	TRSTCTL_SCHEDULED_GATES_TEST_JQ="$(command -v jq)" \
	TRSTCTL_SCHEDULED_GATES_REPO=example/repo \
	TRSTCTL_SCHEDULED_GATES_NOW="$now" \
	TRSTCTL_SCHEDULED_GATES_RECEIPT="$tmp/receipt.json" \
	PATH="$tmp/bin:$PATH" bash "$verifier" >/dev/null || {
	echo "FAIL: large live CI response was rejected" >&2; exit 1;
}
jq -e '.run_id == 4242 and .failures == 0' "$tmp/receipt.json" >/dev/null \
	|| { echo "FAIL: large live response receipt is wrong" >&2; exit 1; }

echo ">> verify-scheduled-gates selftest: fail-closed in all directions"
