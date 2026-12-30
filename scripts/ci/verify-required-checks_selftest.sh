#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/.github"
cat >"$tmp/.github/branch-protection.json" <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "build / test / lint",
      "govulncheck",
      "container image scan (Trivy)"
    ]
  }
}
JSON

cat >"$tmp/status-success.json" <<'JSON'
{
  "statuses": [
    {
      "context": "govulncheck",
      "state": "success",
      "updated_at": "2026-06-20T00:00:00Z"
    }
  ]
}
JSON

cat >"$tmp/checks-success.json" <<'JSON'
{
  "check_runs": [
    {
      "name": "build / test / lint",
      "status": "completed",
      "conclusion": "success",
      "completed_at": "2026-06-20T00:00:00Z"
    },
    {
      "name": "container image scan (Trivy)",
      "status": "completed",
      "conclusion": "success",
      "completed_at": "2026-06-20T00:00:00Z"
    }
  ]
}
JSON

TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-success.json" \
"$script_dir/verify-required-checks.sh"

cat >"$tmp/checks-failed.json" <<'JSON'
{
  "check_runs": [
    {
      "name": "build / test / lint",
      "status": "completed",
      "conclusion": "failure",
      "completed_at": "2026-06-20T00:00:00Z"
    },
    {
      "name": "container image scan (Trivy)",
      "status": "completed",
      "conclusion": "success",
      "completed_at": "2026-06-20T00:00:00Z"
    }
  ]
}
JSON

if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-failed.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/failed.out" 2>&1; then
	echo "expected failed required check to block release preflight" >&2
	exit 1
fi
if ! grep -q "build / test / lint" "$tmp/failed.out"; then
	echo "failed-check output did not name the failing context" >&2
	cat "$tmp/failed.out" >&2
	exit 1
fi

cat >"$tmp/checks-missing.json" <<'JSON'
{
  "check_runs": [
    {
      "name": "build / test / lint",
      "status": "completed",
      "conclusion": "success",
      "completed_at": "2026-06-20T00:00:00Z"
    }
  ]
}
JSON

if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-missing.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/missing.out" 2>&1; then
	echo "expected missing required check to block release preflight" >&2
	exit 1
fi
if ! grep -q "container image scan (Trivy)" "$tmp/missing.out"; then
	echo "missing-check output did not name the missing context" >&2
	cat "$tmp/missing.out" >&2
	exit 1
fi

cat >"$tmp/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = api ] || exit 2
shift
[ "${1:-}" = -X ] && [ "${2:-}" = GET ] || exit 3
case " $* " in
	*"/actions/runs "*) cat "$TRSTCTL_FAKE_RUNS" ;;
	*"/check-suites/101/check-runs"*) cat "$TRSTCTL_FAKE_CI" ;;
	*"/check-suites/102/check-runs"*) cat "$TRSTCTL_FAKE_SECURITY" ;;
	*"/check-suites/103/check-runs"*) cat "$TRSTCTL_FAKE_CODEQL" ;;
	*"/check-runs"*) cat "$TRSTCTL_FAKE_CHECKS" ;;
	*"/status"*) cat "$TRSTCTL_FAKE_STATUS" ;;
	*) exit 4 ;;
esac
SH
chmod 0700 "$tmp/gh"
cat >"$tmp/checks-null.json" <<'JSON'
{"check_runs":null}
JSON
if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-null.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/null.out" 2>&1; then
	echo "null check list passed release preflight" >&2
	exit 1
fi

cat >"$tmp/checks-pending.json" <<'JSON'
{"check_runs":[{"name":"build / test / lint","status":"in_progress","conclusion":null},{"name":"container image scan (Trivy)","status":"completed","conclusion":"success"}]}
JSON
if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-pending.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/pending.out" 2>&1; then
	echo "incomplete required check passed release preflight" >&2
	exit 1
fi
if ! grep -q "pending required checks" "$tmp/pending.out"; then
	echo "incomplete required check was not reported" >&2
	exit 1
fi

cat >"$tmp/checks-retry.json" <<'JSON'
{"check_runs":[
  {"id":1,"name":"build / test / lint","status":"completed","conclusion":"success","created_at":"2026-06-20T00:00:00Z","completed_at":"2026-06-20T00:10:00Z"},
  {"id":2,"name":"build / test / lint","status":"in_progress","conclusion":null,"created_at":"2026-06-20T00:05:00Z","started_at":"2026-06-20T00:05:00Z"},
  {"id":3,"name":"container image scan (Trivy)","status":"completed","conclusion":"success","created_at":"2026-06-20T00:00:00Z","completed_at":"2026-06-20T00:10:00Z"}
]}
JSON
if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-retry.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/retry.out" 2>&1; then
	echo "incomplete current check passed release preflight" >&2
	exit 1
fi
if ! grep -q "pending required checks" "$tmp/retry.out"; then
	echo "incomplete current check was not reported" >&2
	exit 1
fi

cat >"$tmp/status-conflict.json" <<'JSON'
{"statuses":[{"context":"govulncheck","state":"failure"},{"context":"build / test / lint","state":"success"}]}
JSON
if TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-conflict.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-success.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/conflict.out" 2>&1; then
	echo "failed status with successful check run passed release preflight" >&2
	exit 1
fi
if ! grep -q "govulncheck=status:failure" "$tmp/conflict.out"; then
	echo "failed required status was not reported" >&2
	exit 1
fi

# Release qualification uses the complete main policy: every required CI and
# security check must be green on the released commit.
cat >"$tmp/release-policy.json" <<'JSON'
{"required_status_checks":{"contexts":["build / test / lint","govulncheck","container image scan (Trivy)"]}}
JSON
cat >"$tmp/checks-release.json" <<'JSON'
{"check_runs":[
  {"name":"build / test / lint","status":"completed","conclusion":"success"},
  {"name":"container image scan (Trivy)","status":"completed","conclusion":"success"}
]}
JSON
# A green dev push must not qualify the same commit for release.
sha=0123456789abcdef0123456789abcdef01234567
jq -n --arg sha "$sha" '{workflow_runs: [
	{path:".github/workflows/ci.yml",id:1,check_suite_id:101},
	{path:".github/workflows/security.yml",id:2,check_suite_id:102},
	{path:".github/workflows/codeql.yml",id:3,check_suite_id:103}
] | map(. + {event:"push",head_branch:"main",head_sha:$sha,status:"completed",conclusion:"success",run_attempt:2})}' >"$tmp/runs.json"

suite() {
	jq -n --arg sha "$sha" --argjson id "$1" --args '
		{check_runs: [$ARGS.positional[] | {name:.,status:"completed",conclusion:"success",
			head_sha:$sha,app:{slug:"github-actions"},check_suite:{id:($id+100)}}]}' "${@:2}"
}
suite 1 'build / test / lint' govulncheck >"$tmp/ci.json"
suite 2 'container image scan (Trivy)' >"$tmp/security.json"
suite 3 'analyze (go)' 'analyze (javascript-typescript)' >"$tmp/codeql.json"

release_check() {
	PATH="$tmp:$PATH" TRSTCTL_FAKE_STATUS="$tmp/status-success.json" \
		TRSTCTL_FAKE_CHECKS="$tmp/checks-release.json" TRSTCTL_FAKE_RUNS="$1" \
		TRSTCTL_FAKE_CI="$2" TRSTCTL_FAKE_SECURITY="$tmp/security.json" TRSTCTL_FAKE_CODEQL="$tmp/codeql.json" \
		TRSTCTL_REQUIRED_CHECKS_PROFILE=release TRSTCTL_REQUIRED_CHECKS_REPO=ctlplne/trstctl \
		TRSTCTL_REQUIRED_CHECKS_SHA="$sha" TRSTCTL_REQUIRED_CHECKS_POLICY="$tmp/release-policy.json" \
		"$script_dir/verify-required-checks.sh"
}
release_check "$tmp/runs.json" "$tmp/ci.json"
# If a rerun is pending, an older success must not hide it. Matching
# names from another branch or a scheduled run must not shadow main.
jq '.workflow_runs += [.workflow_runs[0] + {id:20,head_branch:"dev",conclusion:"failure"},
	.workflow_runs[0] + {id:21,event:"schedule",conclusion:"failure"}]' "$tmp/runs.json" >"$tmp/mixed.json"
release_check "$tmp/mixed.json" "$tmp/ci.json"
jq '.workflow_runs += [.workflow_runs[0] + {id:10,status:"in_progress",conclusion:null}]' "$tmp/mixed.json" >"$tmp/newer.json"
if release_check "$tmp/newer.json" "$tmp/ci.json" >"$tmp/older.out" 2>&1; then
	echo "an older green push hid a pending push" >&2
	exit 1
fi
{
	suite 1 'build / test / lint'
	suite 1 govulncheck
} >"$tmp/checks-paged.jsonl"
release_check "$tmp/runs.json" "$tmp/checks-paged.jsonl" >"$tmp/paged.out"
if ! grep -q "5 required checks are green" "$tmp/paged.out"; then
	echo "paginated GET did not verify all required checks" >&2
	exit 1
fi
echo '{"message":"Not Found","status":"404"}' >"$tmp/checks-error.json"
if release_check "$tmp/runs.json" "$tmp/checks-error.json" >"$tmp/api-error.out" 2>&1; then
	echo "non-check response passed release preflight" >&2
	exit 1
fi
if ! grep -q "invalid check-runs response" "$tmp/api-error.out"; then
	echo "non-check response did not identify its invalid shape" >&2
	exit 1
fi

for change in '.head_branch="dev"' '.event="schedule"' '.event="workflow_dispatch"' \
	'.head_sha="other"' '.path=".github/workflows/release.yml"' '.conclusion="failure"' \
	'.status="in_progress"' '.check_suite_id=102'; do
	jq ".workflow_runs[0] |= ($change)" "$tmp/runs.json" >"$tmp/other.json"
	if release_check "$tmp/other.json" "$tmp/ci.json" >"$tmp/other.out" 2>&1; then
		echo "release accepted unrelated or incomplete push evidence for $change" >&2
		exit 1
	fi
done
for change in 'del(.check_runs[1])' '.check_runs=[]' '.check_runs[0].conclusion="failure"' '.check_runs[0].status="in_progress"' \
	'.check_runs[0].conclusion="skipped"' '.check_runs[0].head_sha="other"' \
	'.check_runs[0].check_suite.id=104' '.check_runs[0].app.slug="other"'; do
	jq "$change" "$tmp/ci.json" >"$tmp/other.json"
	if release_check "$tmp/runs.json" "$tmp/other.json" >"$tmp/other.out" 2>&1; then
		echo "release accepted a wrong or incomplete job for $change" >&2
		exit 1
	fi
done

echo "ok: verify-required-checks self-test"
