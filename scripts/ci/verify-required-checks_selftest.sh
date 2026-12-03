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
	*"/check-runs"*) cat "$TRSTCTL_FAKE_CHECKS" ;;
	*"/status"*) cat "$TRSTCTL_FAKE_STATUS" ;;
	*) exit 4 ;;
esac
SH
chmod 0700 "$tmp/gh"
cat >"$tmp/checks-paged.jsonl" <<'JSON'
{"check_runs":[{"name":"build / test / lint","status":"completed","conclusion":"success","completed_at":"2026-06-20T00:00:00Z"}]}
{"check_runs":[{"name":"container image scan (Trivy)","status":"completed","conclusion":"success","completed_at":"2026-06-20T00:00:00Z"}]}
JSON

PATH="$tmp:$PATH" TRSTCTL_FAKE_STATUS="$tmp/status-success.json" \
	TRSTCTL_FAKE_CHECKS="$tmp/checks-paged.jsonl" \
	TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" TRSTCTL_REQUIRED_CHECKS_REPO="ctlplne/trstctl" \
	TRSTCTL_REQUIRED_CHECKS_SHA="fixture-sha" \
	"$script_dir/verify-required-checks.sh" >"$tmp/paged.out"
if ! grep -q "3 required checks are green" "$tmp/paged.out"; then
	echo "paginated GET did not verify all required checks" >&2
	exit 1
fi

cat >"$tmp/checks-error.json" <<'JSON'
{"message":"Not Found","status":"404"}
JSON
if PATH="$tmp:$PATH" TRSTCTL_FAKE_STATUS="$tmp/status-success.json" \
	TRSTCTL_FAKE_CHECKS="$tmp/checks-error.json" \
	TRSTCTL_REQUIRED_CHECKS_ROOT="$tmp" TRSTCTL_REQUIRED_CHECKS_REPO="ctlplne/trstctl" \
	TRSTCTL_REQUIRED_CHECKS_SHA="fixture-sha" \
	"$script_dir/verify-required-checks.sh" >"$tmp/api-error.out" 2>&1; then
	echo "non-check response passed release preflight" >&2
	exit 1
fi
if ! grep -q "invalid check-runs response" "$tmp/api-error.out"; then
	echo "non-check response did not identify its invalid shape" >&2
	exit 1
fi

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

# Release qualification uses the complete main policy except the independent
# nightly freshness signal. Its actual CI and security checks remain required.
cat >"$tmp/release-policy.json" <<'JSON'
{"required_status_checks":{"contexts":["build / test / lint","container image scan (Trivy)","scheduled gates / nightly freshness"]}}
JSON
cat >"$tmp/checks-release.json" <<'JSON'
{"check_runs":[
  {"name":"build / test / lint","status":"completed","conclusion":"success"},
  {"name":"container image scan (Trivy)","status":"completed","conclusion":"success"},
  {"name":"scheduled gates / nightly freshness","status":"completed","conclusion":"failure"}
]}
JSON
if TRSTCTL_REQUIRED_CHECKS_POLICY="$tmp/release-policy.json" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-release.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/main-nightly.out" 2>&1; then
	echo "main policy accepted a failed nightly freshness check" >&2
	exit 1
fi
TRSTCTL_REQUIRED_CHECKS_PROFILE=release \
	TRSTCTL_REQUIRED_CHECKS_POLICY="$tmp/release-policy.json" \
	TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
	TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-release.json" \
	"$script_dir/verify-required-checks.sh" >"$tmp/release.out" || {
	echo "release profile rejected completed CI and security checks because of nightly freshness" >&2
	exit 1
}
for condition in missing failed pending; do
	if TRSTCTL_REQUIRED_CHECKS_PROFILE=release \
		TRSTCTL_REQUIRED_CHECKS_POLICY="$tmp/release-policy.json" \
		TRSTCTL_REQUIRED_CHECKS_STATUS_JSON="$tmp/status-success.json" \
		TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON="$tmp/checks-$condition.json" \
		"$script_dir/verify-required-checks.sh" >"$tmp/release-$condition.out" 2>&1; then
		echo "release profile accepted a $condition CI check" >&2
		exit 1
	fi
done

echo "ok: verify-required-checks self-test"
