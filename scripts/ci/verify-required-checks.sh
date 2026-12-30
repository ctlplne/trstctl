#!/usr/bin/env bash
set -euo pipefail

root="${TRSTCTL_REQUIRED_CHECKS_ROOT:-.}"
policy="${TRSTCTL_REQUIRED_CHECKS_POLICY:-${root}/.github/branch-protection.json}"
profile="${TRSTCTL_REQUIRED_CHECKS_PROFILE:-main}"
attempts="${TRSTCTL_REQUIRED_CHECKS_ATTEMPTS:-1}"
sleep_seconds="${TRSTCTL_REQUIRED_CHECKS_SLEEP_SECONDS:-10}"

if ! command -v jq >/dev/null 2>&1; then
	echo "jq is required to verify required checks" >&2
	exit 2
fi

repo="${TRSTCTL_REQUIRED_CHECKS_REPO:-${GITHUB_REPOSITORY:-}}"
sha="${TRSTCTL_REQUIRED_CHECKS_SHA:-${GITHUB_SHA:-}}"

resolve_commit_sha() {
	local candidate="$1"
	if [ -z "$candidate" ]; then
		git -C "$root" rev-parse HEAD
		return
	fi
	if git -C "$root" rev-parse --verify "${candidate}^{commit}" >/dev/null 2>&1; then
		git -C "$root" rev-parse --verify "${candidate}^{commit}"
		return
	fi
	printf '%s\n' "$candidate"
}

fetch_status_json() {
	if [ "$live" = false ]; then
		jq -ce 'if (.statuses | type) == "array" then . else error("invalid commit-status response: statuses must be an array") end' "$TRSTCTL_REQUIRED_CHECKS_STATUS_JSON"
		return
	fi
	if [ -z "$repo" ] || [ -z "$sha" ]; then
		echo "GITHUB_REPOSITORY and GITHUB_SHA, or TRSTCTL_REQUIRED_CHECKS_REPO and TRSTCTL_REQUIRED_CHECKS_SHA, are required" >&2
		exit 2
	fi
	gh api -X GET "repos/${repo}/commits/${sha}/status" |
		jq -ce 'if (.statuses | type) == "array" then . else error("invalid commit-status response: statuses must be an array") end'
}

# A commit can belong to several refs. Select the push run first and ask
# for its own check suite, so a later run on another ref cannot stand in.
fetch_push_checks_json() {
	local runs selected path run attempt suite checks
	runs="$(gh api -X GET --paginate "repos/${repo}/actions/runs" \
		-f event=push -f branch="$branch" -f head_sha="$sha" -F per_page=100 |
		jq -sce 'if length > 0 and all(.[]; (.workflow_runs | type) == "array")
			then [.[].workflow_runs[]] else error("invalid workflow-runs response") end')" || return 1
	selected="$(jq -er --arg sha "$sha" --arg branch "$branch" '
		[.[] | select(.event == "push" and .head_branch == $branch and .head_sha == $sha)] as $runs |
		["ci","security","codeql"][] as $workflow |
		($runs | map(select(.path == (".github/workflows/" + $workflow + ".yml"))) | max_by(.id)) as $run |
		if $run.status == "completed" and $run.conclusion == "success" and
			([$run.id,$run.run_attempt,$run.check_suite_id] | all(type == "number" and . > 0))
		then [$workflow,$run.id,$run.run_attempt,$run.check_suite_id] | @tsv
		else error("missing or unsuccessful " + $workflow + " push on " + $branch + " at " + $sha)
		end' <<<"$runs")" || return 1
	while IFS=$'\t' read -r path run attempt suite; do
		echo "$branch push $sha: $path run $run attempt $attempt suite $suite" >&2
		checks="$(gh api -X GET --paginate "repos/${repo}/check-suites/${suite}/check-runs" \
			-f filter=latest -F per_page=100 |
			jq -sce --arg sha "$sha" --argjson suite "$suite" --arg workflow "$path" '
				if length > 0 and all(.[]; (.check_runs | type) == "array")
				then [.[].check_runs[] |
					select(.head_sha == $sha and .check_suite.id == $suite and .app.slug == "github-actions") |
					{name,status,conclusion,id,started_at,completed_at,workflow:$workflow}]
				else error("invalid check-runs response: every page must contain a check_runs array")
				end')" || return 1
		printf '%s\n' "$checks"
	done <<<"$selected"
}

fetch_check_runs_json() {
	# Local unit fixtures exercise the policy evaluator without remote data.
	if [ "$live" = false ]; then
		jq -ce 'if (.check_runs | type) == "array" then . else error("invalid check-runs response: check_runs must be an array") end' "$TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON"
		return
	fi
	fetch_push_checks_json | jq -sce '{check_runs: add}'
}

case "$profile" in
	main|release) branch=main ;;
	dev) branch=dev ;;
	*)
		echo "unknown required-checks profile: ${profile}" >&2
		exit 2
		;;
esac
required="$(jq -r '.required_status_checks.contexts[]' "$policy")"
if [ -z "$required" ]; then
	echo "no required checks in ${policy}" >&2
	exit 2
fi

live=true
if [ "$profile" != main ] || [ -z "${TRSTCTL_REQUIRED_CHECKS_STATUS_JSON:-}" ] || [ -z "${TRSTCTL_REQUIRED_CHECKS_CHECK_RUNS_JSON:-}" ]; then
	sha="$(resolve_commit_sha "$sha")"
	# CodeQL has its own matrix and no fixed branch-protection context.
	required="$(printf '%s\n%s\n%s' "$required" 'analyze (go)' 'analyze (javascript-typescript)')"
else
	live=false
fi

evaluate_once() {
	local status_json="$1"
	local check_runs_json="$2"
	local missing=()
	local pending=()
	local failed=()
	local passed=0
	local ctx state check_state workflow

	while IFS= read -r ctx; do
		[ -n "$ctx" ] || continue
		state="$(jq -r --arg ctx "$ctx" '
			[.statuses[]? | select(.context == $ctx)]
			| sort_by(.created_at // .updated_at // "", .id // 0)
			| last
			| .state // ""
		' <<<"$status_json")"
		case "$ctx" in
			"analyze (go)"|"analyze (javascript-typescript)") workflow=codeql ;;
			"secret scan (gitleaks)"|"container image scan (Trivy)") workflow=security ;;
			*) workflow=ci ;;
		esac
		check_state="$(jq -r --arg ctx "$ctx" --arg workflow "$workflow" --argjson live "$live" '
			[.check_runs[]? | select(.name == $ctx and ($live == false or .workflow == $workflow))]
			| sort_by(.created_at // .started_at // .completed_at // "", .id // 0)
			| last
			| if . == null then "" else "\(.status // "") \(.conclusion // "")" end
		' <<<"$check_runs_json")"
		if [ -n "$state" ] && [ "$state" != "success" ]; then
			if [ "$state" = "pending" ]; then
				pending+=("$ctx")
			else
				failed+=("$ctx=status:${state}")
			fi
			continue
		fi
		case "$check_state" in
			"completed success")
				passed=$((passed + 1))
				;;
			"queued "*|"in_progress "*|"waiting "*|"requested "*|"pending "*)
				pending+=("$ctx")
				;;
			"")
				if [ "$live" = false ] && [ "$state" = "success" ]; then
					passed=$((passed + 1))
				else
					missing+=("$ctx")
				fi
				;;
			*)
				failed+=("$ctx=check:${check_state}")
				;;
		esac
	done <<<"$required"

	if [ "${#missing[@]}" -eq 0 ] && [ "${#pending[@]}" -eq 0 ] && [ "${#failed[@]}" -eq 0 ]; then
		echo "ok: ${passed} required checks are green for ${repo:-offline}@${sha:-fixture}"
		return 0
	fi

	if [ "${#missing[@]}" -gt 0 ]; then
		printf 'missing required checks:\n' >&2
		printf '  %s\n' "${missing[@]}" >&2
	fi
	if [ "${#pending[@]}" -gt 0 ]; then
		printf 'pending required checks:\n' >&2
		printf '  %s\n' "${pending[@]}" >&2
	fi
	if [ "${#failed[@]}" -gt 0 ]; then
		printf 'failed required checks:\n' >&2
		printf '  %s\n' "${failed[@]}" >&2
	fi
	return 1
}

for attempt in $(seq 1 "$attempts"); do
	if status_json="$(fetch_status_json)" && check_runs_json="$(fetch_check_runs_json)" &&
		evaluate_once "$status_json" "$check_runs_json"; then
		exit 0
	fi
	if [ "$attempt" -lt "$attempts" ]; then
		echo "required checks are not all green yet; retrying (${attempt}/${attempts})" >&2
		sleep "$sleep_seconds"
	fi
done

echo "$branch preflight failed: required CI/security checks are not all green" >&2
exit 1
