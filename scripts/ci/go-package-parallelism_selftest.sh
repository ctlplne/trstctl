#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/go-package-parallelism.sh"

# Reject an invalid inherited cap before package discovery. Run the existing
# limit fixtures uncapped even when make test was started with a cap.
"$script" >/dev/null
unset TRSTCTL_TEST_PACKAGE_WORKERS

assert_parallelism() {
	local soft="$1" per_process="$2" global="$3" cpus="$4" want="$5"
	local got
	got="$("$script" --from-limits "$soft" "$per_process" "$global" "$cpus" "${6:-}")"
	if [[ "$got" != "$want" ]]; then
		echo "parallelism($soft, $per_process, $global, $cpus) = $got, want $want" >&2
		exit 1
	fi
}

# A default macOS shell must keep the closed-P0 serial fallback. Larger live
# budgets may use more packages, but never more than the machine's CPU count.
assert_parallelism 256 245760 491520 12 1
assert_parallelism 1024 245760 491520 12 6
assert_parallelism 1048575 245760 491520 12 12
assert_parallelism unlimited 245760 491520 12 12
assert_parallelism invalid invalid invalid invalid 1

# On a four-core machine a 16 GiB budget permits two instrumented builds.
# More memory still respects the existing CPU and descriptor limits.
assert_parallelism 65536 65536 1048576 4 2 16777216
assert_parallelism 65536 65536 1048576 4 1 8388608
assert_parallelism 65536 65536 1048576 4 1 0
assert_parallelism 65536 65536 1048576 4 4 67108864
assert_parallelism 256 65536 1048576 4 1 67108864

# A cap can only lower the result. In particular the global descriptor share
# still uses the real CPU count, and a tight memory budget still wins.
TRSTCTL_TEST_PACKAGE_WORKERS=2 assert_parallelism 1048575 245760 491520 12 2
TRSTCTL_TEST_PACKAGE_WORKERS=20 assert_parallelism 1024 245760 491520 12 6
TRSTCTL_TEST_PACKAGE_WORKERS=4 assert_parallelism 65536 65536 4608 12 1
TRSTCTL_TEST_PACKAGE_WORKERS=4 assert_parallelism 65536 65536 1048576 4 1 8388608
TRSTCTL_TEST_PACKAGE_WORKERS=08 assert_parallelism 65536 65536 1048576 12 8

# An invalid cap must also fail on hosts that would fall back to one worker.
for invalid in '' 0 -1 1.5 '2+1' ' 2' abc 2147483648 18446744073709551617; do
	status=0
	got="$(TRSTCTL_TEST_PACKAGE_WORKERS="$invalid" "$script" --from-limits 256 256 1024 invalid 2>&1)" || status=$?
	if [[ "$status" != 2 || "$got" != *TRSTCTL_TEST_PACKAGE_WORKERS* ]]; then
		echo "expected a clear invalid worker cap error, got status $status and '$got'" >&2
		exit 1
	fi
done

# shellcheck source=scripts/ci/go-package-parallelism.sh
source "$script"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
proc="$fixture/proc"
groups="$fixture/groups"
mkdir -p "$proc/self" "$groups/runner/job" "$groups/memory/runner"
assert_memory() {
	local got
	got="$(linux_memory_kib "$proc" "$groups")"
	if [[ "$got" != "$1" ]]; then
		echo "available KiB = '$got', want '$1'" >&2
		exit 1
	fi
}

assert_memory ''
echo 'MemAvailable: 16777216 kB' > "$proc/meminfo"
assert_memory 16777216
echo '0::/runner/job' > "$proc/self/cgroup"
echo max > "$groups/runner/job/memory.max"
echo 0 > "$groups/runner/job/memory.current"
echo 7516192768 > "$groups/runner/memory.max"
echo 1073741824 > "$groups/runner/memory.current"
assert_memory 6291456
echo 0 > "$groups/runner/job/memory.max"
assert_memory 0

# A namespaced cgroup mount may already point at the container's limit.
echo '0::/invisible/job' > "$proc/self/cgroup"
echo 2147483648 > "$groups/memory.max"
echo 1073741824 > "$groups/memory.current"
assert_memory 1048576
echo 'MemAvailable: 0 kB' > "$proc/meminfo"
assert_memory 0

echo 'MemAvailable: 16777216 kB' > "$proc/meminfo"
printf '%s\n' '7:cpu:/unrelated' '2:memory:/runner' > "$proc/self/cgroup"
echo 3221225472 > "$groups/memory/runner/memory.limit_in_bytes"
echo 1073741824 > "$groups/memory/runner/memory.usage_in_bytes"
assert_memory 2097152
echo 9223372036854771712 > "$groups/memory/runner/memory.limit_in_bytes"
assert_memory 16777216

echo "go-package-parallelism self-test: PASS"
