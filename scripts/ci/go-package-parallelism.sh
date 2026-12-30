#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Choose a conservative Go package-worker bound from the descriptor budget that
# this shell actually received. The 256-descriptor macOS default stays serial;
# larger budgets spend one 128-descriptor slice per package after a 256-FD
# reserve. CPU count and available Linux memory also bound the worker count.
set -euo pipefail

is_positive_integer() {
	[[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 > 0 ))
}

minimum_numeric_limit() {
	local result="" value
	for value in "$@"; do
		if ! is_positive_integer "$value"; then
			continue
		fi
		if [[ -z "$result" ]] || (( 10#$value < 10#$result )); then
			result="$value"
		fi
	done
	printf '%s\n' "$result"
}

parallelism_from_limits() {
	local soft="$1" per_process="$2" global="$3" cpus="$4" memory_kib="${5:-}"
	# Check the length before shell arithmetic to prevent overflow. Go's
	# -p accepts an int, so keep the cap portable to 32-bit hosts.
	local cap="${TRSTCTL_TEST_PACKAGE_WORKERS-}"
	if [[ "${TRSTCTL_TEST_PACKAGE_WORKERS+x}" == x ]]; then
		if (( ${#cap} > 10 )) || ! is_positive_integer "$cap" || (( 10#$cap > 2147483647 )); then
			echo "TRSTCTL_TEST_PACKAGE_WORKERS must be a decimal integer from 1 to 2147483647" >&2
			return 2
		fi
	fi
	if ! is_positive_integer "$cpus"; then
		printf '1\n'
		return
	fi

	local global_share=""
	if is_positive_integer "$global"; then
		global_share="$(( 10#$global / 10#$cpus ))"
	fi
	local effective
	effective="$(minimum_numeric_limit "$soft" "$per_process" "$global_share")"
	if [[ -z "$effective" ]]; then
		printf '1\n'
		return
	fi

	local reserve=256 per_package=128 workers
	if (( 10#$effective <= reserve )); then
		workers=1
	else
		workers="$(( (10#$effective - reserve) / per_package ))"
		(( workers >= 1 )) || workers=1
	fi
	if (( workers > 10#$cpus )); then
		workers="$cpus"
	fi
	if [[ "$memory_kib" =~ ^[0-9]+$ ]]; then
		# Four full-graph race/coverage workers drove a 16 GiB hosted runner
		# into swap during compile/link. Leave 2 GiB for the runner and its
		# services, and allow 5 GiB per simultaneous instrumented package.
		local by_memory=$(( (10#$memory_kib - 2*1024*1024) / (5*1024*1024) ))
		(( by_memory >= 1 )) || by_memory=1
		(( workers <= by_memory )) || workers="$by_memory"
	fi
	if [[ -n "$cap" ]] && (( 10#$cap < 10#$workers )); then
		workers="$(( 10#$cap ))"
	fi
	printf '%s\n' "$workers"
}

# MemAvailable includes reclaimable pages. A cgroup limit can be tighter than
# the host, including one inherited from a parent of the current process.
linux_memory_kib() {
	local proc="$1" cgroups="$2" available hierarchy controllers path root dir max_file use_file cap used room
	[[ -r "$proc/meminfo" ]] || return 0
	available="$(awk '/^MemAvailable:/ {print $2; exit}' "$proc/meminfo")"
	if [[ -r "$proc/self/cgroup" ]]; then
		while IFS=: read -r hierarchy controllers path; do
			if [[ "$hierarchy" == 0 && -z "$controllers" ]]; then
				root="$cgroups"
				max_file=memory.max
				use_file=memory.current
			elif [[ ",$controllers," == *,memory,* ]]; then
				root="$cgroups/memory"
				max_file=memory.limit_in_bytes
				use_file=memory.usage_in_bytes
			else
				continue
			fi
			# A mount scoped to this container can show a host-relative path.
			# In that layout the mounted root supplies the effective limit.
			dir="$root"
			if [[ "$path" == /* && "/${path#/}/" != */../* && -d "$root${path%/}" ]]; then
				dir="$root${path%/}"
			fi
			while :; do
				if [[ -r "$dir/$max_file" && -r "$dir/$use_file" ]] &&
					IFS= read -r cap < "$dir/$max_file" && IFS= read -r used < "$dir/$use_file" &&
					[[ "$cap" =~ ^[0-9]+$ && "$used" =~ ^[0-9]+$ ]]; then
					room=$(( (10#$cap - 10#$used) / 1024 ))
					(( room >= 0 )) || room=0
					if [[ ! "$available" =~ ^[0-9]+$ ]] || (( room < 10#$available )); then
						available="$room"
					fi
				fi
				[[ "$dir" != "$root" ]] || break
				dir="${dir%/*}"
			done
		done < "$proc/self/cgroup"
	fi
	printf '%s\n' "$available"
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
	return
fi

if [[ "${1:-}" == "--from-limits" ]]; then
	[[ "$#" == 5 || "$#" == 6 ]] || { echo "usage: $0 --from-limits SOFT PER_PROCESS GLOBAL CPUS [MEMORY_KIB]" >&2; exit 2; }
	parallelism_from_limits "$2" "$3" "$4" "$5" "${6:-}"
	exit
fi
[[ "$#" == 0 ]] || { echo "usage: $0 [--from-limits SOFT PER_PROCESS GLOBAL CPUS [MEMORY_KIB]]" >&2; exit 2; }

soft="$(ulimit -n 2>/dev/null || true)"
per_process=""
global=""
if command -v sysctl >/dev/null 2>&1; then
	per_process="$(sysctl -n kern.maxfilesperproc 2>/dev/null || true)"
	global="$(sysctl -n kern.maxfiles 2>/dev/null || true)"
fi
if [[ -z "$global" && -r /proc/sys/fs/file-max ]]; then
	IFS= read -r global </proc/sys/fs/file-max || true
fi

cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
if ! is_positive_integer "$cpus" && command -v sysctl >/dev/null 2>&1; then
	cpus="$(sysctl -n hw.logicalcpu 2>/dev/null || true)"
fi

parallelism_from_limits "$soft" "$per_process" "$global" "$cpus" "$(linux_memory_kib /proc /sys/fs/cgroup)"
