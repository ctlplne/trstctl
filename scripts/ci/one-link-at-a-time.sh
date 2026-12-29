#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
#
# A -toolexec program for go test: it runs every tool as it is, but only one linker at a
# time. Linking a race-instrumented test program with the coverage of the whole module
# takes 8 to 10 GB, and two side by side take a runner with 16 GB down.
case "${1##*/}" in
link | link.exe)
	if command -v flock >/dev/null 2>&1; then
		exec flock "${TMPDIR:-/tmp}/trstctl-one-link.lock" "$@"
	fi
	;;
esac
exec "$@"
