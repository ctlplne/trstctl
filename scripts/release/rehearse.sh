#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Rehearse the release tag <version> on this machine: build what the tag build
# builds, serve it as a release page, and take the way of a stranger. Nothing is
# tagged, uploaded or published. See scripts/release/rehearse.py.
#
# Usage: scripts/release/rehearse.sh <vX.Y.Z> [--work DIRECTORY]
#        [--include-uncommitted] [--skip STEPS]
#
# Without --work everything goes into a new temporary folder, which is kept so
# that the files and the logs can be read.
set -euo pipefail

version="${1:?usage: rehearse.sh <vX.Y.Z> [options]}"
shift
case " $* " in
	*" --work "*) ;;
	*) set -- --work "$(mktemp -d "${TMPDIR:-/tmp}/trstctl-rehearsal.XXXXXX")" "$@" ;;
esac
exec python3 "$(dirname "${BASH_SOURCE[0]}")/rehearse.py" "$version" "$@"
