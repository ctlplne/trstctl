#!/bin/sh
# Runs the upgrade guard from a build that is known to work: while an upgrade is
# unsettled, from the copy of the previous one, and otherwise from the installed
# agent.
set -eu
state=/var/lib/trstctl-agent-upgrade/state
if [ -f "$state/journal.json" ] && [ -x "$state/guard" ]; then
	exec "$state/guard" upgrade-guard
fi
exec /usr/bin/trstctl-agent upgrade-guard
