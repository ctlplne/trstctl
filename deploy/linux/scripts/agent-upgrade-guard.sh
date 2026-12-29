#!/bin/sh
# Runs the upgrade guard from a build that is known to work: while an upgrade is
# unsettled, from the copy of the previous one, and otherwise from the installed
# agent. The copy beside the agent comes first: the state folder may lie where
# no program may run.
set -eu
state=/var/lib/trstctl-agent-upgrade/state
if [ -f "$state/journal.json" ]; then
	for copy in /usr/bin/.trstctl-agent-guard "$state/guard"; do
		if [ -x "$copy" ]; then
			exec "$copy" upgrade-guard
		fi
	done
fi
exec /usr/bin/trstctl-agent upgrade-guard
