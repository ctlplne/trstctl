#!/bin/sh
# trstctl @KIND@ package: runs after files are removed (deb postrm, rpm %postun).
#
# Removal and purge never delete @STATE@ (the database, event log and sealed keys
# for the control plane; the identity key for the agent) or the service account:
# losing them is not recoverable. Delete them by hand when you mean to.
set -e

state="@STATE@"
confdir="@CONFDIR@"

case "$1" in
	remove | purge | 0) ;;
	*) exit 0 ;;
esac

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

if [ "$1" = purge ]; then
	rmdir "$confdir" 2>/dev/null || true
fi

if [ -d "$state" ]; then
	echo "trstctl: kept $state. Delete it yourself only if you are sure you will not need its keys or data."
fi
exit 0
