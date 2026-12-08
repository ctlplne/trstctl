#!/bin/sh
# trstctl @KIND@ package: runs before files are removed (deb prerm, rpm %preun).
# An upgrade does nothing here; the new package restarts the service once.
set -e

unit="@UNIT@"

case "$1" in
	remove | deconfigure | 0) ;;
	*) exit 0 ;;
esac

if command -v systemctl >/dev/null 2>&1; then
	if [ -d /run/systemd/system ]; then
		systemctl stop "$unit" || true
	fi
	systemctl disable "$unit" >/dev/null 2>&1 || true
fi
exit 0
