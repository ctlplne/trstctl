#!/bin/sh
# trstctl @KIND@ package: runs before files are unpacked (deb preinst, rpm %pre).
# Creates the service account. Safe to run again on upgrade.
set -e

user="@USER@"

case "$1" in
	install | upgrade | 1 | 2) ;;
	*) exit 0 ;;
esac

if ! getent group "$user" >/dev/null 2>&1; then
	groupadd --system "$user"
fi
if ! getent passwd "$user" >/dev/null 2>&1; then
	shell=/usr/sbin/nologin
	[ -x "$shell" ] || shell=/bin/false
	useradd --system --gid "$user" --home-dir "/var/lib/$user" --no-create-home \
		--shell "$shell" --comment "trstctl @KIND@" "$user"
fi
exit 0
