#!/bin/sh
# trstctl @KIND@ package: runs before files are removed (deb prerm, rpm %preun).
# An upgrade does nothing here; the new package restarts the service once.
set -e

unit="@UNIT@"
user="@USER@"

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

# What made the agent able to act on this host goes with the agent: the rules for
# single services, and the drop-in that runs it as root. Its state goes back to its
# own account, so that a later installation can read it.
if [ "@KIND@" = agent ]; then
	# The upgrade guard goes with the agent. Its folder holds builds, no keys.
	if command -v systemctl >/dev/null 2>&1; then
		if [ -d /run/systemd/system ]; then
			systemctl stop trstctl-agent-upgrade.path trstctl-agent-upgrade.service >/dev/null 2>&1 || true
		fi
		systemctl disable trstctl-agent-upgrade.path trstctl-agent-upgrade.service >/dev/null 2>&1 || true
	fi
	# The guard's copy of the previous build, left by an upgrade that did not end.
	rm -f /usr/bin/.trstctl-agent-guard /usr/bin/.trstctl-agent-check
	if [ -d /var/lib/trstctl-agent-upgrade ]; then
		find /var/lib/trstctl-agent-upgrade -type f -delete || true
		find /var/lib/trstctl-agent-upgrade -depth -type d -exec rmdir {} + 2>/dev/null || true
	fi
	for record in /etc/trstctl-agent/services/*; do
		name="${record##*/}"
		case "$name" in *.sudo | profile.sha256) continue ;; esac
		if [ -f "$record" ]; then
			/usr/lib/trstctl-agent/allow-service "$name" --off ||
				echo "trstctl: could not switch off $name; see /etc/trstctl-agent/services" >&2
		fi
	done
	if [ -e /etc/systemd/system/trstctl-agent.service.d/root.conf ]; then
		rm -f /etc/systemd/system/trstctl-agent.service.d/root.conf
		chown -R "$user:$user" "/var/lib/$user" || true
		echo "trstctl: removed the drop-in that ran the agent as root."
	fi
	rmdir /etc/systemd/system/trstctl-agent.service.d 2>/dev/null || true
fi
exit 0
