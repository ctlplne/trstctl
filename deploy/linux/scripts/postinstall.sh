#!/bin/sh
# trstctl @KIND@ package: runs after files are unpacked (deb postinst, rpm %post).
#
# - creates the state directory (never removed by this package)
# - on a fresh install: enables the service, and starts it only when the
#   configuration is ready
# - on an upgrade: restarts the service once, only if it was running
set -e

kind="@KIND@"
user="@USER@"
unit="@UNIT@"
state="/var/lib/@USER@"
conf="@CONF@"

upgrade=0
case "$1" in
	configure)
		if [ -n "${2:-}" ]; then upgrade=1; fi
		;;
	1) ;;
	2) upgrade=1 ;;
	*) exit 0 ;;
esac

if [ ! -d "$state" ]; then
	install -d -o "$user" -g "$user" -m 0700 "$state"
fi

have_systemctl=0
if command -v systemctl >/dev/null 2>&1; then have_systemctl=1; fi
systemd_up=0
if [ "$have_systemctl" = 1 ] && [ -d /run/systemd/system ]; then systemd_up=1; fi

if [ "$systemd_up" = 1 ]; then
	systemctl daemon-reload || true
fi

# Fresh install only: an upgrade keeps whatever the administrator chose,
# including a disabled service.
if [ "$upgrade" = 0 ] && [ "$have_systemctl" = 1 ]; then
	systemctl enable "$unit" >/dev/null 2>&1 || true
fi

# Start a configured agent on install. Let the operator choose when to start
# the control plane after reviewing its database and signer settings.
config_ready() {
	[ "$kind" = agent ] && [ -f "$conf" ] &&
		grep -Eq '^TRSTCTL_AGENT_ARGS=.*--server=' "$conf"
}

if [ "$systemd_up" = 1 ]; then
	if [ "$upgrade" = 1 ]; then
		systemctl try-restart "$unit" || true
	elif config_ready; then
		systemctl start "$unit" || true
	fi
fi

if [ "$upgrade" = 0 ]; then
	echo "trstctl $kind installed and enabled, not started. Configure $conf, then:"
	echo "  sudo systemctl start $unit"
	# Only the control plane with the evaluation database downloads anything.
	if [ "$kind" != agent ] && ! grep -Eq '^TRSTCTL_POSTGRES_MODE=external' "$conf" 2>/dev/null; then
		echo "The first start downloads the bundled PostgreSQL (once) and keeps it in /var/cache/$user."
		echo "Without internet, put the pinned archive in /var/cache/$user/trstctl-pg-bin first: see \"Offline bundled PostgreSQL\" in docs/configuration.md."
	fi
fi
exit 0
