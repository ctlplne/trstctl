#!/bin/sh
# Runs the trstctl host agent as root, for a web server that runs as root.
#
#   sudo /usr/lib/trstctl-agent/enable-root          switch it on
#   sudo /usr/lib/trstctl-agent/enable-root --with-systemctl
#       also let it reach systemd, for a host profile that runs systemctl
#   sudo /usr/lib/trstctl-agent/enable-root --off    switch it off
#
# An agent that runs as root has full control of the host. For Apache, Dovecot, HAProxy,
# NGINX, Postfix and PostgreSQL, allow-service in the same folder needs no root.
#
# The agent's state folder belongs to the trstctl-agent account; it moves to root with
# the service, and back when it is switched off. The default unit stays as it is.
set -eu

state=/var/lib/trstctl-agent
dropin_dir=/etc/systemd/system/trstctl-agent.service.d
dropin="$dropin_dir/root.conf"
source=/usr/share/trstctl-agent/root.conf

if [ "$(id -u)" != 0 ]; then
	echo "Run this as root: sudo $0" >&2
	exit 1
fi

case "${1:-}" in
	--off)
		systemctl stop trstctl-agent || true
		rm -f "$dropin"
		chown -R trstctl-agent:trstctl-agent "$state"
		systemctl daemon-reload
		systemctl start trstctl-agent
		echo "The agent runs as trstctl-agent again."
		;;
	"" | --with-systemctl)
		[ -f "$source" ] || { echo "$source is missing; reinstall trstctl-agent." >&2; exit 1; }
		systemctl stop trstctl-agent || true
		install -d -m 0755 "$dropin_dir"
		install -m 0644 "$source" "$dropin"
		if [ "${1:-}" = --with-systemctl ]; then
			sed -i -e '/^ReadOnlyPaths=/d' -e 's|^InaccessiblePaths=.*|InaccessiblePaths=-/etc/shadow -/etc/gshadow|' "$dropin"
		fi
		chown -R root:root "$state"
		systemctl daemon-reload
		systemctl start trstctl-agent
		echo "The agent runs as root, which is full control of this host. Its unit limits are in $dropin."
		echo "If it deploys to folders other than /etc/nginx/tls, add them: sudo systemctl edit trstctl-agent (ReadWritePaths=)."
		;;
	*)
		echo "Usage: $0 [--with-systemctl|--off]" >&2
		exit 2
		;;
esac
