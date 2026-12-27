#!/bin/sh
# Copies the certificate and key that the agent renewed to the place where PostgreSQL
# reads them. PostgreSQL accepts a key only from its own account or from root, so the
# agent, which is neither, cannot give it one. The files are read as trstctl-agent and
# written as postgres, so a link in either folder reaches nothing that its owner could
# not reach. Then it reloads the PostgreSQL units that are running: their names differ
# between distributions and versions.
set -eu

from=/etc/trstctl-agent/postgresql
to=/etc/postgresql-tls

[ "$(id -u)" = 0 ] || { echo "publish-postgresql runs from its systemd unit, as root" >&2; exit 1; }

copy() {
	name="$1" mode="$2"
	[ -f "$from/$name" ] || return 0
	setpriv --reuid=trstctl-agent --regid=trstctl-agent --clear-groups cat "$from/$name" |
		setpriv --reuid=postgres --regid=postgres --clear-groups sh -c \
			'set -e; umask 077; cat >"$1.new"; [ -s "$1.new" ]; chmod "$2" "$1.new"' sh "$to/$name" "$mode"
}

# A configuration that PostgreSQL would not load would keep the old pair in use after a
# reload that reports success. Refuse it before anything changes.
/usr/lib/trstctl-agent/check-postgresql

# Both are written before either takes its place: they are only valid together.
copy server.key 0600
copy server.crt 0644
for name in server.key server.crt; do
	if [ -f "$to/$name.new" ]; then
		setpriv --reuid=postgres --regid=postgres --clear-groups mv -f "$to/$name.new" "$to/$name"
	fi
done

servers="$(systemctl list-units --state=active --plain --no-legend 'postgresql*.service' | awk '{print $1}')"
[ -n "$servers" ] || { echo "no PostgreSQL service is running, so none could be reloaded" >&2; exit 1; }
for server in $servers; do
	systemctl reload "$server"
done
