#!/bin/sh
# Refuses a PostgreSQL configuration that a reload would not load: PostgreSQL then keeps
# what it has, the old certificate included, and the reload still reports success. It asks
# the running server, which reads its files again to answer. A change that only needs a
# restart is not an error here. Where the server cannot be asked, nothing is checked.
set -eu

[ "$(id -u)" = 0 ] || { echo "check-postgresql runs from its systemd unit, as root" >&2; exit 1; }
command -v psql >/dev/null 2>&1 || exit 0

errors="$(cd / && setpriv --reuid=postgres --regid=postgres --init-groups psql -XAtq -d postgres -c \
	"SELECT sourcefile || ' line ' || sourceline || ': ' || error FROM pg_file_settings WHERE error IS NOT NULL AND error <> 'setting could not be applied' LIMIT 5" 2>/dev/null)" || exit 0
[ -z "$errors" ] || {
	echo "PostgreSQL would not load its configuration: $errors" >&2
	exit 1
}
