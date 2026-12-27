#!/bin/sh
# Runs trstctl the way the packaged service runs it: as its account, with the settings in
# /etc/trstctl/trstctl.env, in its state folder.
#
#   sudo trstctl-service <trstctl arguments>     for example --check-config, setup-link,
#                                                agent-trust-bundle or token create
#   sudo trstctl-service backup                  stop, copy, check the copy, start
#   sudo trstctl-service preflight <backup>      would this program start on that copy?
#   sudo trstctl-service restore <backup>        into the empty state folder
#
# backup, preflight and restore take --key-file <file>; the default is
# /root/trstctl-recovery.key, which backup makes the first time.
set -eu
umask 077

state=/var/lib/trstctl
settings=/etc/trstctl/trstctl.env
copies=/var/backups/trstctl
work=/run/trstctl-service

fail() {
	echo "trstctl-service: $*" >&2
	exit 1
}

[ "$(id -u)" = 0 ] || fail "run this as root: sudo trstctl-service $*"
[ -d /run/systemd/system ] || fail "this host does not run systemd"

as_service() {
	systemd-run --quiet --wait --pipe --collect --uid=trstctl --gid=trstctl \
		--property=WorkingDirectory="$state" --property=EnvironmentFile=-"$settings" \
		--property=UMask=0077 --property=LimitMEMLOCK=268435456 --property=LimitCORE=0 \
		--setenv=HOME="$state" --setenv=TRSTCTL_BUNDLED_PG_CACHE_ROOT=/var/cache/trstctl \
		/usr/bin/trstctl "$@"
}

restart=no
finish() {
	rm -f /run/trstctl-service/key /run/trstctl-service/backup /var/lib/trstctl/data/packaged-settings.env
	rmdir /run/trstctl-service 2>/dev/null || true
	if [ "$restart" = yes ]; then
		systemctl start trstctl.service || echo "trstctl-service: the service did not start again: journalctl -u trstctl" >&2
	fi
}

# The key and a copy of the archive are handed to the service's account for the run only.
prepare() {
	mkdir "$work" 2>/dev/null || fail "another backup or restore is running; if not, remove $work"
	trap finish EXIT
	trap 'exit 1' INT TERM HUP
	chown trstctl:trstctl "$work"
	install -o trstctl -g trstctl -m 0600 "$keyfile" "$work/key"
}

bundled_only() {
	if grep -Eq '^[[:space:]]*TRSTCTL_(POSTGRES|NATS)_MODE=.?external' "$settings" 2>/dev/null; then
		fail "this installation uses an external PostgreSQL or event store. Back it up as https://trstctl.com/docs/disaster-recovery/ says for external storage"
	fi
}

command="${1:-}"
case "$command" in
	backup | preflight | restore) shift ;;
	"" | -h | --help)
		sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		as_service "$@"
		exit
		;;
esac

keyfile=/root/trstctl-recovery.key
archive=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--key-file)
			keyfile="${2:?--key-file needs a file}"
			shift 2
			;;
		-*) fail "unknown option $1" ;;
		*)
			[ -z "$archive" ] || fail "name one backup"
			archive="$1"
			shift
			;;
	esac
done
bundled_only

case "$command" in
	backup)
		[ -z "$archive" ] || fail "backup names its own file in $copies"
		if [ ! -e "$keyfile" ]; then
			head -c 32 /dev/urandom >"$keyfile"
			echo "Made a new recovery key: $keyfile"
		fi
		prepare
		install -d -o trstctl -g trstctl -m 0700 "$copies"
		archive="$copies/$(date -u +%Y%m%dT%H%M%SZ).trstctl"
		if systemctl is-active --quiet trstctl.service; then
			restart=yes
		fi
		systemctl stop trstctl.service
		# The settings travel inside the encrypted backup.
		if [ -f "$settings" ]; then
			install -o trstctl -g trstctl -m 0600 "$settings" "$state/data/packaged-settings.env"
		fi
		as_service standalone backup --home "$state" --archive "$archive" --key-file "$work/key"
		as_service standalone verify --archive "$archive" --key-file "$work/key"
		echo "Backup: $archive"
		echo "Key:    $keyfile"
		echo "Copy both off this host, and keep the key somewhere else than the backup."
		;;
	preflight | restore)
		[ -n "$archive" ] || fail "name the backup file"
		[ -f "$archive" ] || fail "$archive is not a file"
		[ -f "$keyfile" ] || fail "the recovery key is not at $keyfile; name it with --key-file"
		if [ "$command" = restore ]; then
			systemctl is-active --quiet trstctl.service && fail "stop the service first: sudo systemctl stop trstctl"
			if [ -n "$(ls -A "$state")" ]; then
				fail "$state is not empty. A restore never writes over an installation. Move it away first: sudo mv $state/data /var/lib/trstctl-before-restore"
			fi
		fi
		prepare
		install -o trstctl -g trstctl -m 0600 "$archive" "$work/backup"
		if [ "$command" = preflight ]; then
			as_service standalone preflight --archive "$work/backup" --key-file "$work/key"
			exit
		fi
		as_service standalone restore --home "$state" --archive "$work/backup" --key-file "$work/key"
		if [ -f "$state/data/packaged-settings.env" ]; then
			if [ -f "$settings" ] && ! cmp -s "$settings" "$state/data/packaged-settings.env"; then
				cp -p "$settings" "$settings.before-restore"
				echo "The settings that were here are in $settings.before-restore."
			fi
			install -o root -g trstctl -m 0640 "$state/data/packaged-settings.env" "$settings"
		fi
		echo "Restored. Start the service: sudo systemctl start trstctl"
		;;
esac
