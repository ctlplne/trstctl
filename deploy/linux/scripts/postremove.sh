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
	rm -f "$confdir/upgrade.conf"
	rmdir "$confdir" 2>/dev/null || true
fi

if [ -d "$state" ]; then
	echo "trstctl: kept $state. Delete it yourself only if you are sure you will not need its keys or data."
	echo "trstctl: also kept the account @USER@ and your own files in $confdir. When nothing is needed any more:"
	echo "  sudo rm -r @STATE@ @CONFDIR@"
	echo "  sudo userdel @USER@"
	if [ "@KIND@" = agent ]; then
		echo "Tell the server too, or it keeps waiting for this host: trstctl-cli agents offboard <agent id>"
		echo "Certificates and keys that services use stay where they are. Nobody renews them from now on."
	else
		echo "The bundled PostgreSQL download is in /var/cache/@USER@."
	fi
	echo "More: https://trstctl.com/docs/uninstall/"
fi
exit 0
