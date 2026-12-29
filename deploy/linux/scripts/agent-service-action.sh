#!/bin/sh
# What the host profile of an agent without root runs for one service:
#
#   service-action <service> <what the agent asks for>
#
# It starts one of the two units that allow-service wrote for that service. The agent
# has the right to start exactly those, and nothing else.
set -eu

service="${1:?usage: service-action <service> <arguments>}"
shift

case "$*" in
	-t | configtest | "-c -f "* | check | -n) unit="trstctl-check-$service.service" ;;
	"-s reload" | graceful | reload | "reload $service") unit="trstctl-reload-$service.service" ;;
	*)
		echo "service-action: nothing to do for: $*" >&2
		exit 2
		;;
esac

if [ -e "/etc/trstctl-agent/services/$service.sudo" ]; then
	run="/usr/bin/sudo -n /usr/bin/systemctl"
else
	run=/usr/bin/systemctl
fi
# shellcheck disable=SC2086 # run is one or three fixed words
if ! $run start "$unit"; then
	echo "$unit failed; on this host, read why with: journalctl -u $unit" >&2
	exit 1
fi
