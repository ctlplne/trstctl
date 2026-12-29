#!/bin/sh
# Lets the trstctl host agent renew one service's certificate without running as root.
#
#   sudo /usr/lib/trstctl-agent/allow-service <service>          switch it on
#   sudo /usr/lib/trstctl-agent/allow-service <service> --off    undo it
#
# Services: apache, dovecot, haproxy, nginx, postfix, postgresql.
#
#   sudo /usr/lib/trstctl-agent/allow-service key-copy <agent> <name>[,<name>] sha256:<pin> --device <device>
#   sudo /usr/lib/trstctl-agent/allow-service key-copy <agent> <name>[,<name>] --off [--device <device>]
#
# key-copy lets this host give a copy of a new private key, for a certificate with
# only these names, to the named agent for the one device. Nothing is copied without
# it. The pin is what "trstctl-agent key-copy pin" prints on that agent's host; no
# other receiver gets one. The device is where that agent puts the key, as the
# preview of the order shows it, such as firewall.example.com:443. --off without
# --device takes back every device of that agent and those names.
#
# It makes one folder that the agent may write, and allows the agent to start two units:
# one checks the service's configuration and one reloads it. The agent gets no other
# right. It uses polkit, or a sudoers rule where polkit is not there.
set -eu
umask 022

root=/etc/trstctl-agent
records="$root/services"
profile="$root/host-profile.json"
units=/etc/systemd/system
dropins="$units/trstctl-agent.service.d"
account=trstctl-agent

say() { echo "allow-service: $*"; }
fail() {
	say "$*" >&2
	exit 1
}
usage() {
	echo "Usage: $0 apache|dovecot|haproxy|nginx|postfix|postgresql [--off]" >&2
	echo "       $0 key-copy <agent> <name>[,<name>] sha256:<pin> --device <device>" >&2
	echo "       $0 key-copy <agent> <name>[,<name>] --off [--device <device>]" >&2
	exit 2
}

[ "$#" -ge 1 ] || usage
service="$1"
if [ "$service" = key-copy ]; then
	[ "$#" -ge 3 ] && [ "$#" -le 6 ] || usage
	agent="$2" names="$3" pin="${4:-}" mode=on device=""
	if [ "$#" -ge 5 ]; then
		[ "$#" = 6 ] && [ "$5" = --device ] && [ -n "$6" ] || usage
		device="$6"
	fi
	if [ "$pin" = --off ]; then
		mode=--off
	elif [ -z "$pin" ]; then
		fail "name the receiving agent's key too: \"trstctl-agent key-copy pin\" prints it on that agent's host"
	fi
	# These words are written into the profile that the agent obeys, so only the
	# characters of names are taken.
	# grep looks at one line at a time, so a word with a line break is refused first.
	plain() {
		[ "$(printf '%s' "$1" | LC_ALL=C tr -d '\n\r')" = "$1" ] && printf '%s' "$1" | LC_ALL=C grep -Eqx "$2"
	}
	plain "$agent" '[A-Za-z0-9][A-Za-z0-9._-]{0,252}' || fail "$agent is not an agent name"
	plain "$names" '[A-Za-z0-9*][A-Za-z0-9._*:@/-]*(,[A-Za-z0-9*][A-Za-z0-9._*:@/-]*)*' || fail "give the certificate's names separated by commas, without spaces"
	[ "$mode" = --off ] || plain "$pin" 'sha256:[0-9a-f]{64}' || fail "a pin is sha256: followed by 64 hex digits"
	[ "$mode" = --off ] || [ -n "$device" ] ||
		fail "name the device too: add --device with the address where $agent puts the key, as the preview of the order shows it"
	[ -z "$device" ] || plain "$device" '[][A-Za-z0-9._:+/-]+' || fail "$device is not a device as the preview of an order shows it"
else
	[ "$#" -le 2 ] || usage
	mode="${2:-on}"
	[ "$mode" = on ] || [ "$mode" = --off ] || usage
fi

# The service's folder, the command that checks its configuration and the one that
# reloads it. These are the stock commands of the distribution's packages.
case "$service" in
	nginx)
		folder=/etc/nginx/tls
		program=/usr/sbin/nginx
		check="/usr/sbin/nginx -t -q"
		reload="/usr/bin/systemctl reload nginx.service"
		;;
	apache)
		if [ -x /usr/sbin/apache2ctl ]; then
			folder=/etc/apache2/tls
			program=/usr/sbin/apache2ctl
			reload="/usr/bin/systemctl reload apache2.service"
		else
			folder=/etc/httpd/tls
			program=/usr/sbin/apachectl
			reload="/usr/bin/systemctl reload httpd.service"
		fi
		check="$program configtest"
		;;
	haproxy)
		folder=/etc/haproxy/certs
		program=/usr/sbin/haproxy
		check="/usr/sbin/haproxy -c -q -f /etc/haproxy/haproxy.cfg"
		reload="/usr/bin/systemctl reload haproxy.service"
		;;
	postfix)
		folder=/etc/postfix/tls
		program=/usr/sbin/postfix
		check="/usr/sbin/postfix check"
		reload="/usr/sbin/postfix reload"
		;;
	dovecot)
		folder=/etc/dovecot/tls
		program=/usr/bin/doveconf
		check="/usr/bin/doveconf -n"
		reload="/usr/bin/systemctl reload dovecot.service"
		;;
	postgresql)
		folder="$root/postgresql"
		program=""
		getent passwd postgres >/dev/null || fail "there is no postgres account on this host; install PostgreSQL first"
		check=/usr/lib/trstctl-agent/check-postgresql
		reload=/usr/lib/trstctl-agent/publish-postgresql
		;;
	key-copy) folder="" program="" ;;
	*) usage ;;
esac

[ "$(id -u)" = 0 ] || fail "run this as root: sudo $0 $*"
[ -d /run/systemd/system ] || fail "this host does not run systemd"

check_unit="trstctl-check-$service.service"
reload_unit="trstctl-reload-$service.service"
rule="/etc/polkit-1/rules.d/50-trstctl-agent-$service.rules"
sudoers="/etc/sudoers.d/trstctl-agent-$service"
dropin="$dropins/service-$service.conf"
sudo_dropin="$dropins/zz-sudo.conf"
record="$records/$service"

# Polkit reads JavaScript rules from version 0.106 on.
polkit_rules() {
	[ -d /etc/polkit-1/rules.d ] && command -v pkaction >/dev/null 2>&1 || return 1
	case "$(pkaction --version 2>/dev/null)" in
		*" 0.10"[0-5] | *" 0.0"* | "") return 1 ;;
	esac
}

# The host profile is written from the services that are switched on. A profile that
# somebody has changed by hand is left alone.
write_profile() {
	left_alone=""
	new="$(mktemp /etc/trstctl-agent/.host-profile.XXXXXX)"
	roots="" actions="" sep=""
	for file in "$records"/*; do
		[ -f "$file" ] || continue
		case "$file" in *.sudo | */profile.sha256) continue ;; esac
		name="${file##*/}"
		dir="$(sed -n 's/^folder //p' "$file" | head -n 1)"
		roots="$roots${roots:+, }\"$dir\""
		run="\"command\": \"/usr/lib/trstctl-agent/service-action\", \"args\": [\"$name\"], \"pass_args\": true"
		case "$name" in
			nginx) lines="    {\"logical_name\": \"nginx\", $run}" ;;
			apache) lines="    {\"logical_name\": \"apachectl\", $run}" ;;
			haproxy)
				lines="    {\"logical_name\": \"haproxy\", \"logical_args\": [\"-c\", \"-f\", \"/etc/haproxy/haproxy.cfg\"], $run},
    {\"logical_name\": \"systemctl\", \"logical_args\": [\"reload\", \"haproxy\"], $run}"
				;;
			postfix) lines="    {\"logical_name\": \"postfix\", $run}" ;;
			dovecot) lines="    {\"logical_name\": \"doveconf\", $run},
    {\"logical_name\": \"doveadm\", $run}" ;;
			postgresql) lines="    {\"logical_name\": \"pg_ctl\", $run}" ;;
		esac
		actions="$actions$sep$lines"
		sep=",
"
	done
	copies="" copy_sep=""
	for file in "$records"/key-copies/*; do
		[ -f "$file" ] || continue
		copies="$copies$copy_sep    $(head -n 1 "$file")"
		copy_sep=",
"
	done
	if [ -e "$profile" ] && [ "$(sha256sum <"$profile")" != "$(cat "$records/profile.sha256" 2>/dev/null)" ]; then
		rm -f "/etc/trstctl-agent/${new##*/}"
		say "$profile has changes that were made by hand, so it is left as it is."
		say "Bring it in line: allowed_roots [$roots] and these actions:"
		printf '%s\n' "$actions"
		if [ -n "$copies" ]; then
			say "and these key_copies entries:"
			printf '%s\n' "$copies"
		fi
		left_alone=yes
		return
	fi
	if [ -z "$roots$copies" ]; then
		rm -f "/etc/trstctl-agent/${new##*/}" /etc/trstctl-agent/host-profile.json /etc/trstctl-agent/services/profile.sha256
		return
	fi
	more=""
	if [ -n "$copies" ]; then
		more=",
  \"key_copies\": [
$copies
  ]"
	fi
	printf '{\n  "allowed_roots": [%s],\n  "actions": [\n%s\n  ]%s\n}\n' "$roots" "$actions" "$more" >"$new"
	chown "root:$account" "$new"
	chmod 0640 "$new"
	mv -f "$new" "$profile"
	sha256sum <"$profile" >"$records/profile.sha256"
}

restart_agent() {
	systemctl daemon-reload
	systemctl try-restart trstctl-agent.service
}

remove_sudo_dropin() {
	ls "$records"/*.sudo >/dev/null 2>&1 || rm -f /etc/systemd/system/trstctl-agent.service.d/zz-sudo.conf
}

if [ "$service" = key-copy ]; then
	held="$records/key-copies" taken="$records/key-copies-taken-back"
	install -d -m 0755 "$records" "$held" "$taken"
	# One record for each agent, set of names and device, however they were typed.
	sorted="$(printf '%s' "$names" | tr ',' '\n' | LC_ALL=C sort -u | tr '\n' ' ')"
	pair="$(printf '%s %s' "$agent" "$sorted" | sha256sum | cut -c1-32)"
	one="$pair-$(printf '%s' "$device" | LC_ALL=C tr '[:upper:]' '[:lower:]' | sha256sum | cut -c1-32)"
	listed="\"$(printf '%s' "$names" | sed 's/,/", "/g')\""
	if [ "$mode" = --off ]; then
		found=""
		for file in "$held/$pair"-* "$taken/$pair"-*; do
			[ -f "$file" ] || continue
			[ -z "$device" ] || [ "${file##*/}" = "$one" ] || continue
			found=yes
			case "$file" in "$held"/*) mv -f "$file" "$taken/${file##*/}" ;; esac
		done
		[ -n "$found" ] || fail "no copy to $agent is allowed for $names by this command; if $profile holds such an entry that was written by hand, remove it there"
	else
		# An agent has one receiver key, so an older one for these names is stale.
		for file in "$held/$pair"-*; do
			[ -f "$file" ] && ! grep -qF "\"$pin\"" "$file" || continue
			mv -f "$file" "$taken/${file##*/}"
		done
		rm -f "$taken/$one"
		printf '{"certificate_names": [%s], "device": "%s", "receivers": [{"agent": "%s", "pin": "%s"}]}\n' "$listed" "$device" "$agent" "$pin" >"$held/$one"
		chmod 0644 "$held/$one"
	fi
	write_profile
	restart_agent
	# A profile that was changed by hand stays as it is, so an entry that was
	# taken back may still be in it, and then the agent still obeys it. The script
	# does not read JSON, so it goes by the receiver key: while the profile holds
	# it, the command does not say that the copy has ended.
	still=""
	for file in "$taken/$pair"-*; do
		[ -f "$file" ] || continue
		old_pin="$(sed -n 's/.*"pin": "\(sha256:[0-9a-f]*\)".*/\1/p' "$file")"
		if [ -n "$left_alone" ] && grep -qF "$old_pin" "$profile"; then
			still="$still$(cat "$file")
"
		else
			rm -f "$file"
		fi
	done
	if [ -n "$still" ]; then
		say "THE COPY IS STILL ALLOWED. $profile was changed by hand, so this command could not take the permission out." >&2
		say "Remove these entries from \"key_copies\" in that file, then run this command again:" >&2
		printf '%s' "$still" >&2
		say "If the only entries left with that receiver key are for other names or devices, the copy has ended." >&2
		exit 1
	fi
	if [ "$mode" = --off ]; then
		say "a new key for $names is no longer copied to $agent${device:+ for $device}"
	else
		say "a new key for $names may now be copied to $agent for $device"
		[ -z "$left_alone" ] || say "once you have added the entry above to $profile"
	fi
	exit 0
fi

if [ "$mode" = --off ]; then
	[ -f "$record" ] || fail "$service is not switched on"
	rm -f "/etc/polkit-1/rules.d/50-trstctl-agent-$service.rules" "/etc/sudoers.d/trstctl-agent-$service" \
		"/etc/systemd/system/trstctl-agent.service.d/service-$service.conf" \
		"/etc/systemd/system/trstctl-check-$service.service" "/etc/systemd/system/trstctl-reload-$service.service" \
		"/etc/trstctl-agent/services/$service.sudo"
	remove_sudo_dropin
	# Give the files back to whoever had them. Only the folder itself and what lies
	# directly in it was ever recorded, so anything else in the record is left alone.
	while read -r kind uid gid path; do
		[ "$kind" = owner ] || continue
		case "$path" in
			"$folder") ;;
			"$folder"/. | "$folder"/.. | "$folder"/*/*) continue ;;
			"$folder"/*) ;;
			*) continue ;;
		esac
		if [ -e "$path" ] && [ ! -L "$path" ]; then
			chown -h "$uid:$gid" "$path"
		fi
	done <"$record"
	before="$(sed -n 's/^mode \([0-7]\{3,4\}\)$/\1/p' "$record" | head -n 1)"
	if [ -n "$before" ] && [ -d "$folder" ] && [ ! -L "$folder" ]; then
		chmod "$before" "$folder"
	fi
	# Files that the agent added stay with root, which reads them as before.
	if [ -d "$folder" ]; then
		find "$folder" -maxdepth 1 -type f -user "$account" -group "$account" -exec chown -h root:root {} +
		find "$folder" -maxdepth 1 -type f -user "$account" -exec chown -h root {} +
		if grep -q '^made$' "$record"; then
			if rmdir "$folder" 2>/dev/null; then
				say "removed the empty folder $folder"
			else
				chown -h root:root "$folder"
				say "$folder still holds files, which $service may be using; it now belongs to root"
			fi
		fi
	fi
	rm -f "/etc/trstctl-agent/services/$service"
	write_profile
	restart_agent
	say "the agent may no longer write or reload $service"
	exit 0
fi

[ -z "$program" ] || [ -x "$program" ] || fail "$program is missing; install $service first"
if polkit_rules; then
	how=polkit
elif command -v sudo >/dev/null 2>&1 && command -v visudo >/dev/null 2>&1; then
	how=sudo
else
	fail "this host has neither polkit nor sudo. Install one, for example: apt install polkitd (or dnf install polkit), then run this again"
fi
# A polkit that was installed just now is not known to the message bus until it has
# read its settings again, and a rule without a running polkit allows nothing.
if [ "$how" = polkit ]; then
	systemctl reload dbus.service >/dev/null 2>&1 || true
	systemctl start polkit.service ||
		fail "polkit does not start: journalctl -u polkit. Restart this host if polkit was installed just now, then run this again"
fi
[ ! -L "$folder" ] || fail "$folder is a symbolic link; the agent needs a real folder"

# A file name with a line break would write a line of its own into the record that
# root reads at --off.
if [ -d "$folder" ] && [ -n "$(find "$folder" -maxdepth 1 -name '*[[:cntrl:]]*' -print)" ]; then
	fail "a file name in $folder holds a line break or another control character; find it with: ls -lb $folder, then rename or remove it and run this again"
fi

install -d -m 0755 "$records" "$dropins"
if [ ! -f "$record" ]; then
	{
		echo "folder $folder"
		if [ -d "$folder" ]; then
			find "$folder" -maxdepth 1 \( -type d -o -type f \) -exec stat -c 'owner %u %g %n' {} +
			stat -c 'mode %a' "$folder"
		else
			echo made
		fi
	} >"$record"
fi
if [ ! -d "$folder" ]; then
	install -d -m 0755 "$folder"
fi
# The agent keeps a file's owner when it replaces it, so what is there now becomes
# the agent's. Permissions stay, and so do groups, except one with rights over the
# machine: the agent never joins such a group, so a file of it gets the agent's group.
# With -h a link that somebody puts in a file's place meanwhile gets the new owner,
# and not what it points at. The agent's advice holds the same list of groups.
find "$folder" -maxdepth 1 -type f \( ! -user "$account" -o ! -group "$account" \) -exec echo "allow-service: the agent now owns {}" \;
find "$folder" -maxdepth 1 \( -type d -o -type f \) -exec chown -h "$account" {} +
{
	for group in root wheel sudo admin adm disk docker shadow kmem lxd incus libvirt staff sys; do
		getent group "$group" | cut -d: -f3
	done
	stat -c %g / /etc /usr /usr/bin /usr/sbin /usr/lib /usr/local /boot /root /var /var/lib /var/log /etc/systemd/system 2>/dev/null
} | sort -u | while read -r gid; do
	find "$folder" -maxdepth 1 -type f -group "$gid" -exec chgrp -h "$account" {} +
done
if [ "$service" = postgresql ]; then
	chmod 0750 "$folder"
	install -d -m 0750 -o postgres -g postgres /etc/postgresql-tls
fi

for unit in "$check_unit" "$reload_unit"; do
	{
		echo "# Written by /usr/lib/trstctl-agent/allow-service; --off removes it."
		echo "[Unit]"
		echo "Description=trstctl agent: ${unit%.service}"
		echo "StartLimitIntervalSec=0"
		echo
		echo "[Service]"
		echo "Type=oneshot"
		if [ "$unit" = "$check_unit" ]; then
			echo "ExecStart=$check"
			echo "StandardOutput=null"
			# Why a check failed goes to the journal; without this it follows the output.
			echo "StandardError=journal"
		else
			echo "ExecStart=$reload"
		fi
	} >"$units/$unit"
done

{
	echo "# Written by /usr/lib/trstctl-agent/allow-service; --off removes it."
	echo "[Service]"
	echo "ReadWritePaths=$folder"
} >"$dropin"

if [ "$how" = polkit ]; then
	cat >"$rule" <<RULE
// Written by /usr/lib/trstctl-agent/allow-service; --off removes it.
polkit.addRule(function (action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        subject.user === "$account" &&
        action.lookup("verb") === "start" &&
        ["$check_unit", "$reload_unit"].indexOf(action.lookup("unit")) >= 0) {
        return polkit.Result.YES;
    }
});
RULE
	chmod 0644 "$rule"
	rm -f "/etc/sudoers.d/trstctl-agent-$service" "/etc/trstctl-agent/services/$service.sudo"
else
	printf '%s ALL=(root) NOPASSWD: /usr/bin/systemctl start %s, /usr/bin/systemctl start %s\n' \
		"$account" "$check_unit" "$reload_unit" >"$sudoers.new"
	chmod 0440 "$sudoers.new"
	visudo -cqf "$sudoers.new" || {
		rm -f "/etc/sudoers.d/trstctl-agent-$service.new"
		fail "sudo refused the rule; nothing was allowed"
	}
	mv -f "$sudoers.new" "$sudoers"
	: >"$records/$service.sudo"
	chmod 0644 "$records/$service.sudo"
	# sudo does not work under the unit's usual limits: for an account without CAP_SYS_ADMIN,
	# each of these sets NoNewPrivileges by itself.
	cat >"$sudo_dropin" <<'DROPIN'
# Written by /usr/lib/trstctl-agent/allow-service, because this host has no polkit.
# sudo needs these limits lifted. With polkit installed, run allow-service again.
[Service]
NoNewPrivileges=no
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE
RestrictSUIDSGID=no
RestrictNamespaces=no
RestrictRealtime=no
RestrictAddressFamilies=
SystemCallArchitectures=
LockPersonality=no
PrivateDevices=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectKernelLogs=no
ProtectClock=no
ProtectHostname=no
DROPIN
fi
remove_sudo_dropin

write_profile
restart_agent

say "$account may now write $folder and, through $how, start $check_unit and $reload_unit. Nothing else."
if [ -e "$dropins/root.conf" ]; then
	say "the agent still runs as root; to stop that: sudo /usr/lib/trstctl-agent/enable-root --off"
fi
case "$service" in
	nginx | apache) say "point the server's certificate and key settings at $folder/server.crt and $folder/server.key, and give the destination those paths" ;;
	haproxy) say "point the bind line's crt at $folder/site.pem, and give the destination crt_path $folder/site.pem and config_path /etc/haproxy/haproxy.cfg" ;;
	postfix | dovecot) say "point the certificate and key settings at files in $folder; the postfix destination needs both postfix and dovecot switched on" ;;
	postgresql) say "give the destination cert_path $folder/server.crt and key_path $folder/server.key, and set ssl_cert_file and ssl_key_file to /etc/postgresql-tls/server.crt and /etc/postgresql-tls/server.key" ;;
esac
say "if you put a temporary certificate there later, give it to the agent: sudo chown -h $account:$account $folder/<file>, or run this command again"
say "add this to TRSTCTL_AGENT_ARGS in $root/agent.env if it is not there: --relay-claim --host-exec-profile=$profile"
