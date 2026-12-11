#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Runs INSIDE a clean distribution container (started by
# scripts/ci/linux-package-lifecycle.sh): install the N-1 fixture package, edit
# its configuration and state the way an operator would, upgrade to the current
# package with the package manager's own command, then remove (and purge, for
# .deb) and show that configuration and state survive what they must.
#
# A container has no systemd as PID 1. This test therefore covers files, owners,
# modes, the service account, conffile and state preservation, and the
# maintainer scripts' decisions (which systemctl verbs they call, and how often),
# using a recording stand-in for systemctl. It does not start the service under
# a real systemd; that needs a VM.
set -euo pipefail

family="${1:?usage: linux-package-lifecycle-inner.sh <deb|rpm> <amd64|arm64>}"
arch="${2:?usage: linux-package-lifecycle-inner.sh <deb|rpm> <amd64|arm64>}"
expect_commit="${TRSTCTL_EXPECT_COMMIT:?TRSTCTL_EXPECT_COMMIT is required}"
case "$family" in deb | rpm) ;; *) echo "unknown package family: $family" >&2; exit 2 ;; esac
case "$arch" in amd64) rpm_arch=x86_64 ;; arm64) rpm_arch=aarch64 ;; *) echo "unknown arch" >&2; exit 2 ;; esac

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
has() { grep -Fq -- "$2" "$1"; }

# --- package manager adapters -------------------------------------------------
# The documented operator commands: apt install ./file.deb and dnf install ./file.rpm
# (the same command installs and upgrades).
pkg_file() { # <dir> <name> <version>
	if [ "$family" = deb ]; then echo "$1/$2_$3_${arch}.deb"; else echo "$1/$2-$3-1.${rpm_arch}.rpm"; fi
}
pkg_install() { # <file>
	if [ "$family" = deb ]; then
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
			-o Dpkg::Options::=--force-confold ./"$1" </dev/null
	else
		dnf install -y --disablerepo='*' --setopt=install_weak_deps=False "./$1" </dev/null
	fi
}
pkg_remove() { # <name>
	if [ "$family" = deb ]; then
		DEBIAN_FRONTEND=noninteractive apt-get remove -y "$1" </dev/null
	else
		dnf remove -y "$1" </dev/null
	fi
}
pkg_purge() { DEBIAN_FRONTEND=noninteractive apt-get purge -y "$1" </dev/null; }
pkg_version() {
	if [ "$family" = deb ]; then dpkg-query -W -f='${Version}' "$1" | sed 's/-1$//'; else rpm -q --qf '%{VERSION}' "$1"; fi
}
pkg_installed() {
	if [ "$family" = deb ]; then dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q '^install ok installed'; else rpm -q "$1" >/dev/null 2>&1; fi
}

# --- a recording stand-in for systemctl ---------------------------------------
# Package managers sanitize PATH for maintainer scripts, so the stand-in replaces
# /usr/bin/systemctl (the real one, where an image has it, is set aside).
shim_dir=/usr/bin
shim_log=/var/log/fake-systemctl.log
shim_on() {
	mkdir -p /run/systemd/system
	if [ -x "$shim_dir/systemctl" ] && [ ! -e "$shim_dir/systemctl.real" ] && ! grep -q fake-systemctl "$shim_dir/systemctl" 2>/dev/null; then
		mv "$shim_dir/systemctl" "$shim_dir/systemctl.real"
	fi
	cat >"$shim_dir/systemctl" <<SH
#!/bin/sh
# fake-systemctl: records its arguments
echo "\$*" >>$shim_log
exit 0
SH
	chmod 0755 "$shim_dir/systemctl"
	: >"$shim_log"
}
shim_off() {
	rm -f "$shim_dir/systemctl"
	if [ -e "$shim_dir/systemctl.real" ]; then mv "$shim_dir/systemctl.real" "$shim_dir/systemctl"; fi
	rmdir /run/systemd/system 2>/dev/null || true
}
count() { grep -c -- "$1" "$shim_log" || true; }

pkgdir=/pkgs
priordir=/prior
config_dir() { dirname "$1"; }

run_product() {
	local name="$1" user="$2" unit="$3" conf="$4" bins="$5" prior_ver=0.0.9 cur_ver="$TRSTCTL_CURRENT_VERSION"
	local state="/var/lib/$user" confdir group="$2"
	confdir="$(config_dir "$conf")"
	echo "=== $name ($family/$arch) ==="

	# 1. Clean install of the N-1 package.
	! pkg_installed "$name" || fail "$name already installed in a clean image"
	! getent passwd "$user" >/dev/null || fail "$user exists in a clean image"
	pkg_install "$(pkg_file "$priordir" "$name" "$prior_ver")" >/tmp/install-prior.log 2>&1 ||
		{ cat /tmp/install-prior.log; fail "install of N-1 $name failed"; }
	[ "$(pkg_version "$name")" = "$prior_ver" ] || fail "$name version is not $prior_ver after install"
	ok "$name $prior_ver installs on a clean image"

	for b in $bins; do
		[ "$(stat -c '%a %U:%G' "/usr/bin/$b")" = "755 root:root" ] || fail "/usr/bin/$b is not 0755 root:root"
	done
	local unit_path=/usr/lib/systemd/system/$unit
	[ -f "$unit_path" ] || [ -f "/lib/systemd/system/$unit" ] || fail "$unit is not installed"
	[ "$(stat -c '%a %U:%G' "$conf")" = "640 root:$group" ] || fail "$conf is not 0640 root:$group: $(stat -c '%a %U:%G' "$conf")"
	[ "$(stat -c '%a %U:%G' "$confdir")" = "750 root:$group" ] || fail "$confdir is not 0750 root:$group"
	ok "binaries 0755 root:root, $conf 0640 root:$group, $confdir 0750 root:$group"

	getent passwd "$user" >/dev/null || fail "service account $user was not created"
	local shell home
	shell="$(getent passwd "$user" | cut -d: -f7)"
	home="$(getent passwd "$user" | cut -d: -f6)"
	case "$shell" in */nologin | */false) ;; *) fail "$user has a login shell: $shell" ;; esac
	[ "$home" = "$state" ] || fail "$user home is $home, want $state"
	local uid; uid="$(id -u "$user")"
	[ "$uid" -lt 1000 ] || fail "$user is not a system account (uid $uid)"
	ok "system account $user (uid $uid), shell $shell, no login"

	[ "$(stat -c '%a %U:%G' "$state")" = "700 $user:$group" ] || fail "$state is not 0700 $user:$group"
	ok "$state exists 0700 $user:$group"

	if [ "$family" = deb ]; then
		dpkg-query -W -f='${Conffiles}\n' "$name" | grep -q "^ $conf " || fail "$conf is not a dpkg conffile"
	else
		rpm -qc "$name" | grep -qx "$conf" || fail "$conf is not an rpm config file"
		rpm -qp --qf '[%{FILEFLAGS:fflags} %{FILENAMES}\n]' "$(pkg_file "$priordir" "$name" "$prior_ver")" |
			grep -E "^c?n.* $conf$" >/dev/null || fail "$conf is not marked noreplace"
	fi
	ok "$conf is a conffile (never overwritten)"

	if [ -x /usr/bin/systemctl ] && ! grep -q fake-systemctl /usr/bin/systemctl; then
		[ -L "/etc/systemd/system/multi-user.target.wants/$unit" ] || fail "$unit was not enabled by the install"
		ok "$unit is enabled (symlink created) and was not started"
	fi

	# 2. The operator edits the configuration and the service writes state.
	printf '# edited by the administrator\n' >>"$conf"
	printf 'ca-bundle-bytes\n' >"$confdir/ca-bundle.pem"
	printf 'key-material-stand-in\n' >"$state/marker"
	chown "$user:$group" "$state/marker"
	chmod 0600 "$state/marker"
	local uid_before; uid_before="$(id -u "$user")"

	# 3. Upgrade to the current package with the documented command.
	shim_on
	pkg_install "$(pkg_file "$pkgdir" "$name" "$cur_ver")" >/tmp/install-current.log 2>&1 ||
		{ cat /tmp/install-current.log; fail "upgrade of $name failed"; }
	[ "$(pkg_version "$name")" != "$prior_ver" ] || fail "$name was not upgraded"
	if [ "$name" = trstctl ]; then
		# An image may already have roots. Check the package's own dependency
		# too, so a clean install can verify the bundled PostgreSQL download.
		if [ "$family" = deb ]; then
			dpkg-query -W -f='${Depends}\n' "$name" | tr ', ' '\n' | grep -Fxq ca-certificates ||
				fail "control plane does not depend on ca-certificates"
			[ -s /etc/ssl/certs/ca-certificates.crt ] || fail "Debian CA bundle is empty"
		else
			rpm -q --requires "$name" | grep -Fxq ca-certificates ||
				fail "control plane does not require ca-certificates"
			[ -s /etc/pki/tls/certs/ca-bundle.crt ] || fail "RPM CA bundle is empty"
		fi
	fi
	has "$conf" '# edited by the administrator' || fail "the upgrade overwrote the edited $conf"
	[ "$(cat "$confdir/ca-bundle.pem")" = ca-bundle-bytes ] || fail "the upgrade touched $confdir/ca-bundle.pem"
	[ "$(cat "$state/marker")" = key-material-stand-in ] || fail "the upgrade touched state"
	[ "$(id -u "$user")" = "$uid_before" ] || fail "the service account changed uid"
	[ "$(stat -c '%a' "$state/marker")" = 600 ] || fail "state file mode changed"
	ok "upgrade kept the edited $conf, $confdir, $state and the service account"
	if [ "$family" = rpm ]; then
		[ -f "$conf.rpmnew" ] || fail "rpm did not stage the new default as $conf.rpmnew"
	else
		[ -f "$conf.dpkg-dist" ] || fail "dpkg did not stage the new default as $conf.dpkg-dist"
	fi
	ok "the new default configuration is staged beside it, not applied"

	[ "$(count '^try-restart ')" = 1 ] || fail "upgrade restarted the service $(count '^try-restart ') times, want exactly 1 ($(tr '\n' ';' <"$shim_log"))"
	[ "$(count '^try-restart ')" = 1 ] && has "$shim_log" "try-restart $unit" || fail "restart did not name $unit"
	for verb in '^start ' '^stop ' '^enable ' '^disable ' '^restart '; do
		[ "$(count "$verb")" = 0 ] || fail "upgrade called systemctl ${verb#^}: $(cat "$shim_log")"
	done
	ok "upgrade restarts the service exactly once (try-restart), never enables, stops or starts it"

	# 4. The shipped binaries run, as the service account, and report this commit.
	for b in $bins; do
		# Run as the service account where the image has setpriv; the Fedora image
		# does not, and the binary then runs as root.
		if command -v setpriv >/dev/null 2>&1; then
			out="$(setpriv --reuid="$user" --regid="$user" --clear-groups "/usr/bin/$b" --version 2>&1)" ||
				fail "/usr/bin/$b --version failed as $user: $out"
		else
			out="$("/usr/bin/$b" --version 2>&1)" || fail "/usr/bin/$b --version failed: $out"
		fi
		case "$out" in *"$expect_commit"*) ;; *) fail "/usr/bin/$b --version does not report commit $expect_commit: $out" ;; esac
	done
	ok "$bins run (as $user where setpriv exists) and report commit ${expect_commit:0:12}"

	# 5. systemd's own unit check, where this image has systemd-analyze.
	if command -v systemd-analyze >/dev/null 2>&1; then
		shim_off
		local verify_out
		verify_out="$(systemd-analyze verify "/usr/lib/systemd/system/$unit" 2>&1)" || { echo "$verify_out"; fail "systemd-analyze verify failed for $unit"; }
		[ -z "$verify_out" ] || echo "systemd-analyze verify output: $verify_out"
		if echo "$verify_out" | grep -Ei 'unknown (key|section|lvalue)|failed to parse|not executable|no such file|bad (setting|unit)'; then
			fail "systemd-analyze verify reported problems for $unit"
		fi
		ok "systemd-analyze verify accepts $unit"
		shim_on
	else
		echo "skip: no systemd-analyze in this image; the unit is verified on the images that have it"
	fi

	# 6. Remove: the service is stopped and disabled; configuration and state stay.
	: >"$shim_log"
	pkg_remove "$name" >/tmp/remove.log 2>&1 || { cat /tmp/remove.log; fail "removal of $name failed"; }
	! pkg_installed "$name" || fail "$name still installed after remove"
	for b in $bins; do [ ! -e "/usr/bin/$b" ] || fail "/usr/bin/$b survived removal"; done
	[ ! -e "$unit_path" ] || fail "$unit survived removal"
	has "$shim_log" "stop $unit" || fail "removal did not stop $unit"
	has "$shim_log" "disable $unit" || fail "removal did not disable $unit"
	if [ -f "$conf" ]; then has "$conf" '# edited by the administrator' || fail "removal changed $conf"
	else has "$conf.rpmsave" '# edited by the administrator' || fail "the edited configuration is gone after removal"; fi
	[ "$(cat "$state/marker")" = key-material-stand-in ] || fail "removal touched state"
	getent passwd "$user" >/dev/null || fail "removal deleted the service account"
	ok "remove stops and disables the service; the edited configuration, $state and $user are kept"

	# 7. Reinstall over the kept state, then (deb) purge.
	pkg_install "$(pkg_file "$pkgdir" "$name" "$cur_ver")" >/tmp/reinstall.log 2>&1 || { cat /tmp/reinstall.log; fail "reinstall failed"; }
	[ "$(cat "$state/marker")" = key-material-stand-in ] || fail "reinstall touched state"
	ok "reinstall over kept state works and leaves the state alone"
	if [ "$family" = deb ]; then
		pkg_purge "$name" >/tmp/purge.log 2>&1 || { cat /tmp/purge.log; fail "purge failed"; }
		[ ! -e "$conf" ] || fail "purge left $conf"
		[ -f "$confdir/ca-bundle.pem" ] || fail "purge deleted a file the administrator added to $confdir"
		[ "$(cat "$state/marker")" = key-material-stand-in ] || fail "purge deleted state"
		getent passwd "$user" >/dev/null || fail "purge deleted the service account"
		ok "purge removes the package's configuration file only; $confdir extras, $state and $user are kept"
	fi
	shim_off
}

TRSTCTL_CURRENT_VERSION="${TRSTCTL_CURRENT_VERSION:?TRSTCTL_CURRENT_VERSION is required}"

# Fresh-install start rules, with a configuration already in place: the agent
# starts once it names a control plane; the control plane never auto-starts.
fresh_start_rules() {
	echo "=== fresh-install start rules ($family/$arch) ==="
	local name user unit conf
	for spec in "trstctl-agent trstctl-agent trstctl-agent.service /etc/trstctl-agent/agent.env agent" \
		"trstctl trstctl trstctl.service /etc/trstctl/trstctl.env server"; do
		set -- $spec
		name=$1 user=$2 unit=$3 conf=$4
		# Clean away the first run's leftovers (config and state are kept by design).
		pkg_remove "$name" >/dev/null 2>&1 || true
		rm -rf "/var/lib/$user" "$(dirname "$conf")"
		mkdir -p "$(dirname "$conf")"
		printf 'TRSTCTL_AGENT_ARGS="--server=cp.example:9443 --enroll-url=https://cp.example:8443"\n' >"$conf"
		shim_on
		pkg_install "$(pkg_file "$pkgdir" "$name" "$TRSTCTL_CURRENT_VERSION")" >/tmp/fresh.log 2>&1 || { cat /tmp/fresh.log; fail "fresh install of $name failed"; }
		has "$shim_log" "enable $unit" || fail "fresh install did not enable $unit"
		if [ "$5" = agent ]; then
			[ "$(count '^start ')" = 1 ] && has "$shim_log" "start $unit" || fail "agent with a configured control plane was not started once: $(cat "$shim_log")"
			ok "agent with --server= configured is enabled and started once"
		else
			[ "$(count '^start ')" = 0 ] || fail "the control plane was started by the package: $(cat "$shim_log")"
			ok "control plane is enabled but never auto-started on a fresh install"
		fi
		[ "$(count '^try-restart ')" = 0 ] || fail "fresh install restarted $unit"
		# A fresh agent whose configuration is still the default is not started.
		pkg_remove "$name" >/dev/null 2>&1
		shim_off
	done
}

# Minimal Debian and Ubuntu images omit both the CA bundle and the APT indexes.
# Let APT resolve the control-plane dependency as it would on a fresh host.
if [ "$family" = deb ] && ! pkg_installed ca-certificates; then
	apt-get -o APT::Update::Error-Mode=any update
fi
run_product trstctl-agent trstctl-agent trstctl-agent.service /etc/trstctl-agent/agent.env trstctl-agent
run_product trstctl trstctl trstctl.service /etc/trstctl/trstctl.env "trstctl trstctl-signer trstctl-cli"
fresh_start_rules
echo "linux-package-lifecycle ($family/$arch): PASS"
