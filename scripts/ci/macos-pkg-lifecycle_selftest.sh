#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Run the macOS installer's preinstall and postinstall scripts against a scratch
# root with a recording launchctl stand-in, and prove what they decide: the
# configuration file is created once and never overwritten, state survives, a
# fresh install loads the daemon only when the configuration names a control
# plane, and an upgrade reloads it exactly once, only if it was loaded.
#
# This runs the scripts' logic. It does not run the macOS installer, load a real
# LaunchDaemon, or exercise Gatekeeper; that needs a macOS machine.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pre="$here/deploy/macos/scripts/preinstall"
post="$here/deploy/macos/scripts/postinstall"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
count() { grep -c -- "$1" "$tmp/launchctl.log" || true; }

new_root() {
	root="$tmp/root-$1"
	mkdir -p "$root/usr/local/share/trstctl-agent" "$root/Library/LaunchDaemons"
	cp "$here/deploy/macos/agent.env" "$root/usr/local/share/trstctl-agent/agent.env.example"
	cp "$here/deploy/macos/io.trstctl.agent.plist" "$root/Library/LaunchDaemons/io.trstctl.agent.plist"
	: >"$tmp/launchctl.log"
}
# loaded=yes makes `launchctl print` succeed, as for a running daemon.
cat >"$tmp/launchctl" <<SH
#!/bin/sh
echo "\$*" >>"$tmp/launchctl.log"
if [ "\$1" = print ]; then [ "\${FAKE_LOADED:-no}" = yes ]; exit \$?; fi
exit 0
SH
chmod +x "$tmp/launchctl"
export TRSTCTL_LAUNCHCTL="$tmp/launchctl"

run_install() { # <root> <previous-plist: yes|no> <loaded: yes|no>
	export TRSTCTL_PKG_ROOT="$1"
	if [ "$2" = no ]; then rm -f "$1/Library/LaunchDaemons/io.trstctl.agent.plist"; fi
	FAKE_LOADED="$3" sh "$pre"
	cp "$here/deploy/macos/io.trstctl.agent.plist" "$1/Library/LaunchDaemons/io.trstctl.agent.plist"
	FAKE_LOADED="$3" sh "$post" >"$tmp/post.out"
}

# 1. Fresh install, default configuration: file created, nothing loaded.
new_root fresh
run_install "$tmp/root-fresh" no no
[ -f "$tmp/root-fresh/etc/trstctl-agent/agent.env" ] || fail "configuration was not created"
cmp -s "$tmp/root-fresh/etc/trstctl-agent/agent.env" "$here/deploy/macos/agent.env" || fail "default configuration differs from the shipped example"
[ "$(count '^bootstrap ')" = 0 ] || fail "a default-configured agent was loaded"
[ -d "$tmp/root-fresh/var/db/trstctl-agent" ] || fail "state directory was not created"
grep -q 'installed, not started' "$tmp/post.out" || fail "no next-step notice"
echo "ok: fresh install creates the configuration and state directory and loads nothing"

# 2. The administrator configures and the agent writes state; then an upgrade
# over a loaded daemon unloads and reloads it exactly once and keeps everything.
printf 'TRSTCTL_AGENT_ARGS="--server=cp.example:9443 --key=/var/db/trstctl-agent/agent.key"\n' >"$tmp/root-fresh/etc/trstctl-agent/agent.env"
printf 'identity-key-stand-in\n' >"$tmp/root-fresh/var/db/trstctl-agent/agent.key"
: >"$tmp/launchctl.log"
run_install "$tmp/root-fresh" yes yes
grep -q -- '--server=cp.example:9443' "$tmp/root-fresh/etc/trstctl-agent/agent.env" || fail "upgrade overwrote the configuration"
[ "$(cat "$tmp/root-fresh/var/db/trstctl-agent/agent.key")" = identity-key-stand-in ] || fail "upgrade touched state"
[ "$(count '^bootout ')" = 1 ] || fail "upgrade unloaded the daemon $(count '^bootout ') times, want 1"
[ "$(count '^bootstrap ')" = 1 ] || fail "upgrade loaded the daemon $(count '^bootstrap ') times, want 1"
[ ! -e "$tmp/root-fresh/var/db/trstctl-agent/.installer-previous" ] || fail "the upgrade marker was left behind"
echo "ok: upgrade keeps configuration and state and reloads a running daemon exactly once"

# 3. Upgrade over a daemon the administrator had left unloaded: stays unloaded.
: >"$tmp/launchctl.log"
run_install "$tmp/root-fresh" yes no
[ "$(count '^bootstrap ')" = 0 ] || fail "an unloaded daemon was loaded by the upgrade"
echo "ok: upgrade leaves a daemon the administrator unloaded alone"

# 4. Fresh install onto a pre-seeded configuration that names a control plane.
new_root seeded
mkdir -p "$tmp/root-seeded/etc/trstctl-agent"
printf 'TRSTCTL_AGENT_ARGS="--server=cp.example:9443"\n' >"$tmp/root-seeded/etc/trstctl-agent/agent.env"
run_install "$tmp/root-seeded" no no
[ "$(count '^bootstrap ')" = 1 ] || fail "a ready configuration was not loaded on a fresh install"
grep -q -- '--server=cp.example:9443' "$tmp/root-seeded/etc/trstctl-agent/agent.env" || fail "fresh install replaced a pre-seeded configuration"
echo "ok: a fresh install with a ready configuration loads once and keeps the file"

# 5. The launcher refuses to run without its configuration.
if sh "$here/deploy/macos/trstctl-agent-launch" 2>"$tmp/launch.err"; then
	if [ ! -e /etc/trstctl-agent/agent.env ]; then fail "launcher ran without a configuration"; fi
else
	grep -q 'missing or unreadable' "$tmp/launch.err" || fail "launcher did not explain the missing configuration"
fi
echo "macos-pkg-lifecycle self-test: PASS"
