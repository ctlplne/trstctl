// SPDX-License-Identifier: BUSL-1.1

// Package linux_test pins the shape of the Linux (.deb and .rpm) and macOS
// (.pkg) agent and control-plane packages: the pinned packager, the hardened
// units, the never-overwritten configuration, the state that no maintainer
// script may delete, and the release wiring that publishes them with the same
// checksums and provenance as the archives. The behavior is exercised for real
// by scripts/ci/linux-package-lifecycle.sh in the os-package-checks CI job.
package linux_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- the test reads a packaging file by a path fixed in this repository (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func requireAll(t *testing.T, what, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s is missing %q", what, want)
		}
	}
}

func TestPackagerIsPinnedByVersionAndChecksum(t *testing.T) {
	installer := read(t, "../../scripts/release/install-nfpm.sh")
	requireAll(t, "install-nfpm.sh", installer,
		`version="2.41.0"`,
		"2fec509cc508fd7688b03f1426747725e93e024ff3c94a7f02022a50ddaa6c04", // Linux x86_64
		"22cfb3988ec33337468e39a661f6224d0e28e857b4d7e9af8b497d2d1cb955e0", // Linux arm64
		"sha256_check",
	)
	if regexp.MustCompile(`(?i)latest|go install|go run`).MatchString(installer) {
		t.Error("install-nfpm.sh must not use a moving version")
	}
	build := read(t, "../../scripts/release/os-packages.sh")
	if strings.Contains(build, "go run") || strings.Contains(build, "curl") {
		t.Error("os-packages.sh must not download anything; nfpm comes from the pinned installer")
	}
}

func TestUnitsAreHardenedAndRunUnprivileged(t *testing.T) {
	for _, tc := range []struct {
		file, user, state string
		extra             []string
	}{
		{"systemd/trstctl-agent.service", "trstctl-agent", "/var/lib/trstctl-agent", nil},
		// The signer locks key pages in memory; an unprivileged service needs a
		// raised RLIMIT_MEMLOCK for that, bounded rather than infinity.
		{"systemd/trstctl.service", "trstctl", "/var/lib/trstctl", []string{"LimitMEMLOCK=268435456"}},
	} {
		unit := read(t, tc.file)
		requireAll(t, tc.file, unit,
			"User="+tc.user, "Group="+tc.user,
			"NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths="+tc.state,
			"PrivateTmp=yes", "CapabilityBoundingSet=\n", "RestrictSUIDSGID=yes",
			"EnvironmentFile=-/etc/"+tc.user+"/", "WorkingDirectory="+tc.state,
			"Restart=on-failure", "RestartPreventExitStatus=78\n", "WantedBy=multi-user.target",
		)
		requireAll(t, tc.file, unit, tc.extra...)
		if strings.Contains(unit, "User=root") {
			t.Errorf("%s must not run as root", tc.file)
		}
		if strings.Contains(unit, "MemoryDenyWriteExecute") {
			t.Errorf("%s: MemoryDenyWriteExecute breaks the WebAssembly connector runtime", tc.file)
		}
	}
	server := read(t, "systemd/trstctl.service")
	// The bundled PostgreSQL's archive must outlive the private temporary folder, or every
	// start downloads it and a start without internet fails.
	requireAll(t, "systemd/trstctl.service", server, "CacheDirectory=trstctl", "TRSTCTL_BUNDLED_PG_CACHE_ROOT=/var/cache/trstctl")
	// The program stops its database itself, after it has delivered what is queued.
	requireAll(t, "systemd/trstctl.service", server, "KillMode=mixed")
	if strings.Index(server, "TRSTCTL_BUNDLED_PG_CACHE_ROOT") > strings.Index(server, "EnvironmentFile=") {
		t.Error("the configuration file must be read after the cache folder is set, so that it can name another")
	}
	post := read(t, "scripts/postinstall.sh")
	requireAll(t, "scripts/postinstall.sh", post, "downloads the bundled PostgreSQL", "trstctl-pg-bin")
	if strings.Contains(server, "trstctl-signer") && strings.Contains(server, "ExecStart=/usr/bin/trstctl-signer") {
		t.Error("the signer is the control plane's supervised child, not a second unit, in the packaged single-node shape")
	}
}

// The documented way to run the agent as root: the drop-in gives root the capabilities that
// the strict unit takes away, and a command switches it on.
func TestRootDropInRestoresWhatRootNeedsAndKeepsTheUnitStrict(t *testing.T) {
	dropin := read(t, "systemd/trstctl-agent-root.conf")
	requireAll(t, "trstctl-agent-root.conf", dropin, "User=root", "Group=root", "ReadWritePaths=", "/var/log/nginx", "/run",
		"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_KILL", "CAP_NET_BIND_SERVICE",
		"ReadOnlyPaths=-/run/systemd\n", "InaccessiblePaths=-/run/systemd/private -/run/dbus -/etc/shadow", "full control of this host")
	for _, widened := range []string{"CAP_SYS_ADMIN", "NoNewPrivileges=no", "ProtectSystem=no", "PrivateTmp=no"} {
		if strings.Contains(dropin, widened) {
			t.Errorf("the root drop-in must not widen the unit with %s", widened)
		}
	}
	script := read(t, "scripts/agent-enable-root.sh")
	requireAll(t, "agent-enable-root.sh", script, "chown -R root:root", "root.conf", "daemon-reload", "--off")
	def := read(t, "nfpm-agent.yaml")
	requireAll(t, "nfpm-agent.yaml", def, "dst: /usr/share/trstctl-agent/root.conf", "dst: /usr/lib/trstctl-agent/enable-root")
	build := read(t, "../../scripts/release/os-packages.sh")
	requireAll(t, "os-packages.sh", build, "trstctl-agent-root.conf", "agent-enable-root.sh")
	unit := read(t, "systemd/trstctl-agent.service")
	requireAll(t, "trstctl-agent.service", unit, "User=trstctl-agent", "CapabilityBoundingSet=\n")
}

// Two scripts run as root over folders that an account without rights owns. That account can put a
// link in a file's place at any moment, so an owner is changed on the link itself, and what
// PostgreSQL reads is put in its place as postgres.
func TestRootFollowsNoLinkOfAnAccountWithoutRights(t *testing.T) {
	for _, line := range strings.Split(read(t, "scripts/agent-allow-service.sh"), "\n") {
		if strings.Contains(line, "chown ") && !strings.Contains(line, "chown -h ") && !strings.Contains(line, `"$new"`) {
			t.Errorf("agent-allow-service.sh follows a link: %s", strings.TrimSpace(line))
		}
	}
	requireAll(t, "agent-publish-postgresql.sh", read(t, "scripts/agent-publish-postgresql.sh"),
		`setpriv --reuid=postgres --regid=postgres --clear-groups mv -f`)
}

func TestPackagesNeverOverwriteConfigOrDeleteState(t *testing.T) {
	for _, def := range []string{"nfpm-agent.yaml", "nfpm-server.yaml"} {
		body := read(t, def)
		requireAll(t, def, body, "type: config|noreplace", "mode: 0640", "version_schema: none",
			"preinstall:", "postinstall:", "preremove:", "postremove:")
		if regexp.MustCompile(`dst: /var/lib/`).MatchString(body) {
			t.Errorf("%s ships a state directory; the package must not own state", def)
		}
	}
	server := read(t, "nfpm-server.yaml")
	requireAll(t, "nfpm-server.yaml", server, "dst: /usr/bin/trstctl\n", "dst: /usr/bin/trstctl-signer\n", "dst: /usr/bin/trstctl-cli\n")
	for _, script := range []string{"scripts/preinstall.sh", "scripts/postinstall.sh", "scripts/preremove.sh", "scripts/postremove.sh",
		"../macos/scripts/preinstall", "../macos/scripts/postinstall"} {
		// What a script prints may name the commands that the administrator runs.
		body := regexp.MustCompile(`(?m)^\s*echo .*$`).ReplaceAllString(read(t, script), "")
		for _, bad := range []string{"rm -rf", "rm -r ", "userdel", "deluser", "dropdb", "rmdir \"$state\""} {
			if strings.Contains(body, bad) {
				t.Errorf("%s must not contain %q: removal and purge never delete state or the account", script, bad)
			}
		}
	}
	post := read(t, "scripts/postinstall.sh")
	requireAll(t, "postinstall.sh", post, "try-restart", "systemctl enable")
	if strings.Count(post, "try-restart") != 1 {
		t.Error("an upgrade must restart the service exactly once")
	}
	if !strings.Contains(post, `[ "$kind" = agent ]`) {
		t.Error("a fresh install must leave the control plane for the operator to start")
	}
}

func TestReleaseWorkflowPublishesPackagesWithChecksumsAndProvenance(t *testing.T) {
	release := read(t, "../../.github/workflows/release.yml")
	for _, job := range []string{"os-packages", "os-packages-provenance", "agent-macos-pkg", "agent-macos-pkg-provenance"} {
		if !strings.Contains(release, "\n  "+job+":\n") {
			t.Errorf("release.yml has no %s job", job)
		}
		if !strings.Contains(release, "\n      - "+job+"\n") {
			t.Errorf("publish-release does not wait for %s", job)
		}
	}
	requireAll(t, "release.yml", release,
		"scripts/release/install-nfpm.sh",
		"scripts/release/os-packages.sh",
		"scripts/ci/linux-package-lifecycle.sh",
		"scripts/release/macos-pkg.sh",
		`sha256sum -c "trstctl-packages_${version}_SHA256SUMS"`,
		"provenance-name: trstctl-os-packages.intoto.jsonl",
		"provenance-name: trstctl-agent-macos.intoto.jsonl",
		"trstctl-os-packages.intoto.jsonl \\",
		"trstctl-agent-macos.intoto.jsonl \\",
	)
	// No signing material may reach the macOS package job: signing is the owner's
	// separate step with their Apple Developer ID.
	macos := release[strings.Index(release, "\n  agent-macos-pkg:\n"):strings.Index(release, "\n  agent-macos-pkg-provenance:\n")]
	if strings.Contains(macos, "PKG_SIGN_IDENTITY") || strings.Contains(macos, "secrets.") {
		t.Error("the macOS package job must not carry signing credentials")
	}
	ci := read(t, "../../.github/workflows/ci.yml")
	requireAll(t, "ci.yml", ci,
		"scripts/release/install-nfpm.sh",
		"scripts/ci/linux-package-lifecycle.sh",
		"scripts/ci/macos-pkg-lifecycle_selftest.sh",
		"platform: linux_arm64",
	)
}

func TestMacOSPackageSignsOnlyWhenGivenIdentities(t *testing.T) {
	build := read(t, "../../scripts/release/macos-pkg.sh")
	requireAll(t, "macos-pkg.sh", build,
		`PKG_SIGN_IDENTITY`, `PKG_BINARY_SIGN_IDENTITY`, "UNSIGNED", `"package_signed"`,
		"--identifier io.trstctl.agent", "--install-location /",
	)
	plist := read(t, "../macos/io.trstctl.agent.plist")
	requireAll(t, "io.trstctl.agent.plist", plist, "<string>io.trstctl.agent</string>", "<key>KeepAlive</key>", "<key>RunAtLoad</key>")
}

// The usual way has no root: one command per service, shipped with the agent, that
// its removal undoes.
func TestAllowServiceIsShippedAndUndoneByRemoval(t *testing.T) {
	def := read(t, "nfpm-agent.yaml")
	requireAll(t, "nfpm-agent.yaml", def, "dst: /usr/lib/trstctl-agent/allow-service",
		"dst: /usr/lib/trstctl-agent/service-action", "dst: /usr/lib/trstctl-agent/publish-postgresql",
		"dst: /usr/lib/trstctl-agent/check-postgresql")
	// The check that allow-service writes looks at the configuration; it is not a stand-in.
	requireAll(t, "agent-allow-service.sh", read(t, "scripts/agent-allow-service.sh"), "check=/usr/lib/trstctl-agent/check-postgresql", `echo "StandardError=journal"`)
	requireAll(t, "agent-publish-postgresql.sh", read(t, "scripts/agent-publish-postgresql.sh"), "/usr/lib/trstctl-agent/check-postgresql")
	script := read(t, "scripts/agent-allow-service.sh")
	requireAll(t, "agent-allow-service.sh", script, "apache|dovecot|haproxy|nginx|postfix|postgresql", "--off",
		"polkit.addRule", "NOPASSWD: /usr/bin/systemctl start", "visudo")
	requireAll(t, "scripts/preremove.sh", read(t, "scripts/preremove.sh"), "allow-service \"$name\" --off",
		"rm -f /etc/systemd/system/trstctl-agent.service.d/root.conf")
}

// The state folder of the control plane belongs to its account, which can put a
// link in the place of any file there. Root reads and writes there with that
// account's rights only.
func TestServerServiceReadsTheAccountsFilesAsTheAccount(t *testing.T) {
	script := read(t, "scripts/server-service.sh")
	requireAll(t, "server-service.sh", script, `as_account cat "$state/data/packaged-settings.env" >"$restored"`,
		`as_account sh -c 'umask 077; cat >"$1"' sh "$state/data/packaged-settings.env" <"$settings"`)
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "install -o") && strings.Contains(line, `"$state/`) {
			t.Errorf("server-service.sh follows a link in the state folder as root: %s", strings.TrimSpace(line))
		}
	}
}

// The guard is the only part of the agent package with the rights to replace
// the program, so what ships, what it may write and how it goes away are held.
func TestUpgradeGuardIsShippedConsentedAndRemoved(t *testing.T) {
	def := read(t, "nfpm-agent.yaml")
	requireAll(t, "nfpm-agent.yaml", def, "dst: /usr/lib/trstctl-agent/upgrade-guard",
		"dst: /usr/lib/systemd/system/trstctl-agent-upgrade.service", "dst: /usr/lib/systemd/system/trstctl-agent-upgrade.path")
	unit := read(t, "systemd/trstctl-agent-upgrade.service")
	requireAll(t, "trstctl-agent-upgrade.service", unit, "ProtectSystem=strict",
		"ReadWritePaths=/usr/bin /var/lib/trstctl-agent-upgrade\n", "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER\n",
		"ConditionPathExists=|/var/lib/trstctl-agent-upgrade/state/journal.json")
	requireAll(t, "trstctl-agent.service", read(t, "systemd/trstctl-agent.service"),
		"ReadWritePaths=-/var/lib/trstctl-agent-upgrade/inbox\n")
	requireAll(t, "postinstall.sh", read(t, "scripts/postinstall.sh"), "TRSTCTL_AGENT_UPGRADES", "upgrade-setup --allow", "^allow=yes")
	requireAll(t, "preremove.sh", read(t, "scripts/preremove.sh"), "trstctl-agent-upgrade.path", "find /var/lib/trstctl-agent-upgrade -type f -delete")
	// The state folder may refuse to run programs, so the script tries the copy
	// beside the agent first.
	for name, copyPath := range map[string]string{"scripts/agent-upgrade-guard.sh": "/usr/bin/.trstctl-agent-guard",
		"../macos/trstctl-agent-upgrade-guard": "/usr/local/bin/.trstctl-agent-guard"} {
		requireAll(t, name, read(t, name), "for copy in "+copyPath+` "$state/guard"; do`)
	}
	requireAll(t, "os-packages.sh", read(t, "../../scripts/release/os-packages.sh"),
		"trstctl-agent-upgrade.service", "agent-upgrade-guard", "officialPublisherKeysB64")
	requireAll(t, "macos-pkg.sh", read(t, "../../scripts/release/macos-pkg.sh"),
		"io.trstctl.agent.upgrade.plist", "trstctl-agent-upgrade-guard", "officialPublisherKeysB64")
	requireAll(t, "agent-upgrade-bundle.sh", read(t, "../../scripts/release/agent-upgrade-bundle.sh"),
		"no official agent release key", "git grep -qF", "upgrade-keys")
	requireAll(t, "release.yml", read(t, "../../.github/workflows/release.yml"), "TRSTCTL_REQUIRE_AGENT_KEY=1")
}

// For a service that runs without CAP_SYS_ADMIN, systemd sets NoNewPrivileges by itself when one
// of these is on (systemd.exec(5)), and sudo then refuses to run. The drop-in for a host without
// polkit has to lift each one that the unit sets.
func TestTheSudoDropInLiftsEveryLimitThatStopsSudo(t *testing.T) {
	unit := read(t, "systemd/trstctl-agent.service")
	_, dropin, _ := strings.Cut(read(t, "scripts/agent-allow-service.sh"), "cat >\"$sudo_dropin\" <<'DROPIN'\n")
	dropin, _, found := strings.Cut(dropin, "\nDROPIN\n")
	if !found {
		t.Fatal("the drop-in for sudo is not in the script")
	}
	dropin += "\n"
	for _, limit := range []string{"NoNewPrivileges", "SystemCallFilter", "SystemCallArchitectures", "SystemCallLog", "RestrictAddressFamilies", "RestrictNamespaces",
		"RestrictFileSystems", "PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectClock", "ProtectHostname",
		"MemoryDenyWriteExecute", "RestrictRealtime", "RestrictSUIDSGID", "DynamicUser", "LockPersonality"} {
		if strings.Contains(unit, "\n"+limit+"=") && !strings.Contains(dropin, "\n"+limit+"=no\n") && !strings.Contains(dropin, "\n"+limit+"=\n") {
			t.Errorf("%s stays on, so sudo cannot start the check and the reload", limit)
		}
	}
}
