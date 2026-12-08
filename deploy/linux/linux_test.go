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
			"Restart=on-failure", "WantedBy=multi-user.target",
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
	if strings.Contains(server, "trstctl-signer") && strings.Contains(server, "ExecStart=/usr/bin/trstctl-signer") {
		t.Error("the signer is the control plane's supervised child, not a second unit, in the packaged single-node shape")
	}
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
		body := read(t, script)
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
		t.Error("only the agent may be started by a fresh install; the control plane needs its first-boot signer trust step")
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
