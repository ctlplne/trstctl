// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceBuildExplainsMissingGoBeforeCompiling(t *testing.T) {
	repo := openLintRoot(t, t.TempDir())
	for _, name := range []string{"Makefile", "go.mod"} {
		if err := repo.WriteFile(name, []byte(read(t, "../"+name)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("make", "build", "GO=trstctl-test-missing-go")
	cmd.Dir = repo.Name()
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "https://go.dev/dl/") ||
		!strings.Contains(string(out), "docs/install.md") || strings.Contains(string(out), ">> build") {
		t.Fatalf("missing Go should give a recovery step before building: %v\n%s", err, out)
	}
	if _, err := repo.Stat("bin"); !os.IsNotExist(err) {
		t.Fatalf("unexpected build output directory, stat error = %v", err)
	}
}

func TestComposePrerequisitesExplainTheFailedStep(t *testing.T) {
	for _, tc := range []struct{ fault, want, calls string }{
		{"missing", "https://docs.docker.com/get-docker/", ""},
		{"plugin", "https://docs.docker.com/compose/install/", "compose version\n"},
		{"engine", "docker context", "compose version\ninfo\n"},
		{"healthy", "", "compose version\ninfo\n"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			if tc.fault != "missing" {
				writeExecutable(t, filepath.Join(dir, "docker"), `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALLS"
case "$1:$2:$DOCKER_FAULT" in
    compose:version:plugin|info::engine) exit 1 ;;
    compose:version:*|info::*) exit 0 ;;
    *) exit 2 ;;
esac
`)
			}
			cmd := exec.Command("/bin/sh", "../scripts/check-compose.sh")
			cmd.Env = withEnvOverrides(os.Environ(), "PATH="+dir, "DOCKER_CALLS="+log, "DOCKER_FAULT="+tc.fault)
			out, err := cmd.CombinedOutput()
			if (err == nil) != (tc.fault == "healthy") || !strings.Contains(string(out), tc.want) {
				t.Fatalf("unexpected preflight result: %v\n%s", err, out)
			}
			calls, err := openLintRoot(t, dir).ReadFile("calls")
			if err != nil && (tc.fault != "missing" || !os.IsNotExist(err)) {
				t.Fatal(err)
			}
			if string(calls) != tc.calls {
				t.Fatalf("Docker calls = %q, want %q", calls, tc.calls)
			}
		})
	}
}

func TestMakeComposeChecksDockerBeforeStartingTheContextAudit(t *testing.T) {
	cmd := exec.Command("make", "-n", "compose-up")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	const order = "sh scripts/check-compose.sh\n./scripts/ci/docker-context-audit.sh\ndocker compose"
	if err != nil || !strings.Contains(string(out), order) {
		t.Fatalf("expected prerequisite check, context audit and startup in order: %v\n%s", err, out)
	}
}
