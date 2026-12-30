// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual Dockerfile RUN in a disposable source layout, without
// building images or fetching dependencies.
func editionStep(t *testing.T, df, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(strings.ReplaceAll(df, "\\\n", " "), "\n") {
		if strings.HasPrefix(line, "RUN "+prefix) {
			return strings.TrimPrefix(line, "RUN ")
		}
	}
	t.Fatalf("missing edition check %q", prefix)
	return ""
}

func editionFile(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDockerImageEdition(t *testing.T) {
	df := readArtifact(t, "Dockerfile")
	mustContainAll(t, "console edition handoff", df,
		"ENV TRSTCTL_CONSOLE_REPORT=/tmp/console-build.json\nRUN npm --prefix web run build",
		`RUN node -p 'require("/tmp/console-build.json").edition' > /tmp/console-edition`,
		"COPY --from=web-build /tmp/console-edition ./console-edition",
		"ARG EDITION=auto", "GOENV=/tmp/trstctl-build.env",
		"FROM build AS demo-build\nRUN test \"$(cat console-edition)\" = official ||")
	step := editionStep(t, df, "set -eu; edition=")
	if strings.Index(df, "RUN set -eu; edition=") > strings.Index(df, "RUN go build ") {
		t.Fatal("Go compiled a program before checking the console edition")
	}
	const core = "-mod=readonly -tags=trstctl_core"
	const combined = "-mod=readonly"
	for _, tc := range []struct {
		name, source, report, wanted, flags string
	}{
		{"absent", "core", "core", "auto", core},
		{"combined", "official", "official", "auto", combined},
		{"require_core", "core", "core", "core", core},
		{"require_combined", "official", "official", "official", combined},
		{"paid_console", "core", "official", "auto", ""},
		{"missing_console", "official", "core", "auto", ""},
		{"partial_source", "partial", "core", "auto", ""},
		{"unknown_report", "core", "typo", "auto", ""},
		{"unknown_request", "core", "core", "typo", ""},
		{"wrong_distribution", "official", "official", "core", ""},
		{"missing_distribution", "core", "core", "official", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			editionFile(t, dir, "console-edition", tc.report+"\n")
			if tc.source != "core" {
				editionFile(t, dir, "ee/LICENSE", "commercial")
			}
			if tc.source == "official" {
				editionFile(t, dir, "ee/web/src/index.ts", "export {}")
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", step) // #nosec G204 -- repository Dockerfile, no external input
			cmd.Dir = dir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"), "EDITION=" + tc.wanted,
				"GOENV=" + filepath.Join(dir, "build.env"), "GOTOOLCHAIN=local", "GOPROXY=off",
			}
			output, err := cmd.CombinedOutput()
			if tc.flags == "" {
				if err == nil {
					t.Fatal("accepted inconsistent or unknown edition")
				}
				return
			}
			if err != nil {
				t.Fatalf("edition selection: %v: %s", err, output)
			}
			if got := readArtifact(t, filepath.Join(dir, "build.env")); got != "GOFLAGS="+tc.flags+"\n" {
				t.Errorf("Go environment = %q, want only GOFLAGS=%s", got, tc.flags)
			}
		})
	}
}

func TestDockerPKCS11AgentEdition(t *testing.T) {
	df := readArtifact(t, "Dockerfile.agent-pkcs11")
	mustContainAll(t, "PKCS#11 agent", df, "ARG EDITION_TAGS=trstctl_agent_hsm", `-tags="${EDITION_TAGS}"`)
	step := editionStep(t, df, `case "$EDITION_TAGS"`)
	for _, tags := range []string{"trstctl_core", "trstctl_agent_hsm", "", "typo", "trstctl_core,trstctl_agent_hsm"} {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", step) // #nosec G204 -- fixed build step with a test-only tag
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"EDITION_TAGS=" + tags}
		ok := cmd.Run() == nil
		if ok != (tags == "trstctl_core" || tags == "trstctl_agent_hsm") {
			t.Errorf("EDITION_TAGS=%q accepted=%t", tags, ok)
		}
	}
}

// Feed the real audit a synthetic filtered tree. Only the Docker export is
// replaced. The canary, evidence lookup and archive budget run unmodified.
func TestDockerContextEditionEvidence(t *testing.T) {
	const export = `
docker() {
  [[ "$1" == build && "$5" == context-audit && "$6" == --output && "$8" == "$root" ]] || return 90
  mkdir -p "$scratch/export"
  cp -R "$root/filtered" "$scratch/export/context"
}
source ./scripts/ci/docker-context-audit.sh
`
	const (
		core    = "internal/core_test.go"
		paid    = "ee/paid_test.go"
		license = "ee/LICENSE"
		entry   = "ee/web/src/index.ts"
	)
	free := []string{core}
	mixed := []string{core, paid, license, entry}
	partial := []string{core, paid, license}
	for _, tc := range []struct {
		name             string
		source, filtered []string
		wantError        string
	}{
		{"core", free, free, ""},
		{"official", mixed, mixed, ""},
		{"missing_core_test", free, nil, core},
		{"missing_paid_test", mixed, []string{core, license, entry}, paid},
		{"filtered_out_ee", mixed, free, "incomplete ee/"},
		{"filtered_out_license", mixed, []string{core, paid, entry}, "incomplete ee/"},
		{"missing_entrypoint", partial, partial, "incomplete ee/"},
		{"unexpected_ee", free, mixed, "unexpected ee/"},
		{"invalid_ee_path", free, free, "ee/../bad_test.go"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"audit", "size", "canary"} {
				path := "scripts/ci/docker-context-" + name + ".sh"
				editionFile(t, root, path, repoFile(t, path))
			}
			editionFile(t, root, "deploy/docker/Dockerfile", "")
			evidence := `["internal/core_test.go","ee/paid_test.go"]`
			if tc.name == "invalid_ee_path" {
				evidence = `["ee/../bad_test.go"]`
			}
			editionFile(t, root, "internal/featureparity/feature-map-backlog.json", evidence)
			for _, path := range tc.source {
				editionFile(t, root, path, "")
			}
			editionFile(t, root, "filtered/LICENSE", "")
			for _, path := range tc.filtered {
				editionFile(t, root, "filtered/"+path, "")
			}

			cmd := exec.CommandContext(t.Context(), "bash", "-c", export)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + root}
			output, err := cmd.CombinedOutput()
			if tc.wantError == "" {
				if err != nil || !strings.Contains(string(output), "docker-context-audit: PASS") {
					t.Fatalf("valid context rejected: %v: %s", err, output)
				}
			} else if err == nil || !strings.Contains(string(output), tc.wantError) {
				t.Fatalf("expected %q, got %v: %s", tc.wantError, err, output)
			}
		})
	}
}
