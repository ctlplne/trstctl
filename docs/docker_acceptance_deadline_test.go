// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// TestDockerBackedAcceptanceHarnessesHaveCommandDeadlines prevents a wedged
// local engine from consuming an entire package timeout and hiding later test
// results. Server acceptance harnesses share one bounded command helper.
func TestDockerBackedAcceptanceHarnessesHaveCommandDeadlines(t *testing.T) {
	root := filepath.Clean("..")
	for _, rel := range repotree.Trees(t,
		"ee/kms/pkcs11/softhsm_container_test.go",
		"internal/kms/tpm/swtpm_container_test.go",
		"internal/server/docker_fixture_command_test.go",
	) {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- test reads a fixed repository path (CWE-22)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(data)
		if !strings.Contains(text, "exec.CommandContext(") || !strings.Contains(text, "context.WithTimeout(") {
			t.Errorf("%s must bound Docker commands with a context deadline", rel)
		}
		if strings.Contains(text, `exec.Command("docker"`) {
			t.Errorf("%s still contains an unbounded direct Docker command", rel)
		}
	}
	for rel, helper := range map[string]string{
		"internal/server/pam_served_test.go":                 "dockerFixtureTimedOutput(t, timeout, args...)",
		"internal/server/mcp_authorization_keycloak_test.go": "dockerFixtureTimedOutput(t, 30*time.Second, args...)",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- test reads a fixed repository path (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, helper) || !strings.Contains(text, "dockerFixtureCleanup(") {
			t.Errorf("%s must use the bounded Docker helper for startup and cleanup", rel)
		}
		if strings.Contains(text, `exec.Command("docker"`) || strings.Contains(text, "exec.Command(docker,") {
			t.Errorf("%s bypasses the bounded Docker helper", rel)
		}
	}
}
