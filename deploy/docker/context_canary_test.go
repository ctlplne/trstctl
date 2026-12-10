// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDockerContextCanarySearchesHiddenBinaryFilesAndFailsOnReadErrors(t *testing.T) {
	const marker = "-probe[17].*"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	check := func(directory, expectedError string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "bash", "../../scripts/ci/docker-context-canary.sh", directory, marker) // #nosec G204 -- fixed script and marker, test-owned path passed in its own argument (CWE-78).
		out, err := cmd.CombinedOutput()
		if expectedError == "" {
			if err != nil {
				t.Fatalf("clean export rejected: %v: %s", err, out)
			}
		} else if err == nil || !strings.Contains(string(out), expectedError) {
			t.Fatalf("expected %q, got %v: %s", expectedError, err, out)
		}
	}

	dir := t.TempDir()
	hidden := filepath.Join(dir, ".private")
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(hidden, ".ignored.bin")
	if err := os.WriteFile(file, []byte("\x00-probe1 lookalike\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(dir, "")
	if err := os.WriteFile(file, []byte("\x00"+marker+"\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(dir, "planted secret canary entered a Docker stage")
	check(filepath.Join(dir, "missing"), "could not search the exported context")
}
