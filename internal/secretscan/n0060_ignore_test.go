// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// N0060: a scanned repository's .gitleaksignore is not read; Gitleaks is told to
// look for one in an empty directory outside the target.
func TestN0060RepositoryGitleaksIgnoreIsNotHonored(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, ".gitleaksignore"), []byte("anything\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	argsPath := filepath.Join(t.TempDir(), "args.txt")
	fake := fakeGitleaksCommand(t, argsPath, filepath.Join(t.TempDir(), "c.toml"), `[]`)
	if _, err := (&GitleaksRunner{Binary: fake, AllowedRoots: []string{repo}}).ScanWithOptions(context.Background(), repo, ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(readText(t, argsPath), "\n")
	got := ""
	for i, l := range lines {
		if l == "--gitleaks-ignore-path" && i+1 < len(lines) {
			got = lines[i+1]
		}
	}
	if got == "" || strings.HasPrefix(got, repo) || got == "." {
		t.Fatalf("--gitleaks-ignore-path = %q, want a directory outside the target", got)
	}
}
