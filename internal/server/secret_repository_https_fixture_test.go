// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"net/http/cgi" // #nosec G504 -- test-only local Git smart-HTTPS fixture (CWE-284)
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// serveTestGitHTTPS exposes a test-owned repository through Git's real smart
// HTTP backend. The served clone path therefore exercises HTTPS pinning and
// the hook's exact private-network grant, not a local-file shortcut.
func serveTestGitHTTPS(t *testing.T, source string) string {
	t.Helper()
	cloneURL, _ := serveTestGitHTTPSRepository(t, source)
	return cloneURL
}

// localFixtureGit runs the test's Git commands in its private working tree.
func localFixtureGit(t *testing.T, dir string) func(*exec.Cmd) string {
	t.Helper()
	return func(cmd *exec.Cmd) string {
		t.Helper()
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", cmd, err, out)
		}
		return strings.TrimSpace(string(out))
	}
}

// The returned function refreshes the hosted repository after the test writes
// new commits or deletes branches in its source.
func serveTestGitHTTPSRepository(t *testing.T, source string) (string, func()) {
	t.Helper()
	execPath, err := exec.Command("git", "--exec-path").Output() // #nosec G204 -- fixed local Git tool (CWE-78)
	if err != nil {
		t.Skipf("git is unavailable: %v", err)
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skipf("git-http-backend is unavailable: %v", err)
	}
	hosted := t.TempDir()
	cmd := exec.Command("git", "clone", "-q", "--bare", source, filepath.Join(hosted, "payments.git")) // #nosec G204 -- source and target are test-owned repositories (CWE-78)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare smart-HTTPS repository: %v %s", err, out)
	}
	server := httptest.NewTLSServer(&cgi.Handler{Path: backend, Env: []string{
		"GIT_PROJECT_ROOT=" + hosted, "GIT_HTTP_EXPORT_ALL=1",
	}})
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", ca)
	return server.URL + "/payments.git", func() {
		t.Helper()
		// The bare clone already has the test source as origin. Mirror exactly
		// its refs, including deletions, before delivering the provider hook.
		fetch := exec.CommandContext(t.Context(), "git", "fetch", "--quiet", "--prune", "origin", "+refs/*:refs/*")
		fetch.Dir = filepath.Join(hosted, "payments.git")
		if out, err := fetch.CombinedOutput(); err != nil {
			t.Fatalf("refresh hosted test repository: %v %s", err, out)
		}
	}
}
