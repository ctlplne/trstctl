// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

const c0391FileToken = "file-token-value" // #nosec G101 -- fixed test value, not a credential (CWE-798)
const c0391ArgToken = "arg-token-value"   // #nosec G101 -- fixed test value, not a credential (CWE-798)

// TestC0391TokenFileAvoidsProcessArguments: --token-file supplies the bearer without the
// token appearing in arguments, and --token now warns on stderr and is refused for
// long-running commands.
func TestC0391TokenFileAvoidsProcessArguments(t *testing.T) {
	var cap capture
	srv := mockServer(t, 200, `{"certificates":[]}`, &cap)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client()}
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(c0391FileToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(t, []string{"--token-file", path, "certificates", "list"}, env, "")
	if code != 0 || stderr != "" {
		t.Fatalf("token-file run code=%d stderr=%q", code, stderr)
	}
	if got := cap.Header.Get("Authorization"); got != "Bearer "+c0391FileToken {
		t.Fatalf("Authorization = %q, want the trimmed file token", got)
	}

	code, _, stderr = run(t, []string{"--token", c0391ArgToken, "certificates", "list"}, env, "")
	if code != 0 || !strings.Contains(stderr, "--token puts the API token in process arguments") {
		t.Fatalf("--token gave code=%d stderr=%q, want a warning", code, stderr)
	}
	for _, args := range [][]string{{"mcp", "serve"}, {"access", "sessions", "watch"}} {
		code, _, stderr = run(t, append([]string{"--token", c0391ArgToken}, args...), env, "")
		if code != 2 || !strings.Contains(stderr, "TRSTCTL_TOKEN") {
			t.Fatalf("%v with --token code=%d stderr=%q, want refusal", args, code, stderr)
		}
	}
}
