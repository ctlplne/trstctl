// SPDX-License-Identifier: BUSL-1.1

package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestN0076SignerScriptRefusesNonHTTPSURL: the remote Authenticode signer script must
// refuse a plaintext endpoint before it sends the artifact or the OIDC token anywhere.
func TestN0076SignerScriptRefusesNonHTTPSURL(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}
	artifact := filepath.Join(t.TempDir(), "agent.exe")
	if err := os.WriteFile(artifact, []byte("MZ-built-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join("..", "scripts", "ci", "sign-windows-artifact-oidc.sh"), artifact) // #nosec G204 -- fixed repo script and a temp artifact (CWE-78)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"WINDOWS_CODESIGN_URL=http://signer.example.invalid/sign",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://token.example.invalid/?x=1",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=unused",
	}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must be an https:// URL") {
		t.Fatalf("plaintext signer URL not refused: err=%v out=%s", err, out)
	}
}
