// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// HA-05: the documented approval-token command is the token format the
// signer verifies. Run the example from the configuration guide and compare
// its token with the signer's own authorizer for an ordinary signature and a
// gated destruction (negative purpose); a message that does not match its
// digest is refused.
func TestSignerApprovalTokenExampleMatchesTheSigner(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	guide := read(t, "configuration.md")
	start := strings.Index(guide, "### The approval-token command")
	if start < 0 {
		t.Fatal("the configuration guide has no approval-token section")
	}
	section := guide[start:]
	open := strings.Index(section, "```python\n")
	if open < 0 {
		t.Fatal("the approval-token section has no Python example")
	}
	body := section[open+len("```python\n"):]
	script := body[:strings.Index(body, "\n```")+1]
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "approve.py")
	secretPath := filepath.Join(dir, "sign-auth.bin")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	authorizer, err := crypto.NewSignAuthorizer(key)
	if err != nil {
		t.Fatal(err)
	}
	defer authorizer.Destroy()
	run := func(intent map[string]any) ([]byte, error) {
		raw, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(python, "-I", scriptPath) // #nosec G204 -- the test's own interpreter and temp script (CWE-78)
		cmd.Env = append(os.Environ(), "TRSTCTL_APPROVER_SECRET_FILE="+secretPath)
		cmd.Stdin = bytes.NewReader(raw)
		return cmd.Output()
	}
	message := []byte("to-be-signed certificate body")
	digest, err := crypto.Digest(crypto.SHA256, message)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []int32{3, -12} {
		intent := crypto.SignIntent{KeyHandle: "ca/issuing/1", Purpose: purpose, Hash: crypto.SHA256, Digest: digest}
		want, err := authorizer.Authorize(intent)
		if err != nil {
			t.Fatal(err)
		}
		out, err := run(map[string]any{
			"key_handle": intent.KeyHandle, "purpose": purpose, "hash": string(intent.Hash), "padding": "",
			"digest_b64": base64.StdEncoding.EncodeToString(digest), "message_b64": base64.StdEncoding.EncodeToString(message),
		})
		if err != nil {
			t.Fatalf("purpose %d: the example failed: %v", purpose, err)
		}
		got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
		if err != nil || !authorizer.Verify(intent, got) || !bytes.Equal(got, want) {
			t.Fatalf("purpose %d: the example's token does not verify at the signer", purpose)
		}
	}
	if _, err := run(map[string]any{
		"key_handle": "ca/issuing/1", "purpose": 3, "hash": "SHA-256", "padding": "",
		"digest_b64": base64.StdEncoding.EncodeToString(digest), "message_b64": base64.StdEncoding.EncodeToString([]byte("other content")),
	}); err == nil {
		t.Fatal("the example approved a message that does not match its digest")
	}
}
