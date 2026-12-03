// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package mtls

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C0539: Save replaces a looser or linked key file instead of writing through
// it, and LoadAgentIdentity refuses a key other accounts can read or a link.
func TestC0539IdentityKeyFileCustody(t *testing.T) {
	id, err := GenerateAgentKey("agent-c0539")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath, certPath := filepath.Join(dir, "agent.key"), filepath.Join(dir, "agent.crt")

	// An existing 0644 file is replaced by a 0600 one.
	if err := os.WriteFile(keyPath, []byte("old"), 0o644); err != nil { // #nosec G306 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := id.Save(keyPath, certPath); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key after Save over a 0644 file: %v %v", fi, err)
	}

	// A symlink at the key path is replaced, and its target is untouched.
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("victim"), 0o644); err != nil { // #nosec G306 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := id.Save(keyPath, certPath); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "victim" { // #nosec G304 -- the test's own temp directory (CWE-22)
		t.Fatalf("Save wrote through a symlink: %q", b)
	}
	if fi, err := os.Lstat(keyPath); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("key path is not a regular file after Save: %v %v", fi, err)
	}
	// The certificate file is empty here, so a load fails, but not on custody.
	if _, err := LoadAgentIdentity("agent-c0539", keyPath, certPath); err != nil && strings.Contains(err.Error(), "other accounts") {
		t.Fatalf("a private key was refused: %v", err)
	}

	// A key other accounts can read, or a link, is refused on load.
	if err := os.Chmod(keyPath, 0o644); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if _, err := LoadAgentIdentity("agent-c0539", keyPath, certPath); err == nil || !strings.Contains(err.Error(), "other accounts") {
		t.Errorf("a world-readable identity key: %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(keyPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentIdentity("agent-c0539", link, certPath); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a symlinked identity key: %v", err)
	}
}
