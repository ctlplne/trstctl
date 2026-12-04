// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestC0201GenKeyNeverWritesIntoAnExistingFile: the private key is created
// new with owner-only access; an existing file or a link at the path is
// refused and left untouched.
func TestC0201GenKeyNeverWritesIntoAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	fresh := filepath.Join(dir, "fresh.key")
	if err := writeNewPrivateKeyFile(fresh, []byte("key")); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(fresh); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("new key file mode = %v, err %v; want 0600", info.Mode().Perm(), err)
	}
	existing := filepath.Join(dir, "wide.key")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil { // #nosec G306 -- the wide mode is the fixture (CWE-276)
		t.Fatal(err)
	}
	if err := writeNewPrivateKeyFile(existing, []byte("key")); err == nil {
		t.Fatal("a signing key was written into an existing world-readable file")
	}
	if got, _ := os.ReadFile(existing); string(got) != "old" { // #nosec G304 -- test temp file (CWE-22)
		t.Fatalf("the existing file was changed: %q", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	target := filepath.Join(dir, "elsewhere.key")
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeNewPrivateKeyFile(link, []byte("key")); err == nil {
		t.Fatal("a signing key was written through a link")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("the link's target was created: %v", err)
	}
}
