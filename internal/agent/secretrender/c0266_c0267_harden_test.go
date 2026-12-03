// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package secretrender

import (
	"os"
	"path/filepath"
	"testing"
)

// C0266: the reload pid file is opened without following a symlink and must not
// be writable by group or others.
func TestC0266PIDFileMustBeTrusted(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.pid")
	if err := os.WriteFile(good, []byte("4242\n"), 0o644); err != nil { // #nosec G306 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if raw, err := readPIDFile(good); err != nil || string(raw) != "4242\n" {
		t.Fatalf("good pid file: %q %v", raw, err)
	}
	loose := filepath.Join(dir, "loose.pid")
	if err := os.WriteFile(loose, []byte("4242"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o666); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if _, err := readPIDFile(loose); err == nil {
		t.Error("a world-writable pid file was read")
	}
	link := filepath.Join(dir, "link.pid")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPIDFile(link); err == nil {
		t.Error("a symlinked pid file was followed")
	}
	if _, err := readPIDFile(dir); err == nil {
		t.Error("a directory was read as a pid file")
	}
}

// C0267: a root renderer refuses a destination below an ancestor directory that
// another user owns or can change, and accepts one below trusted directories.
func TestC0267RootRendererChecksAncestors(t *testing.T) {
	defer func(a func() bool, b func(uint32) bool) { rootAgent, trustedOwner = a, b }(rootAgent, trustedOwner)
	rootAgent = func() bool { return true }
	self := uint32(os.Geteuid()) // #nosec G115 -- a uid fits uint32 (CWE-190)
	trustedOwner = func(uid uint32) bool { return uid == 0 || uid == self }

	base := t.TempDir()
	mid := filepath.Join(base, "app")
	dir := filepath.Join(mid, "secrets")
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "db.env")
	if err := os.Chmod(mid, 0o755); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := writeAtomic(dest, []byte("x"), 0o600, nil); err != nil {
		t.Fatalf("trusted ancestors refused: %v", err)
	}
	if err := os.Chmod(mid, 0o777); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := writeAtomic(dest, []byte("y"), 0o600, nil); err == nil {
		t.Error("a world-writable ancestor was accepted")
	}
	if err := os.Chmod(mid, 0o755); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	trustedOwner = func(uint32) bool { return false }
	if err := writeAtomic(dest, []byte("z"), 0o600, nil); err == nil {
		t.Error("an ancestor owned by an untrusted user was accepted")
	}
	// A non-root renderer is not a privilege boundary: nothing is checked.
	rootAgent = func() bool { return false }
	if err := writeAtomic(dest, []byte("w"), 0o600, nil); err != nil {
		t.Errorf("a non-root renderer was refused: %v", err)
	}
}
