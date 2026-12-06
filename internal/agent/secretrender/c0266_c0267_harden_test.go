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

// C0267: the write and the delete act inside the directory that was opened.
// A directory moved away and replaced after it was opened does not receive the
// file, a symlink left at the destination's name is replaced rather than
// followed, and a delete removes the link, not what it points to.
func TestC0267WritesStayInTheOpenedDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "secrets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "db.env")
	root, err := openDestinationDir(dest)
	if err != nil || root == nil {
		t.Fatalf("openDestinationDir: %v %v", root, err)
	}
	defer func() { _ = root.Close() }()

	// The directory is swapped after the open, before the write.
	moved := filepath.Join(base, "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicIn(root, dest, []byte("secret"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("the write followed the name into the replacement directory: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(moved, "db.env")); err != nil || string(raw) != "secret" { // #nosec G304 -- the test's own temporary directory (CWE-22)
		t.Fatalf("the opened directory holds %q %v", raw, err)
	}
	if left, err := os.ReadDir(moved); err != nil || len(left) != 1 {
		t.Fatalf("temporary files left behind: %v %v", left, err)
	}

	// A symlink at the destination's name is replaced, and its target is not written.
	outside := filepath.Join(base, "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked.env")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(link, []byte("rendered"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the destination is not a regular file after the write: %v %v", fi, err)
	}
	if raw, _ := os.ReadFile(outside); string(raw) != "untouched" { // #nosec G304 -- the test's own temporary directory (CWE-22)
		t.Fatalf("the write went through the symlink: %q", raw)
	}

	// A delete removes the link, not its target.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := removeDestination(link); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("the link is still there: %v", err)
	}
	if raw, _ := os.ReadFile(outside); string(raw) != "untouched" { // #nosec G304 -- the test's own temporary directory (CWE-22)
		t.Fatalf("the delete reached the link's target: %q", raw)
	}
	if err := removeDestination(filepath.Join(base, "no-such-dir", "x")); !os.IsNotExist(err) {
		t.Fatalf("a missing directory = %v, want not-exist", err)
	}
}

// C0267: for a root renderer the directory that is opened must be the one the
// ancestor check walked, and a refused destination is not removed either.
func TestC0267RootRendererOpensWhatItChecked(t *testing.T) {
	defer func(a func() bool, b func(uint32) bool) { rootAgent, trustedOwner = a, b }(rootAgent, trustedOwner)
	rootAgent = func() bool { return true }
	self := uint32(os.Geteuid()) // #nosec G115 -- a uid fits uint32 (CWE-190)
	trustedOwner = func(uid uint32) bool { return uid == 0 || uid == self }

	base := t.TempDir()
	mid := filepath.Join(base, "app")
	dir := filepath.Join(mid, "secrets")
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- ancestors a root renderer accepts (CWE-276)
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "db.env")
	root, err := openDestinationDir(dest)
	if err != nil {
		t.Fatalf("trusted ancestors refused: %v", err)
	}
	_ = root.Close()
	if err := writeAtomic(dest, []byte("x"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mid, 0o777); err != nil { // #nosec G302 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := removeDestination(dest); err == nil {
		t.Fatal("a delete below a world-writable ancestor was carried out")
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("the refused delete removed the file: %v", err)
	}
}
