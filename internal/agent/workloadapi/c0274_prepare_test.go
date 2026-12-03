// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package workloadapi

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func c0274Dir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "wl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	real, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// C0274: a symlinked socket directory, a regular file at the socket path, and a
// directory that is not the agent's are refused; a stale socket is removed.
func TestC0274PrepareSocketRefusesLinksAndForeignFiles(t *testing.T) {
	base := c0274Dir(t)

	// A symlink at the socket directory is followed by Lstat: refused, and the
	// directory it points at keeps its mode.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil { // #nosec G301 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	link := filepath.Join(base, "run")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := PrepareSocket(filepath.Join(link, "w.sock")); err == nil {
		t.Error("a symlinked socket directory was accepted")
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o755 {
		t.Errorf("the link target was changed to %v", fi.Mode().Perm())
	}

	// A regular file at the socket path is not deleted.
	dir := filepath.Join(base, "ok")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "w.sock")
	if err := os.WriteFile(file, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareSocket(file); err == nil {
		t.Error("a regular file at the socket path was accepted")
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the file was removed: %v", err)
	}
	_ = os.Remove(file)

	// A stale socket is removed.
	l, err := net.Listen("unix", file)
	if err != nil {
		t.Skipf("cannot make a socket: %v", err)
	}
	if ul, ok := l.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = l.Close()
	if err := PrepareSocket(file); err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Errorf("the stale socket remains: %v", err)
	}

	// A directory open to other users is closed to 0700 when the agent owns it.
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil { // #nosec G301 -- the test sets a loose mode to prove the refusal (CWE-276)
		t.Fatal(err)
	}
	if err := PrepareSocket(filepath.Join(open, "w.sock")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(open); fi.Mode().Perm() != 0o700 {
		t.Errorf("an owned directory is %v, want 0700", fi.Mode().Perm())
	}

	if err := PrepareSocket("relative/w.sock"); err == nil {
		t.Error("a relative socket path was accepted")
	}
}
