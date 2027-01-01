// SPDX-License-Identifier: BUSL-1.1

//go:build aix || android || darwin || dragonfly || freebsd || illumos || ios || linux || netbsd || openbsd || solaris

package signing

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSignerSocketRootCreatesNestedConfiguredDirectory(t *testing.T) {
	dir := filepath.Join(shortSocketTestDir(t), "nested", "run")
	socketPath := filepath.Join(dir, "signer.sock")
	ln, err := listenUDS(socketPath, ServeOptions{AllowInsecureDevNonLinux: true})
	if err != nil {
		t.Fatalf("listen in missing nested directory: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	root := socketModeTestRoot(t, socketPath)
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("created nested directory = %v, %v; want exact 0700 directory", info, err)
	}

	// Leave a real closed socket entry behind, then take the ordinary startup
	// path again. A stale socket must remain recoverable through the root.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Lstat("signer.sock"); err != nil {
		t.Fatalf("stale-socket fixture is absent: %v", err)
	}
	ln, err = listenUDS(socketPath, ServeOptions{AllowInsecureDevNonLinux: true})
	if err != nil {
		t.Fatalf("replace stale socket in nested directory: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	info, err = root.Lstat("signer.sock")
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("replacement socket = %v, %v; want exact 0600 Unix socket", info, err)
	}
}

func TestSignerSocketRootAcceptsRelativeConfiguredDirectory(t *testing.T) {
	t.Chdir(shortSocketTestDir(t))
	ln, err := listenUDS(filepath.Join("nested", "run", "signer.sock"), ServeOptions{AllowInsecureDevNonLinux: true})
	if err != nil {
		t.Fatalf("listen with relative nested configuration: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func TestSignerSocketRootValidationStaysInRenamedDirectory(t *testing.T) {
	parentPath := shortSocketTestDir(t)
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	if err := parent.Mkdir("run", 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parentPath, "run")
	socketPath := filepath.Join(dir, "signer.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	// The path will name a different directory later; cleanup must not unlink
	// that directory's sentinel through the original listener pathname.
	ln.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = ln.Close() })
	root, err := openSocketDir(dir, false, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.Chmod("signer.sock", 0o666); err != nil {
		t.Fatal(err)
	}
	if err := parent.Rename("run", "retained"); err != nil {
		t.Fatal(err)
	}
	if err := parent.Mkdir("run", 0o700); err != nil {
		t.Fatal(err)
	}
	replacement, err := parent.OpenRoot("run")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	sentinel := []byte("owned replacement directory sentinel")
	if err := replacement.WriteFile("signer.sock", sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	corrections := 0
	err = enforceExactSocketMode(root, "signer.sock", 0o600, func(name string, mode os.FileMode) error {
		corrections++
		return root.Chmod(name, mode)
	})
	if err != nil || corrections != 1 {
		t.Fatalf("pinned socket correction = %v with %d calls; want success and one correction", err, corrections)
	}
	info, err := root.Lstat("signer.sock")
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("retained socket = %v, %v; want corrected 0600 socket", info, err)
	}
	got, err := replacement.ReadFile("signer.sock")
	if err != nil || string(got) != string(sentinel) {
		t.Fatalf("replacement sentinel changed or vanished: %v", err)
	}
	info, err = replacement.Lstat("signer.sock")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("replacement entry = %v, %v; want untouched 0600 regular file", info, err)
	}
}

func TestSignerSocketRootCreateRefusesFinalSymlink(t *testing.T) {
	parentPath := shortSocketTestDir(t)
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	elsewhere := shortSocketTestDir(t)
	target, err := os.OpenRoot(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := target.Chmod(".", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := parent.Symlink(elsewhere, "run"); err != nil {
		t.Fatal(err)
	}
	if root, err := openSocketDir(filepath.Join(parentPath, "run"), true, 0o700); err == nil {
		_ = root.Close()
		t.Fatal("creation accepted a final symlink as the socket directory")
	}
	info, err := target.Stat(".")
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("refused symlink target mode changed: %v, %v", info, err)
	}
	if _, err := target.Lstat("signer.sock"); !os.IsNotExist(err) {
		t.Fatalf("refused target acquired a socket entry: %v", err)
	}
}

func TestSignerSocketRootRejectsEscapingSocketNameBeforeChmod(t *testing.T) {
	dir := shortSocketTestDir(t)
	root, err := openSocketDir(dir, false, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	chmodCalled := false
	if err := enforceExactSocketMode(root, filepath.Join("..", "unowned.sock"), 0o600, func(string, os.FileMode) error {
		chmodCalled = true
		return nil
	}); err == nil {
		t.Fatal("escaping socket name passed rooted inspection")
	}
	if chmodCalled {
		t.Fatal("escaping socket name reached the correction callback")
	}
}

func TestSignerSocketRootAcceptsParentConfiguredDirectory(t *testing.T) {
	parentPath := shortSocketTestDir(t)
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	if err := parent.Mkdir("child", 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(parentPath, "child"))
	ln, err := listenUDS(filepath.Join("..", "signer.sock"), ServeOptions{AllowInsecureDevNonLinux: true})
	if err != nil {
		t.Fatalf("listen with private parent configuration: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	info, err := parent.Lstat("signer.sock")
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("parent socket = %v, %v; want exact 0600 Unix socket", info, err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := parent.Lstat("signer.sock"); !os.IsNotExist(err) {
		t.Fatalf("closed parent socket was not removed: %v", err)
	}
}
