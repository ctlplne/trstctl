// SPDX-License-Identifier: BUSL-1.1

//go:build aix || android || darwin || dragonfly || freebsd || illumos || ios || linux || netbsd || openbsd || solaris

package signing

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateUnixSocketCreatedWithExactModeBeforeChmod(t *testing.T) {
	// Start from the permissive mask used by the shipped runner. The listener
	// must atomically override it for bind and then restore it.
	socketUmaskMu.Lock()
	originalMask := unix.Umask(0o022)
	socketUmaskMu.Unlock()
	t.Cleanup(func() {
		socketUmaskMu.Lock()
		unix.Umask(originalMask)
		socketUmaskMu.Unlock()
	})

	socketPath := filepath.Join(shortSocketTestDir(t), "signer.sock")
	ln, err := listenPrivateUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen private Unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("inspect socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("created socket mode = %s, want exact 0600 Unix socket", info.Mode())
	}

	chmodCalled := false
	err = enforceExactSocketMode(socketModeTestRoot(t, socketPath), filepath.Base(socketPath), 0o600, func(string, os.FileMode) error {
		chmodCalled = true
		return unix.EINVAL
	})
	if err != nil {
		t.Fatalf("exact socket mode should not require fakeowner-incompatible chmod: %v", err)
	}
	if chmodCalled {
		t.Fatal("exact atomically-created socket mode issued a redundant chmod")
	}

	socketUmaskMu.Lock()
	gotMask := unix.Umask(0o022)
	unix.Umask(gotMask)
	socketUmaskMu.Unlock()
	if gotMask != 0o022 {
		t.Fatalf("process umask after socket bind = %04o, want restored 0022", gotMask)
	}
}

func TestExactSocketModeFailsClosedWhenCorrectionIsUnsupported(t *testing.T) {
	socketUmaskMu.Lock()
	originalMask := unix.Umask(0o022)
	socketPath := filepath.Join(shortSocketTestDir(t), "loose.sock")
	ln, err := net.Listen("unix", socketPath)
	unix.Umask(originalMask)
	socketUmaskMu.Unlock()
	if err != nil {
		t.Fatalf("listen loose Unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	chmodErr := errors.New("filesystem rejects socket chmod")
	err = enforceExactSocketMode(socketModeTestRoot(t, socketPath), filepath.Base(socketPath), 0o600, func(string, os.FileMode) error { return chmodErr })
	if !errors.Is(err, chmodErr) {
		t.Fatalf("enforce loose socket mode error = %v, want chmod failure", err)
	}
}

func TestPrivateUnixSocketRestoresUmaskAfterListenFailure(t *testing.T) {
	socketUmaskMu.Lock()
	originalMask := unix.Umask(0o022)
	socketUmaskMu.Unlock()
	t.Cleanup(func() {
		socketUmaskMu.Lock()
		unix.Umask(originalMask)
		socketUmaskMu.Unlock()
	})

	missingParent := filepath.Join(shortSocketTestDir(t), "missing")
	ln, err := listenPrivateUnixSocket(filepath.Join(missingParent, "signer.sock"))
	if err == nil {
		_ = ln.Close()
		t.Fatal("listen private Unix socket unexpectedly succeeded beneath a missing directory")
	}

	socketUmaskMu.Lock()
	gotMask := unix.Umask(0o022)
	unix.Umask(gotMask)
	socketUmaskMu.Unlock()
	if gotMask != 0o022 {
		t.Fatalf("process umask after failed socket bind = %04o, want restored 0022", gotMask)
	}
}

func TestExactSocketModeRejectsNonSocketsWithoutChmod(t *testing.T) {
	dir := shortSocketTestDir(t)
	regularPath := filepath.Join(dir, "regular")
	if err := os.WriteFile(regularPath, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}

	socketPath := filepath.Join(dir, "real.sock")
	ln, err := listenPrivateUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen private Unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	symlinkPath := filepath.Join(dir, "alias.sock")
	if err := os.Symlink(socketPath, symlinkPath); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{regularPath, symlinkPath} {
		chmodCalled := false
		err := enforceExactSocketMode(socketModeTestRoot(t, path), filepath.Base(path), 0o600, func(string, os.FileMode) error {
			chmodCalled = true
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "is not a Unix socket") {
			t.Errorf("enforce non-socket %q error = %v, want Unix-socket type rejection", path, err)
		}
		if chmodCalled {
			t.Errorf("enforce non-socket %q attempted chmod before rejecting its type", path)
		}
	}
}

func TestExactSocketModeCorrectsLooseSocketAndRechecks(t *testing.T) {
	socketPath, ln := listenLooseUnixSocket(t)
	t.Cleanup(func() { _ = ln.Close() })

	root := socketModeTestRoot(t, socketPath)
	chmodCalls := 0
	err := enforceExactSocketMode(root, filepath.Base(socketPath), 0o600, func(name string, mode os.FileMode) error {
		chmodCalls++
		return root.Chmod(name, mode)
	})
	if err != nil {
		t.Fatalf("correct loose socket mode: %v", err)
	}
	if chmodCalls != 1 {
		t.Fatalf("socket mode correction calls = %d, want exactly one", chmodCalls)
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("corrected socket mode = %s, want exact 0600 Unix socket", info.Mode())
	}
}

func TestExactSocketModeFailsWhenCorrectionDoesNotTakeEffect(t *testing.T) {
	socketPath, ln := listenLooseUnixSocket(t)
	t.Cleanup(func() { _ = ln.Close() })

	if err := enforceExactSocketMode(socketModeTestRoot(t, socketPath), filepath.Base(socketPath), 0o600, func(string, os.FileMode) error { return nil }); err == nil {
		t.Fatal("mode correction that reported success without changing the socket passed exact recheck")
	}
}

func TestExactSocketModeRejectsTypeSwapDuringCorrection(t *testing.T) {
	socketPath, ln := listenLooseUnixSocket(t)
	t.Cleanup(func() { _ = ln.Close() })

	root := socketModeTestRoot(t, socketPath)
	err := enforceExactSocketMode(root, filepath.Base(socketPath), 0o600, func(name string, mode os.FileMode) error {
		if err := root.Remove(name); err != nil {
			return err
		}
		return root.WriteFile(name, nil, mode)
	})
	if err == nil {
		t.Fatal("socket replaced by a regular file during correction passed the type recheck")
	}
	info, statErr := os.Lstat(socketPath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode()&os.ModeSocket != 0 || !info.Mode().IsRegular() {
		t.Fatalf("correction race fixture mode = %s, want a regular-file replacement", info.Mode())
	}
}

func listenLooseUnixSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	socketPath := filepath.Join(shortSocketTestDir(t), "loose.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen loose Unix socket: %v", err)
	}
	if err := os.Chmod(socketPath, 0o666); err != nil { // #nosec G302 -- fixture mode in a test tempdir; the mode is part of the fixture (CWE-276)
		_ = ln.Close()
		t.Fatalf("make socket deliberately loose: %v", err)
	}
	return socketPath, ln
}

func shortSocketTestDir(t *testing.T) string {
	t.Helper()
	// Darwin limits Unix-socket pathnames to roughly 104 bytes. testing.TempDir
	// includes the full test name beneath a long per-user temporary root, so use
	// the standard short POSIX alias while retaining an exclusive 0700 directory.
	dir, err := os.MkdirTemp("/tmp", "trstctl-uds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// C0121: the signer must not chmod a shared or foreign socket directory, and
// the supervisor only trusts a socket it owns.
func TestC0121SocketDirSharedIsRefusedNotChmodded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if err := enforceExactSocketDirMode(dir, 0o700); err == nil {
		t.Fatal("sticky world-writable dir was accepted")
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o777 {
		t.Fatalf("dir mode changed to %v", info.Mode())
	}
	d2 := t.TempDir()
	if err := os.Chmod(d2, 0o750); err != nil { // #nosec G302 -- the test needs a group-readable directory to prove it is refused (CWE-276)
		t.Fatal(err)
	}
	if err := enforceExactSocketDirMode(d2, 0o700); err != nil {
		t.Fatalf("owned private dir: %v", err)
	}
}

func TestC0121CheckSocketOwnerRejectsNonSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.sock")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkSocketOwner(p); err == nil {
		t.Fatal("regular file accepted as signer socket")
	}
	sp := filepath.Join(os.TempDir(), fmt.Sprintf("c121-%d.sock", os.Getpid()))
	ln, err := net.Listen("unix", sp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := checkSocketOwner(sp); err != nil {
		t.Fatalf("own socket rejected: %v", err)
	}
}

// socketModeTestRoot gives correction callbacks the same descriptor boundary as
// startup; fixtures never use the supplied relative name as an ambient path.
func socketModeTestRoot(t *testing.T, socketPath string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(socketPath))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
