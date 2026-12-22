// SPDX-License-Identifier: BUSL-1.1

package spiffe

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func serveSocketForBoundaryTest(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	return ServeWorkloadAPI(ctx, path, &WorkloadAPIServer{})
}

func privateSocketTestDir(t *testing.T) string {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS != "windows" {
		// Keep Unix socket paths short and avoid macOS's /tmp symlink. The
		// production boundary correctly refuses a symlinked ancestor.
		var err error
		base, err = filepath.EvalSymlinks("/tmp")
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp(base, "ws-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- directory execute bit is needed to reach the test socket
		t.Fatal(err)
	}
	return dir
}

func TestWorkloadSocketRefusesWritableDirectory(t *testing.T) {
	dir := privateSocketTestDir(t)
	if err := os.Chmod(dir, 0o777); err != nil { // #nosec G302 -- deliberately unsafe directory is the rejected test input
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) // #nosec G302 -- restore owner-only test directory for cleanup
	path := filepath.Join(dir, "workload.sock")
	if err := serveSocketForBoundaryTest(path); err == nil {
		t.Fatal("Workload API bound inside a directory another local user can write")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected path gained a socket: %v", err)
	}
}

func TestWorkloadSocketRefusesWritableAncestor(t *testing.T) {
	parent := privateSocketTestDir(t)
	shared := filepath.Join(parent, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil { // #nosec G302 -- deliberately unsafe ancestor is the rejected test input
		t.Fatal(err)
	}
	private := filepath.Join(shared, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := serveSocketForBoundaryTest(filepath.Join(private, "workload.sock")); err == nil {
		t.Fatal("Workload API bound below an ancestor that another user can replace")
	}
}

func TestWorkloadSocketRefusesSymlinkedDirectory(t *testing.T) {
	parent := privateSocketTestDir(t)
	target := privateSocketTestDir(t)
	link := filepath.Join(parent, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := serveSocketForBoundaryTest(filepath.Join(link, "workload.sock")); err == nil {
		t.Fatal("Workload API bound through a directory symlink")
	}
	if _, err := os.Lstat(filepath.Join(target, "workload.sock")); !os.IsNotExist(err) {
		t.Fatalf("symlink target gained a socket: %v", err)
	}
}

func TestWorkloadSocketPreservesExistingRegularFile(t *testing.T) {
	path := filepath.Join(privateSocketTestDir(t), "workload.sock")
	if err := os.WriteFile(path, []byte("existing data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := serveSocketForBoundaryTest(path); err == nil {
		t.Fatal("Workload API replaced an existing regular file")
	}
	got, err := os.ReadFile(path) // #nosec G304 -- exact test-created file, checked after refusal
	if err != nil || string(got) != "existing data" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
}

func TestWorkloadSocketPreservesLiveListener(t *testing.T) {
	path := filepath.Join(privateSocketTestDir(t), "workload.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := serveSocketForBoundaryTest(path); err == nil {
		t.Fatal("Workload API replaced a live listener")
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("live listener path changed: %v", err)
	}
}

func TestWorkloadSocketReusesOnlyOwnStaleSocket(t *testing.T) {
	path := filepath.Join(privateSocketTestDir(t), "workload.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	err = serveSocketForBoundaryTest(path)
	if runtime.GOOS == "windows" {
		if err == nil {
			t.Fatal("platform without Unix owner checks accepted a stale socket")
		}
		return
	}
	if err != nil {
		t.Fatalf("own stale socket was not replaced: %v", err)
	}
}

func TestWorkloadSocketModeIsOwnerOnlyAtBind(t *testing.T) {
	path := filepath.Join(privateSocketTestDir(t), "workload.sock")
	listener, err := ListenWorkloadAPI(path)
	if runtime.GOOS == "windows" {
		if err == nil {
			_ = listener.Close()
			t.Fatal("platform without Unix owner checks bound a Workload API socket")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("bound socket mode = %v, error = %v", info, err)
	}
}

func TestCheckWorkloadSocketRejectsUnsafePaths(t *testing.T) {
	dir := privateSocketTestDir(t)
	for _, path := range []string{"relative.sock", dir + "/../socket", filepath.Join(dir, "work\nload.sock")} {
		if err := CheckWorkloadSocket(path); err == nil {
			t.Errorf("unsafe socket path passed inspection: %q", path)
		}
	}
	// The kernel would refuse this path only when the listener binds it, with
	// "invalid argument" and nothing else (B8-01).
	long := filepath.Join(dir, strings.Repeat("s", 120)+".sock")
	if err := CheckWorkloadSocket(long); err == nil || !strings.Contains(err.Error(), "allows at most") {
		t.Errorf("a socket path no listener can bind passed inspection: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(alias, "workload.sock"), filepath.Join(alias, "missing", "workload.sock")} {
		if err := CheckWorkloadSocket(path); err == nil {
			t.Errorf("socket directory symlink passed inspection: %q", path)
		}
	}
	// macOS's /tmp is such a link: the refusal names the path to write instead.
	err := CheckWorkloadSocket(filepath.Join(alias, "missing", "workload.sock"))
	if err == nil || !strings.Contains(err.Error(), "symbolic link; write its real path, "+dir) {
		t.Errorf("the symlink refusal does not name the real path %s: %v", dir, err)
	}
}

// The longest accepted path is one the kernel really binds.
func TestCheckWorkloadSocketAcceptsTheLongestBindablePath(t *testing.T) {
	dir := privateSocketTestDir(t)
	limit := len(syscall.RawSockaddrUnix{}.Path) - 1
	path := filepath.Join(dir, strings.Repeat("s", limit-len(dir)-1))
	if len(path) != limit {
		t.Fatalf("fixture path is %d bytes, want %d", len(path), limit)
	}
	if err := CheckWorkloadSocket(path); err != nil {
		t.Fatal(err)
	}
	if err := serveSocketForBoundaryTest(path); err != nil {
		t.Fatalf("the longest accepted path does not bind: %v", err)
	}
	if err := CheckWorkloadSocket(path + "s"); err == nil {
		t.Fatal("one byte past the limit passed inspection")
	}
}

// Inspection is also useful on running services. Probing the live connection
// or deleting a stale entry would turn a read-only check into a state change.
func TestCheckWorkloadSocketLeavesExistingEntriesAlone(t *testing.T) {
	dir := privateSocketTestDir(t)
	path := filepath.Join(dir, "workload.sock")
	if err := os.WriteFile(path, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckWorkloadSocket(path); err == nil {
		t.Fatal("regular file accepted as a socket")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() != 8 {
		t.Fatal("preflight changed an existing file")
	}
	if runtime.GOOS == "windows" {
		return // Unix socket owner validation fails closed here.
	}
	for _, stale := range []bool{false, true} {
		name := "live.sock"
		if stale {
			name = "stale.sock"
		}
		socket := filepath.Join(dir, name)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		t.Cleanup(func() { _ = ln.Close() })
		if stale {
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
		}
		before, err := os.Lstat(socket)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckWorkloadSocket(socket); err != nil {
			t.Fatal(err)
		}
		if after, err := os.Lstat(socket); err != nil || !os.SameFile(before, after) {
			t.Fatalf("read-only check replaced or removed %s", name)
		}
		if !stale {
			if err := ln.SetDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			conn, err := ln.Accept()
			if err == nil {
				_ = conn.Close()
				t.Fatal("configuration check dialed a running socket")
			}
			if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatalf("checking for unexpected connections: %v", err)
			}
		}
	}
}
