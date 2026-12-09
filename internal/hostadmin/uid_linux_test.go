// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package hostadmin

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The child opens its own socket after dropping privileges. The rendezvous
// directory is deliberately reachable so this test isolates the kernel peer
// check from the production listener's separate directory permission check.
func TestLinuxPeerIdentityUsesActualConnectingUID(t *testing.T) {
	if os.Getenv("TRSTCTL_TEST_PEER_RENDEZVOUS") == "1" {
		conn, err := net.DialTimeout("unix", "peer.sock", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		wantSame := os.Getenv("TRSTCTL_TEST_PEER_PARENT_UID") == strconv.Itoa(os.Geteuid())
		if sameUser(conn) != wantSame {
			t.Fatalf("unexpected server peer identity, want same UID=%t", wantSame)
		}
		return
	}
	// An ordinary build verifies two processes with the same UID. A root
	// build additionally exercises the permission boundary with uid 65534.
	distinctUID := os.Geteuid() == 0
	// The helper inherits the exact executable through fd 3. The other uid
	// only needs a directory it can traverse to reach the Unix socket.
	dir, err := os.MkdirTemp("", "trstctl-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	// The other uid must be able to traverse the rendezvous, but cannot list
	// or modify its directory. No executable or credential is written there.
	if err := root.Chmod(".", 0711); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exe.Close() }()
	path := filepath.Join(dir, "peer.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := root.Chmod("peer.sock", 0666); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/proc/self/fd/3", "-test.run=^TestLinuxPeerIdentityUsesActualConnectingUID$")
	cmd.Dir = dir
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = append(os.Environ(), "TRSTCTL_TEST_PEER_RENDEZVOUS=1", "TRSTCTL_TEST_PEER_PARENT_UID="+strconv.Itoa(os.Geteuid()))
	if distinctUID {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cmd.Wait(); err != nil {
			t.Errorf("child peer check: %v", err)
		}
	}()
	if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if sameUser(conn) == distinctUID {
		t.Fatalf("unexpected caller peer identity, distinct UID=%t", distinctUID)
	}
}
