// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
)

func acceptedLoopbackPair(t *testing.T, address string) (accepted net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("no listener on %s: %v", address, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	accepted, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accepted.Close() })
	return accepted
}

// C0120: the session tunnel is a loopback TCP port, which every user on the
// host can connect to. Only the user running the command may use it.
func TestC0120LoopbackTunnelAdmitsOnlyTheSameLocalUser(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the socket-table lookup is implemented for Linux and macOS")
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		conn := acceptedLoopbackPair(t, address)
		uid, err := loopbackPeerUID(conn.RemoteAddr().(*net.TCPAddr), conn.LocalAddr().(*net.TCPAddr))
		if err != nil || uid != os.Getuid() {
			t.Fatalf("%s: owner of this process's own dialing socket = %d, %v; want uid %d", address, uid, err, os.Getuid())
		}
		var stderr bytes.Buffer
		if !admitLocalTunnelPeer(conn, false, &stderr) {
			t.Fatalf("%s: the same user was refused: %s", address, stderr.String())
		}
	}

	conn := acceptedLoopbackPair(t, "127.0.0.1:0")
	real := lookupLoopbackPeerUID
	t.Cleanup(func() { lookupLoopbackPeerUID = real })

	// The socket at the other end belongs to another user.
	lookupLoopbackPeerUID = func(_, _ *net.TCPAddr) (int, error) { return os.Getuid() + 1, nil }
	var stderr bytes.Buffer
	if admitLocalTunnelPeer(conn, false, &stderr) || !strings.Contains(stderr.String(), "another local user") {
		t.Fatalf("another user's connection was admitted (stderr %q)", stderr.String())
	}
	if !admitLocalTunnelPeer(conn, true, &stderr) {
		t.Fatal("--allow-other-local-users did not admit the connection")
	}

	// The owner cannot be learned: refuse, and name the way out.
	lookupLoopbackPeerUID = func(_, _ *net.TCPAddr) (int, error) { return 0, errLocalPeerUnknown }
	stderr.Reset()
	if admitLocalTunnelPeer(conn, false, &stderr) || !strings.Contains(stderr.String(), "--allow-other-local-users") {
		t.Fatalf("a connection of unknown origin was admitted (stderr %q)", stderr.String())
	}

	// A lookup for a connection that does not exist finds no owner.
	lookupLoopbackPeerUID = real
	absent := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	if _, err := loopbackPeerUID(absent, absent); err == nil {
		t.Fatal("a socket that does not exist had an owner")
	} else if runtime.GOOS == "darwin" && !strings.Contains(err.Error(), "directly from a macOS terminal") {
		t.Fatalf("missing macOS launch guidance when the peer is invisible: %v", err)
	}
}
