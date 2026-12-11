// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
)

// errLocalPeerUnknown means this platform or this connection gives no way to
// learn which local user dialed the tunnel.
var errLocalPeerUnknown = errors.New("the operating system did not identify the user who opened this tunnel connection")

// lookupLoopbackPeerUID is the platform's socket-table lookup.
var lookupLoopbackPeerUID = loopbackPeerUID

// admitLocalTunnelPeer decides whether a connection accepted on a session's
// loopback tunnel may use the session. A loopback TCP port has no file
// permissions: every user and process on the host can connect to it, and the
// tunnel presents the operator's ticket for whoever does. So a TCP peer is
// admitted only when its socket belongs to the user running this command. A
// Unix socket is already protected by its directory.
//
// allowOthers is the operator's explicit choice to skip the check.
func admitLocalTunnelPeer(conn net.Conn, allowOthers bool, stderr io.Writer) bool {
	if allowOthers {
		return true
	}
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return true
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	uid, err := lookupLoopbackPeerUID(peer, local)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "trstctl: refused a local connection: %v (--allow-other-local-users grants access to every local user)\n", err)
		return false
	}
	if uid != os.Getuid() {
		_, _ = fmt.Fprintf(stderr, "trstctl: refused a connection to the session tunnel from another local user (uid %d)\n", uid)
		return false
	}
	return true
}
