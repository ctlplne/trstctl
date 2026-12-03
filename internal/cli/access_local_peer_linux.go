// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package cli

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// loopbackPeerUID finds the socket at the other end of an accepted loopback
// connection in the kernel's socket table and returns the user that owns it.
// peer is the dialing socket's address, local is this end's.
func loopbackPeerUID(peer, local *net.TCPAddr) (int, error) {
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		uid, found, err := procNetTCPOwner(table, peer, local)
		if err != nil {
			return 0, err
		}
		if found {
			return uid, nil
		}
	}
	return 0, errLocalPeerUnknown
}

func procNetTCPOwner(table string, peer, local *net.TCPAddr) (int, bool, error) {
	f, err := os.Open(table) // #nosec G304 -- one of two fixed /proc paths (CWE-22)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read the socket table: %w", err)
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid ...
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 {
			continue
		}
		// The dialing socket's own entry: its local address is our peer.
		if !procNetAddrIs(fields[1], peer) || !procNetAddrIs(fields[2], local) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil {
			return 0, false, errLocalPeerUnknown
		}
		return uid, true, nil
	}
	return 0, false, scanner.Err()
}

// procNetAddrIs compares one "ADDRESS:PORT" column with addr. The kernel
// prints an address as 32-bit words in host byte order.
func procNetAddrIs(column string, addr *net.TCPAddr) bool {
	rawAddr, rawPort, ok := strings.Cut(column, ":")
	if !ok {
		return false
	}
	port, err := strconv.ParseUint(rawPort, 16, 16)
	if err != nil || int(port) != addr.Port {
		return false
	}
	words, err := hex.DecodeString(rawAddr)
	if err != nil || (len(words) != 4 && len(words) != 16) {
		return false
	}
	ip := make(net.IP, len(words))
	for i := 0; i < len(words); i += 4 {
		// hex.DecodeString read the printed word big-endian; store it the
		// way the host does to recover the address bytes.
		binary.NativeEndian.PutUint32(ip[i:], binary.BigEndian.Uint32(words[i:]))
	}
	return ip.Equal(addr.IP)
}
