// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package cli

import (
	"encoding/binary"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Offsets into the records of the net.inet.tcp.pcblist64 sysctl, from the
// public struct xtcpcb64 (netinet/tcp_var.h), xinpcb64 (netinet/in_pcb.h) and
// xsocket64 (sys/socketvar.h).
const (
	darwinXinpgenLen     = 24
	darwinXtcpcb64Len    = 472
	darwinForeignPortOff = 4 + 16
	darwinLocalPortOff   = 4 + 18
	darwinVersionFlagOff = 4 + 92
	darwinForeignAddrOff = 4 + 96
	darwinLocalAddrOff   = 4 + 112
	darwinSocketUIDOff   = 4 + 144 + 104
	darwinInpIPv4        = 0x1
)

var errDarwinPeerNotVisible = fmt.Errorf("%w. Run trstctl-cli directly from a macOS terminal under your own account and reconnect", errLocalPeerUnknown)

// loopbackPeerUID finds the socket at the other end of an accepted loopback
// connection in the kernel's socket table and returns the user that owns it.
// peer is the dialing socket's address, local is this end's.
func loopbackPeerUID(peer, local *net.TCPAddr) (int, error) {
	table, err := unix.SysctlRaw("net.inet.tcp.pcblist64")
	if err != nil {
		return 0, fmt.Errorf("read the socket table: %w", err)
	}
	if len(table) < darwinXinpgenLen {
		return 0, errDarwinPeerNotVisible
	}
	for rest := table[darwinXinpgenLen:]; len(rest) >= 4; {
		size := int(binary.NativeEndian.Uint32(rest))
		if size < darwinXtcpcb64Len || size > len(rest) {
			break // the trailing header, or a layout this build does not know
		}
		record := rest[:size]
		rest = rest[size:]
		// The dialing socket's own entry: its local address is our peer.
		if int(binary.BigEndian.Uint16(record[darwinLocalPortOff:])) != peer.Port ||
			int(binary.BigEndian.Uint16(record[darwinForeignPortOff:])) != local.Port {
			continue
		}
		if !darwinAddrIs(record, darwinLocalAddrOff, peer.IP) || !darwinAddrIs(record, darwinForeignAddrOff, local.IP) {
			continue
		}
		return int(binary.NativeEndian.Uint32(record[darwinSocketUIDOff:])), nil
	}
	return 0, errDarwinPeerNotVisible
}

// darwinAddrIs compares the 16-byte address field at off with ip. An IPv4
// address sits in the last four bytes.
func darwinAddrIs(record []byte, off int, ip net.IP) bool {
	field := record[off : off+16]
	if record[darwinVersionFlagOff]&darwinInpIPv4 != 0 {
		return net.IP(field[12:16]).Equal(ip)
	}
	return net.IP(field).Equal(ip)
}
