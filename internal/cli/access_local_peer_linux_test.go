// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package cli

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The kernel prints each address word in host byte order. Build the columns
// the same way and check that another user's socket is told apart.
func TestC0120ProcNetTCPOwnerReadsTheDialingSocketsUser(t *testing.T) {
	column := func(addr *net.TCPAddr) string {
		ip := addr.IP.To4()
		if ip == nil {
			ip = addr.IP.To16()
		}
		out := ""
		for i := 0; i < len(ip); i += 4 {
			out += fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip[i:]))
		}
		return fmt.Sprintf("%s:%04X", out, addr.Port)
	}
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001}
	mine := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51000}
	theirs := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51001}
	six := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 51002}
	sixListen := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 40001}
	row := func(n int, local, remote *net.TCPAddr, uid int) string {
		return fmt.Sprintf("%4d: %s %s 01 00000000:00000000 00:00000000 00000000 %5d        0 12345 1 0000000000000000 20 4 30 10 -1\n",
			n, column(local), column(remote), uid)
	}
	table := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		row(0, listen, mine, 1000) + row(1, mine, listen, 1000) +
		row(2, listen, theirs, 1000) + row(3, theirs, listen, 2000)
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(table+row(4, six, sixListen, 3000)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		peer, local *net.TCPAddr
		uid         int
		found       bool
	}{
		{mine, listen, 1000, true},
		{theirs, listen, 2000, true},
		{six, sixListen, 3000, true},
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51999}, listen, 0, false},
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 51000}, listen, 0, false},
	} {
		uid, found, err := procNetTCPOwner(path, tc.peer, tc.local)
		if err != nil || found != tc.found || uid != tc.uid {
			t.Fatalf("owner of %v -> %v = %d found=%t err=%v, want %d found=%t", tc.peer, tc.local, uid, found, err, tc.uid, tc.found)
		}
	}
}
