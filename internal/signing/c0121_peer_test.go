// SPDX-License-Identifier: BUSL-1.1

//go:build aix || android || darwin || dragonfly || freebsd || illumos || ios || linux || netbsd || openbsd || solaris

package signing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestC0121SupervisorChecksSocketPeerPID proves a socket served by some other
// process is not trusted as the signer child just started.
func TestC0121SupervisorChecksSocketPeerPID(t *testing.T) {
	if !peerCredentialsSupported() {
		t.Skip("peer pid is read from SO_PEERCRED on Linux only")
	}
	socketPath := filepath.Join(shortSocketTestDir(t), "signer.sock")
	ln, err := listenPrivateUnixSocket(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if err := checkSocketPeerPID(socketPath, os.Getpid()); err != nil {
		t.Fatalf("listener created by the expected pid refused: %v", err)
	}
	err = checkSocketPeerPID(socketPath, os.Getpid()+1)
	if err == nil || !strings.Contains(err.Error(), "not the signer child") {
		t.Fatalf("listener owned by another pid accepted: %v", err)
	}
}
