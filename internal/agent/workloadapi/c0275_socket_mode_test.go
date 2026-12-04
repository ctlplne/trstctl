// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package workloadapi

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// C0275: the listening socket is owner-only even under a permissive umask.
func TestC0275SocketIsOwnerOnlyUnderPermissiveUmask(t *testing.T) {
	if !peerAttestationSupported() {
		t.Skip("peer attestation is not supported here")
	}
	old := syscall.Umask(0o000)
	defer syscall.Umask(old)
	dir := filepath.Join(c0274Dir(t), "run")
	socket := filepath.Join(dir, "w.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(nil, nil).Serve(ctx, socket) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for {
		fi, err := os.Stat(socket)
		if err == nil && fi.Mode().Perm() == 0o600 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket did not become owner-only: %v, %v", fi, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
