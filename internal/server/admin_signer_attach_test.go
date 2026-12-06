// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/signing"
)

// TestAdminCommandAttachesToTheLiveSignerInsteadOfReplacingItsSocket is the
// cause of the intermittent "key generation consent request: context deadline
// exceeded" in the PQC proof: `trstctl token create`, run beside a live control
// plane, started its own child signer on the configured signer.socket. That
// unlinks the control plane's socket and, on exit, leaves none.
//
// An admin command now uses the signer that is already serving. The socket
// file it finds is the one it leaves: same inode, still answering. A socket
// file nobody listens on is not mistaken for a live signer.
func TestAdminCommandAttachesToTheLiveSignerInsteadOfReplacingItsSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "adminsg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "signer.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- signing.ServeServerWithOptions(ctx, socket, signing.NewServer(), signing.ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("signer server did not stop")
		}
	})
	first, err := signing.DialReady(ctx, socket, 10*time.Second)
	if err != nil {
		t.Fatalf("the control plane's signer did not start: %v", err)
	}
	_ = first.Close()
	before, err := os.Lstat(socket)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Signer.Socket = socket
	cfg.Signer.AuthSecretFile = filepath.Join(dir, "sign-auth.bin")
	cfg.Signer.KeyStoreDir = filepath.Join(dir, "keys")
	admin, err := openRunSigner(ctx, cfg, true)
	if err != nil {
		t.Fatalf("admin command could not use the live signer: %v", err)
	}
	if admin.topology != "attached" {
		t.Fatalf("admin command topology = %q, want attached: it must not start a second signer on the live socket", admin.topology)
	}
	admin.Close()

	after, err := os.Lstat(socket)
	if err != nil {
		t.Fatalf("the admin command took the control plane's signer socket away: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the admin command replaced the control plane's signer socket")
	}
	again, err := signing.DialReady(ctx, socket, 5*time.Second)
	if err != nil {
		t.Fatalf("a new connection no longer reaches the control plane's signer: %v", err)
	}
	_ = again.Close()

	// A socket file left by a dead signer is not live.
	stale := filepath.Join(dir, "stale.sock")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, err := os.Lstat(stale); err != nil {
		t.Fatalf("stale socket fixture: %v", err)
	}
	probeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if liveSignerOnSocket(probeCtx, stale) {
		t.Fatal("a socket nobody listens on was taken for a live signer")
	}
	if liveSignerOnSocket(probeCtx, filepath.Join(dir, "absent.sock")) || liveSignerOnSocket(probeCtx, "") {
		t.Fatal("a missing socket was taken for a live signer")
	}
}
