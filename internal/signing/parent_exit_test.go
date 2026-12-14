// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package signing_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/signing"
)

// Both launch paths must stop the signer even when the parent exits without
// calling Close or canceling its context. A surviving child keeps stderr open,
// even if a new process has already replaced its socket.
func TestSignerExitsWithParent(t *testing.T) {
	const helper = "TRSTCTL_TEST_SIGNER_PARENT"
	if mode := os.Getenv(helper); mode != "" {
		bin := os.Getenv("TRSTCTL_TEST_SIGNER_BIN")
		ctx := context.Background()
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		socket := filepath.Join(dir, "child.sock")
		switch mode {
		case "supervised":
			sup, err := signing.Supervise(ctx, bin, socket, devSignerArgs()...)
			if err != nil {
				t.Fatal(err)
			}
			if !sup.Client().Healthy(ctx) {
				t.Fatal("supervised child did not become healthy")
			}
		case "direct":
			client, _, err := signing.StartChild(ctx, bin, socket, devSignerArgs()...)
			if err != nil {
				t.Fatal(err)
			}
			if !client.Healthy(ctx) {
				t.Fatal("direct child did not become healthy")
			}
		default:
			t.Fatal("unknown signer test mode")
		}
		return // Deliberately leave the healthy child running until process exit.
	}

	bin := buildSigner(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"supervised", "direct"} {
		t.Run(mode, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "s-parent-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			rd, wr, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rd.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestSignerExitsWithParent$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), helper+"="+mode, "TRSTCTL_TEST_SIGNER_BIN="+bin)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Stderr = wr
			cmd.Stdout = wr
			err = cmd.Start()
			_ = wr.Close()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				t.Fatalf("signer parent: %v", err)
			}
			if err := rd.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, rd); err != nil {
				// This group was created for this subtest alone.
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				t.Fatalf("signer still holds the parent output pipe after its parent exited: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "child.sock")); !os.IsNotExist(err) {
				t.Fatalf("signer left its socket after parent exit: %v", err)
			}
		})
	}
}
