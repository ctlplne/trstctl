// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package tpm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Reject an unsuccessful cleanup and a parent stuck after the two
// batches of concurrent handshakes. Neither may count as a clean stop.
func TestSwtpmApacheShutdownRequiresCleanExit(t *testing.T) {
	for _, tc := range []struct {
		name, trap string
		code       int
	}{{"stops", "exit 0", 0}, {"cleanup failed", "exit 7", 7}, {"ignores TERM", "", -1}} {
		t.Run(tc.name, func(t *testing.T) {
			ready := filepath.Join(t.TempDir(), "ready")
			in, hold, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer closeLabApacheFile(t, in)
			defer closeLabApacheFile(t, hold)
			// The shell waits on a pipe with no other processes. It exits on EOF
			// if the test process itself is interrupted.
			const script = `trap "$1" TERM; echo ready > "$2"; read -r line`
			cmd := exec.Command("/bin/sh", "-ec", script, "test", tc.trap, ready) // #nosec G204,G702 -- fixed test cases and a private marker path (CWE-78)
			cmd.Stdin = in
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal("shutdown fixture did not become ready")
				}
				time.Sleep(10 * time.Millisecond)
			}
			grace := 5 * time.Second
			if tc.code < 0 {
				grace = 100 * time.Millisecond
			}
			err = stopLabApache(cmd, grace)
			if (err == nil) != (tc.code == 0) || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code {
				t.Fatalf("exit %v error %v, want code %d and success only for zero", cmd.ProcessState, err, tc.code)
			}
			if tc.code < 0 && (!strings.Contains(err.Error(), "did not exit") || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL) {
				t.Fatalf("timeout did not report forced cleanup: %v %v", err, cmd.ProcessState)
			}
		})
	}
}
