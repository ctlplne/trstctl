// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package signing_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// TestSupervisorRestartsKilledChild is the AN-4 supervision acceptance: the
// control plane runs the signer as a child process, and if the child dies the
// supervisor relaunches it with backoff and the connection recovers. (Keys are
// held in the signer's memory and do not survive a restart by design — recovery
// here means the process is back and serving.)
func TestSupervisorRestartsKilledChild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the signer child; skipped in -short")
	}
	bin := buildSigner(t)
	dir, err := os.MkdirTemp("", "ts-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sup, err := signing.Supervise(ctx, bin, socket, devSignerArgs()...)
	if err != nil {
		t.Fatalf("Supervise: %v", err)
	}
	defer sup.Close()

	if c := sup.Client(); c == nil || !c.Healthy(ctx) {
		t.Fatal("signer not healthy after initial start")
	}
	var admitted atomic.Int32
	sup.SetAdmission(func(call func() error) error {
		admitted.Add(1)
		return call()
	})
	if c := sup.Client(); c == nil || !c.AdmissionInstalled() || !c.Healthy(ctx) {
		t.Fatal("signer admission was not installed on the initial client")
	}
	initialAdmissions := admitted.Load()
	oldPid := sup.Pid()
	if oldPid == 0 {
		t.Fatal("supervisor reports no child pid")
	}

	// Kill the child out of band; the supervisor must relaunch it.
	if err := syscall.Kill(oldPid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill child: %v", err)
	}

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		newPid := sup.Pid()
		if newPid != 0 && newPid != oldPid {
			if c := sup.Client(); c != nil && c.AdmissionInstalled() && c.Healthy(ctx) {
				if admitted.Load() <= initialAdmissions {
					t.Fatal("replacement signer client bypassed the supervisor admission hook")
				}
				// Recovered: a new, healthy child is running. The relaunch must
				// also show in the restart counter the control plane samples for
				// trstctl_signer_restarts_total (SF.3).
				if sup.Restarts() == 0 {
					t.Errorf("supervisor relaunched the child but Restarts() is still 0")
				}
				last := sup.LastExit()
				if last.Kind != signing.ExitUnexpected {
					t.Fatalf("LastExit().Kind = %q, want %q", last.Kind, signing.ExitUnexpected)
				}
				if !strings.Contains(last.Summary, "signal: killed") {
					t.Fatalf("LastExit().Summary = %q, want SIGKILL cause", last.Summary)
				}
				if strings.ContainsAny(last.Summary, "\r\n\t") {
					t.Fatalf("LastExit().Summary contains unsanitized control whitespace: %q", last.Summary)
				}
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("supervisor did not restart the killed signer (pid still %d)", sup.Pid())
}

// A signer that hangs keeps its process, so waiting for an exit would leave the
// control plane unable to sign until someone ended it by hand. The supervisor
// ends it and a key bound before the hang signs through the replacement; a
// signer that is only paused for less than the limit is left alone.
func TestSupervisorReplacesAHungSigner(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the signer child; skipped in -short")
	}
	bin := buildSigner(t)
	dir, err := os.MkdirTemp("", "ts-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	args := devSignerArgs("--keystore", filepath.Join(dir, "keys"), "--kek", filepath.Join(dir, "kek.bin"))
	const hungAfter = 8 * time.Second
	sup, err := signing.SuperviseWithLiveness(t.Context(), 200*time.Millisecond, hungAfter, bin, filepath.Join(dir, "s.sock"), args...)
	if err != nil {
		t.Fatalf("Supervise: %v", err)
	}
	defer sup.Close()
	key, err := sup.Client().GenerateKeyHandle(t.Context(), crypto.ECDSAP256, "bound-before-the-hang")
	if err != nil {
		t.Fatal(err)
	}
	digest := crypto.SHA256Sum([]byte("a message to sign"))
	signs := func() error {
		_, err := key.SignDigest(digest, crypto.SignOptions{Hash: crypto.SHA256})
		return err
	}
	if err := signs(); err != nil {
		t.Fatalf("sign before the hang: %v", err)
	}

	first := sup.Pid()
	if err := syscall.Kill(first, syscall.SIGSTOP); err != nil {
		t.Fatalf("pause the child: %v", err)
	}
	time.Sleep(hungAfter / 4)
	if err := syscall.Kill(first, syscall.SIGCONT); err != nil {
		t.Fatalf("resume the child: %v", err)
	}
	if err := signs(); err != nil || sup.Pid() != first {
		t.Fatalf("after a short pause: sign = %v, pid %d, want the same child %d still signing", err, sup.Pid(), first)
	}

	if err := syscall.Kill(first, syscall.SIGSTOP); err != nil {
		t.Fatalf("hang the child: %v", err)
	}
	deadline := time.Now().Add(4 * hungAfter)
	for sup.Pid() == first || sup.Pid() == 0 {
		if time.Now().After(deadline) {
			_ = syscall.Kill(first, syscall.SIGKILL)
			t.Fatal("the hung signer was not replaced")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := signs(); err != nil {
		t.Fatalf("sign through the replacement: %v", err)
	}
	if last := sup.LastExit(); last.Kind != signing.ExitUnresponsive || !strings.Contains(last.Summary, "stopped answering") {
		t.Fatalf("LastExit() = %+v, want an unresponsive signer", last)
	}
}

// A first start on a busy machine needs longer than ten seconds. It used to end there, and the
// operator had to start the control plane again. A signer that exits, for example over a
// setting that it refuses, still ends the start at once and says how it ended.
func TestSupervisorWaitsForASlowSignerAndNotForADeadOne(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the signer child; skipped in -short")
	}
	bin := buildSigner(t)
	dir, err := os.MkdirTemp("", "ts-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	program := func(name, script string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { // #nosec G306 -- the test runs this script (CWE-276)
			t.Fatal(err)
		}
		return path
	}

	started := time.Now()
	_, err = signing.Supervise(t.Context(), program("refuses", "exit 3"), filepath.Join(dir, "r.sock"))
	if err == nil || !strings.Contains(err.Error(), "stopped before it was ready: exit status 3") {
		t.Fatalf("a signer that exits: %v; want how it ended", err)
	}
	if waited := time.Since(started); waited > 30*time.Second {
		t.Fatalf("waited %s for a signer that had exited", waited)
	}

	const slow = 12 * time.Second
	started = time.Now()
	sup, err := signing.Supervise(t.Context(), program("slow", "sleep 12\nexec '"+bin+"' \"$@\""), filepath.Join(dir, "s.sock"),
		devSignerArgs("--keystore", filepath.Join(dir, "keys"), "--kek", filepath.Join(dir, "kek.bin"))...)
	if err != nil {
		t.Fatalf("a signer that takes %s to answer: %v", slow, err)
	}
	defer sup.Close()
	if time.Since(started) < slow || !sup.Client().Healthy(t.Context()) {
		t.Fatalf("signer ready after %s, healthy = %t", time.Since(started), sup.Client().Healthy(t.Context()))
	}
}

// TestSupervisorCloseLeavesLastExitQuiet proves operator diagnostics do not
// report a crash when the control plane intentionally shuts the signer child
// down through the supervisor context.
func TestSupervisorCloseLeavesLastExitQuiet(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the signer child; skipped in -short")
	}
	bin := buildSigner(t)
	dir, err := os.MkdirTemp("", "ts-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sup, err := signing.Supervise(ctx, bin, socket, devSignerArgs()...)
	if err != nil {
		t.Fatalf("Supervise: %v", err)
	}
	if c := sup.Client(); c == nil || !c.Healthy(ctx) {
		t.Fatal("signer not healthy after initial start")
	}

	sup.Close()
	if last := sup.LastExit(); !last.Empty() {
		t.Fatalf("LastExit() after graceful Close = %+v, want empty", last)
	}
}

// TestSupervisorFailsFastOnBadBinary: a binary that never becomes ready surfaces
// an error at Supervise time rather than silently retrying forever.
func TestSupervisorFailsFastOnBadBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := signing.Supervise(ctx, "/nonexistent/trstctl-signer", filepath.Join(t.TempDir(), "s.sock"))
	if err == nil {
		t.Fatal("Supervise with a nonexistent binary should return an error")
	}
	if !strings.Contains(err.Error(), "start signer") {
		t.Fatalf("Supervise error = %q, want start failure context", err)
	}
}
