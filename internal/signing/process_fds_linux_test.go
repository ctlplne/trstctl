// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package signing

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestProcessFDHardenedChildGrowthAndRelease(t *testing.T) {
	if os.Geteuid() == 0 {
		runProcessFDProofUnprivileged(t)
		return
	}
	assertProcessFDObserverUnprivileged(t)
	dir, err := os.MkdirTemp("/tmp", "sfd-child-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestProcessFDHardenedChildHelper$", "--", "signer-fd-child", socket) // #nosec G204 -- exact owned test binary and fixed helper selector (CWE-78)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		_ = input.Close()
		cancel()
		if !waited {
			_ = cmd.Wait()
		}
	})
	lines := bufio.NewReader(output)
	expect := func(want string) {
		t.Helper()
		got, err := lines.ReadString('\n')
		if err != nil || strings.TrimSpace(got) != want {
			t.Fatalf("helper response=%q err=%v, want %q", got, err, want)
		}
	}
	expect("ready")
	client, err := DialReady(ctx, socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	observe := func() int {
		t.Helper()
		sample, err := client.ProcessFDCount(ctx)
		if err != nil || sample.PID != cmd.Process.Pid || sample.OpenFDs <= 0 {
			t.Fatalf("hardened child observation=%v err=%v", sample, err)
		}
		return sample.OpenFDs
	}
	before := observe()
	if _, err := io.WriteString(input, "open\n"); err != nil {
		t.Fatal(err)
	}
	expect("opened")
	held := observe()
	if held-before != 32 {
		t.Fatalf("hardened child missed owned descriptors: before=%d held=%d", before, held)
	}
	if _, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", cmd.Process.Pid)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("protected child descriptor directory visible to parent: err=%v", err)
	}
	if _, err := io.WriteString(input, "close\n"); err != nil {
		t.Fatal(err)
	}
	expect("closed")
	released := observe()
	if released != before {
		t.Fatalf("descriptor release or observer close failed: before=%d held=%d released=%d", before, held, released)
	}
	t.Logf("UNPRIVILEGED_SIGNER_FD_PROOF uid=%d counts=%d->%d->%d parent_permission_denied", os.Geteuid(), before, held, released)
	_ = input.Close()
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
}

// Root can legitimately enumerate another process's descriptor names. Run the
// complete observer/child journey as an ordinary UID, rather than assuming the
// outer runner has the production actor's privileges. No failure becomes a skip.
func runProcessFDProofUnprivileged(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = executable.Close() }()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "-test.run=^TestProcessFDHardenedChildGrowthAndRelease$", "-test.v")
	cmd.ExtraFiles = []*os.File{executable}
	cmd.Dir = "/tmp"
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "UNPRIVILEGED_SIGNER_FD_PROOF uid=65534") {
		t.Fatalf("unprivileged observer fixture did not prove the journey: err=%v output=%s", err, output)
	}
	t.Logf("root runner delegated the full proof to UID/GID 65534: %s", output)
}

func assertProcessFDObserverUnprivileged(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Fatal("the descriptor-denial observer must have a nonzero real and effective UID")
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var capabilities [2]unix.CapUserData
	if err := unix.Capget(&header, &capabilities[0]); err != nil {
		t.Fatalf("cannot verify observer capabilities: %v", err)
	}
	for _, capability := range capabilities {
		if capability.Effective != 0 || capability.Permitted != 0 || capability.Inheritable != 0 {
			t.Fatal("the descriptor-denial observer must have empty capability sets")
		}
	}
}

// The test binary is only a transport fixture. Product-binary dependency and
// packaged Linux validation remain separate required controls.
func TestProcessFDHardenedChildHelper(t *testing.T) {
	marker := slices.Index(os.Args, "--")
	if marker < 0 || len(os.Args) != marker+3 || os.Args[marker+1] != "signer-fd-child" {
		return
	}
	if err := Harden(); err != nil {
		os.Exit(2)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ServeServer(ctx, os.Args[marker+2], NewServer()) }()
	fmt.Println("ready")
	var held []*os.File
	commands := bufio.NewScanner(os.Stdin)
	for commands.Scan() {
		switch commands.Text() {
		case "open":
			if len(held) != 0 {
				os.Exit(3)
			}
			for range 32 {
				file, err := os.Open(os.DevNull)
				if err != nil {
					os.Exit(4)
				}
				held = append(held, file)
			}
			fmt.Println("opened")
		case "close":
			for _, file := range held {
				if err := file.Close(); err != nil {
					os.Exit(5)
				}
			}
			held = nil
			fmt.Println("closed")
		default:
			os.Exit(6)
		}
	}
	cancel()
	if commands.Err() != nil || <-served != nil {
		os.Exit(7)
	}
	os.Exit(0)
}
