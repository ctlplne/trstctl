// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package hostadmin

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostAdminChecksSocketCustodyAndDoesNotResubmit(t *testing.T) {
	store, err := os.MkdirTemp("", "host-store-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(store) })
	path, err := Path(store)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Operation: "reset", Username: "first-admin"}
	if live, err := Call(t.Context(), path, req, nil); err != nil || live {
		t.Fatalf("missing endpoint live=%v err=%v", live, err)
	}
	var calls atomic.Int32
	want := []byte{0, 1, 2, 0xff}
	stop, err := Listen(t.Context(), path, func(_ context.Context, in Request) (Metadata, []byte, error) {
		calls.Add(1)
		if in.Operation != req.Operation || in.Username != req.Username {
			return Metadata{}, nil, errors.New("unexpected command")
		}
		return Metadata{Fingerprint: "public"}, bytes.Clone(want), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if _, err := Listen(t.Context(), path, func(context.Context, Request) (Metadata, []byte, error) { return Metadata{}, nil, nil }); err == nil {
		t.Fatal("duplicate listener replaced the service")
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", info, err)
	}
	if live, err := Call(t.Context(), path, req, func(h Metadata, b []byte) error {
		if h.Fingerprint != "public" || !bytes.Equal(b, want) {
			t.Fatal("incomplete command result")
		}
		return nil
	}); err != nil || !live {
		t.Fatalf("local call: %v %v", live, err)
	}
	fixtureRoot, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fixtureRoot.Close() }()
	if err := fixtureRoot.Chmod(socketName, 0o660); err != nil {
		t.Fatal(err)
	}
	if live, err := Call(t.Context(), path, req, nil); err == nil || !live {
		t.Fatalf("loose socket fell back: %v %v", live, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("unverified request invoked handler; count=%d", calls.Load())
	}
	stop()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("listener path still present", err)
	}
}
func TestHostAdminUncertainReplyNeverFallsBack(t *testing.T) {
	dir, err := os.MkdirTemp("", "host-fail-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "admin.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	requests := make(chan Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		var req requestFrame
		if readHeader(c, &req) == nil {
			requests <- req.Request
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	live, err := Call(ctx, path, Request{Operation: "enable"}, nil)
	if !live || err == nil || !strings.Contains(err.Error(), "reply unavailable") {
		t.Fatalf("uncertain command: live=%v err=%v", live, err)
	}
	select {
	case req := <-requests:
		if req.Operation != "enable" {
			t.Fatal(req)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the command")
	}
}

func TestHostAdminRefusesBusySocketWithoutOurLock(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path, err := Path(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	existing, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = existing.Close() }()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	stop, err := Listen(t.Context(), path, nil)
	if err == nil {
		stop()
		t.Fatal("listener replaced an active socket")
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatalf("original listener lost: %v", err)
	}
	_ = c.Close()
}

func TestHostAdminMissingSocketChecksParentBeforeOfflineFallback(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(dir, "host-admin")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fixtureRoot.Close() }()
	if err := fixtureRoot.Chmod("host-admin", 0755); err != nil {
		t.Fatal(err)
	}
	available, err := Call(t.Context(), filepath.Join(parent, "admin.sock"), Request{Operation: "enable"}, nil)
	if !available || err == nil {
		t.Fatal("a directory with unsafe permissions allowed offline fallback")
	}
}

func TestHostAdminRejectsAmbiguousStoreLocation(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{alias, filepath.Join(alias, "missing")} {
		if _, err := Path(path); err == nil {
			t.Fatal("accepted ambiguous store path", path)
		}
	}
}

// Exit without a graceful listener shutdown, as a killed service would. The
// kernel releases its file lock but the socket filename remains on disk.
func TestHostAdminOfflineRecoveryAfterListenerProcessExit(t *testing.T) {
	const key = "TRSTCTL_TEST_CRASH_LISTENER"
	if path := os.Getenv(key); path != "" {
		if _, err := Listen(t.Context(), path, nil); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	store, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path, err := Path(store)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Only the current test executable is reachable through this private
	// working directory. The helper path and its invocation are constant.
	helperDir := t.TempDir()
	if err := os.Symlink(exe, filepath.Join(helperDir, "crash.test")); err != nil {
		t.Fatal(err)
	}
	helper := exec.CommandContext(t.Context(), "./crash.test", "-test.run=^TestHostAdminOfflineRecoveryAfterListenerProcessExit$")
	helper.Dir = helperDir
	helper.Env = append(os.Environ(), key+"="+path)
	if out, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("listener process: %s %v", out, err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("stale socket missing", err)
	}
	live, err := Call(t.Context(), path, Request{Operation: LocalEnable}, nil)
	if err != nil || live {
		t.Fatalf("stopped service blocks host recovery: available=%t error=%v", live, err)
	}
}
