// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"trstctl.com/trstctl/internal/connector/native/fileaccess"
)

const serviceUID, serviceGID = 4242, 4343

func ownerIDs(t *testing.T, path string) (uint32, uint32) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid
}

func serviceFiles(t *testing.T) (dir, cert, key string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("giving files to another account needs root")
	}
	dir = t.TempDir()
	cert, key = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	putFile(t, cert, 0o644)
	putFile(t, key, 0o600)
	if err := os.Chown(key, serviceUID, serviceGID); err != nil {
		t.Fatal(err)
	}
	return dir, cert, key
}

func TestReplacedKeyKeepsItsOwner(t *testing.T) {
	dir, cert, key := serviceFiles(t)
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.(*localOps).WriteFiles([]FileWrite{{Path: cert, Data: []byte(testCertificate)}, {Path: key, Data: []byte(testKey)}}); err != nil {
		t.Fatal(err)
	}
	if uid, gid := ownerIDs(t, key); uid != serviceUID || gid != serviceGID || modeOf(t, key) != 0o600 {
		t.Fatalf("key now %d:%d %04o", uid, gid, modeOf(t, key))
	}
}

// A certificate is for everybody, so its group decides nothing: only the files
// that the agent really cannot replace are refused, all in one message.
func TestPreflightNamesEveryFileThatCannotBeReplaced(t *testing.T) {
	dir, cert, key := serviceFiles(t)
	chain := filepath.Join(dir, "chain.pem")
	putFile(t, chain, 0o644)
	if err := os.Chown(chain, serviceUID, serviceGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(cert, 0, serviceGID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := dropChown(); err != nil {
			done <- err
			return
		}
		done <- PreflightServiceFiles(LocalOpsConfig{AllowedRoots: []string{dir}}, "files",
			ServiceFile{Path: cert}, ServiceFile{Path: key, Secret: true}, ServiceFile{Path: chain})
	}()
	err := <-done
	if !errors.Is(err, fileaccess.ErrOwner) || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), chain) || strings.Contains(err.Error(), cert) {
		t.Fatalf("preflight: %v", err)
	}
}

// dropChown takes the right to change owners from the calling thread.
func dropChown() error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return err
	}
	data[0].Effective &^= 1 << unix.CAP_CHOWN
	return unix.Capset(&header, &data[0])
}

// Without the right to change owners the agent replaces nothing, not even the
// certificate that it could replace.
func TestAgentWithoutTheRightToChownReplacesNothing(t *testing.T) {
	dir, cert, key := serviceFiles(t)
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		// Capabilities belong to a thread. The locked thread ends with the
		// goroutine, so no other test runs without them.
		runtime.LockOSThread()
		if err := dropChown(); err != nil {
			done <- err
			done <- err
			return
		}
		done <- PreflightServiceFiles(LocalOpsConfig{AllowedRoots: []string{dir}}, "nginx", ServiceFile{Path: cert}, ServiceFile{Path: key, Secret: true})
		batch := &localActivation{localOps: ops.(*localOps), family: "nginx"}
		err := batch.WriteFile(cert, []byte(testCertificate))
		if err == nil {
			err = batch.WriteFile(key, []byte(testKey))
		}
		if err == nil {
			err = batch.publish(context.Background())
		}
		done <- errors.Join(err, batch.finish(false))
	}()
	for _, step := range []string{"preflight", "activation"} {
		err := <-done
		if !errors.Is(err, fileaccess.ErrOwner) || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "sudo ") {
			t.Fatalf("%s: %v", step, err)
		}
	}
	for _, path := range []string{cert, key} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "previous" { // #nosec G304 -- the test reads files it made under t.TempDir (CWE-22)
			t.Fatalf("%s was changed: %q %v", path, data, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("leftovers: %v %v", entries, err)
	}
}

// A group that grants nothing does not stand in the way of an agent that owns the
// file and is not in that group.
func TestGroupWithoutRightsNeedsNoKeeping(t *testing.T) {
	_, cert, key := serviceFiles(t)
	for path, mode := range map[string]os.FileMode{cert: 0o644, key: 0o600} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal(info, err)
		}
		if err := os.Chown(path, serviceUID, 0); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		// The thread ends with the goroutine, so its identity goes with it.
		runtime.LockOSThread()
		for _, call := range []struct{ number, id uintptr }{{unix.SYS_SETGID, serviceGID}, {unix.SYS_SETUID, serviceUID}} {
			if _, _, errno := unix.RawSyscall(call.number, call.id, 0, 0); errno != 0 {
				done <- errno
				return
			}
		}
		info, err := os.Lstat(key)
		if err == nil {
			var access fileaccess.Access
			if access, err = fileaccess.For(key, nil, info, true); err == nil {
				err = access.Check()
			}
		}
		done <- err
	}()
	if err := <-done; err != nil && !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
}

func TestScrubRemovesAFileOfAnotherAccount(t *testing.T) {
	dir, _, key := serviceFiles(t)
	if err := ScrubLocalFile(LocalOpsConfig{AllowedRoots: []string{dir}}, key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key is still there: %v", err)
	}
}
