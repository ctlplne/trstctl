// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package hostadmin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privatesocket"
)

// Path resolves an existing embedded store, including the OS's /var alias on
// macOS. A long installation path uses a short private directory keyed by the
// canonical store path so two installations never share a listener.
func Path(storeDir string) (string, error) {
	if storeDir == "" {
		return "", nil
	}
	dir, err := filepath.Abs(storeDir)
	if err != nil {
		return "", err
	}
	// Darwin exposes these system-owned directories through fixed aliases.
	// Do not resolve arbitrary symlinks in an installation path.
	if runtime.GOOS == "darwin" {
		for _, alias := range []string{"/var", "/tmp"} {
			if dir == alias || strings.HasPrefix(dir, alias+"/") {
				dir = "/private" + dir
				break
			}
		}
	}
	err = privatesocket.VerifyLocation(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "host-admin", socketName)
	if len(p) <= 100 {
		return p, nil
	}
	base := "/tmp"
	if runtime.GOOS == "darwin" {
		base = "/private/tmp"
	}
	name := "trstctl-admin-" + strconv.Itoa(os.Geteuid()) + "-" + crypto.SHA256Hex([]byte(dir))[:32]
	return filepath.Join(base, name, socketName), nil
}

const socketName = "admin.sock"

func openSocketDirectory(path string) (*os.Root, error) {
	dir := filepath.Dir(path)
	if filepath.Join(dir, socketName) != path {
		return nil, errors.New("invalid host admin socket name")
	}
	if err := privatesocket.CheckDirectory(dir); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

func checkSocket(path string) error {
	root, err := openSocketDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(socketName)
	if err != nil {
		return err
	}
	owner, err := privatesocket.OwnedByProcess(info)
	if err != nil || !owner || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		return errors.New("host admin socket must be owned by this user and have mode 0600")
	}
	return nil
}

func sameUser(c net.Conn) bool {
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	verified := false
	err = raw.Control(func(fd uintptr) {
		uid, peerErr := peerUID(int(fd))
		verified = peerErr == nil && int64(uid) == int64(os.Geteuid())
	})
	return err == nil && verified
}

// lockListener verifies the file behind the descriptor before taking its lock.
// The enclosing directory was verified by the caller.
func lockListener(dir string, create bool) (int, error) {
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if create {
		flags |= unix.O_CREAT
	}
	fd, err := unix.Open(filepath.Join(dir, "listener.lock"), flags, 0600)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil {
		if int(st.Uid) != os.Geteuid() || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 {
			err = errors.New("host admin lock must be a private file owned by this user")
		}
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// A refused connection before any command bytes are sent may come from a
// service that exited without unlinking its socket. Only a free custody lock
// and a second refusal establish that the stopped-install path is available.
func stoppedAfterRefusal(path string, connectErr error) bool {
	if !errors.Is(connectErr, unix.ECONNREFUSED) {
		return false
	}
	if err := privatesocket.CheckDirectory(filepath.Dir(path)); err != nil {
		return false
	}
	fd, err := lockListener(filepath.Dir(path), false)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	if err = checkSocket(path); err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return false
	}
	return errors.Is(err, unix.ECONNREFUSED)
}

// Listen allows at most four simultaneous host commands. Its close function
// drains all owned workers before the service releases its signer and store.
func Listen(ctx context.Context, path string, handler Handler) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	dir := filepath.Dir(path)
	if filepath.Join(dir, socketName) != path {
		return nil, errors.New("invalid host admin socket name")
	}
	if err := privatesocket.EnsureDirectory(dir); err != nil {
		return nil, err
	}
	root, err := openSocketDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	address := filepath.Join(root.Name(), socketName)
	fd, err := lockListener(dir, true)
	if err != nil {
		return nil, err
	}
	locked := false
	defer func() {
		if !locked {
			_ = unix.Close(fd)
		}
	}()
	if err = checkSocket(path); err == nil {
		// An existing service may predate the lock file. Only a refused
		// connection proves its listener is gone. A slow service stays put.
		dial := net.Dialer{Timeout: time.Second}
		c, probeErr := dial.DialContext(ctx, "unix", address)
		if probeErr == nil {
			_ = c.Close()
			return nil, errors.New("host admin socket already has a listener")
		}
		if !errors.Is(probeErr, unix.ECONNREFUSED) {
			return nil, fmt.Errorf("check existing host admin listener: %w", probeErr)
		}
		if err = root.Remove(socketName); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Before chmod, the 0700 parent already excludes every other uid.
	if err = root.Chmod(socketName, 0o600); err == nil {
		err = checkSocket(path)
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	done := make(chan struct{})
	slots := make(chan struct{}, 4)
	go func() {
		defer close(done)
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				workers.Add(1)
				go func() { defer workers.Done(); defer func() { <-slots }(); serveConnection(run, c, handler) }()
			default:
				_ = c.Close()
			}
		}
	}()
	locked = true
	var stop sync.Once
	return func() { stop.Do(func() { cancel(); _ = ln.Close(); <-done; workers.Wait(); _ = unix.Close(fd) }) }, nil
}
