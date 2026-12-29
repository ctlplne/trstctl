// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package workloadapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"trstctl.com/trstctl/internal/privatesocket"
)

// PrepareSocket makes the socket's directory an owner-only place and removes a
// stale socket.
//
// The directory mode is the actual access control on this socket. A Workload API
// endpoint is an identity oracle for every workload on the host, so the fact
// that it is 0700 and owned by the agent's user is not hygiene; it is the
// boundary that keeps an unprivileged local process from asking it questions.
//
// The operator's path is resolved once, so a link the operator wrote (such as
// /var/run to /run) still works, and then nothing under it is followed (C0274):
// every ancestor must be owned by root or the agent and closed to other users,
// an existing directory must be a real directory the agent owns (it is set to
// 0700; one owned by anyone else is refused, never changed), and only a socket
// the agent owns is removed from the socket path.
func PrepareSocket(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("workloadapi: the socket path must be absolute")
	}
	dir, name := filepath.Split(filepath.Clean(path))
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return fmt.Errorf("workloadapi: create socket directory: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return fmt.Errorf("workloadapi: resolve socket directory: %w", err)
	}
	real := filepath.Join(parent, filepath.Base(dir))
	if info, err := os.Lstat(real); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("workloadapi: socket directory %s must be a directory owned by the agent's user", real)
		}
		// #nosec G302 -- a DIRECTORY the agent owns: 0700 is the tightest mode that
		// still lets it traverse into its own runtime directory, and owner-only is
		// the access control on this endpoint (CWE-276).
		if err := os.Chmod(real, 0o700); err != nil {
			return fmt.Errorf("workloadapi: restrict socket directory: %w", err)
		}
	}
	if err := privatesocket.EnsureDirectory(real); err != nil {
		return fmt.Errorf("workloadapi: socket directory: %w", err)
	}
	sock := filepath.Join(real, name)
	// The listener binds the path as the operator wrote it.
	if err := privatesocket.CheckPathLength(path); err != nil {
		return fmt.Errorf("workloadapi: %w", err)
	}
	info, err := os.Lstat(sock)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("workloadapi: inspect socket path: %w", err)
	}
	owned, err := privatesocket.OwnedByProcess(info)
	if err != nil || !owned || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("workloadapi: %s exists and is not a socket owned by the agent's user; it is not removed", sock)
	}
	if err := os.Remove(sock); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("workloadapi: remove stale socket: %w", err)
	}
	return nil
}
