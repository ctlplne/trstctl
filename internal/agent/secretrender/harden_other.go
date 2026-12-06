// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package secretrender

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// rootAgent reports whether the renderer runs as root; a test stands in for it.
var rootAgent = func() bool { return os.Geteuid() == 0 }

// trustedOwner reports whether a directory owner may sit above a destination
// a root renderer writes; a test widens it to its own user.
var trustedOwner = func(uid uint32) bool { return uid == 0 }

// readPIDFile reads the process ID a reload signal goes to (C0266). The file is
// opened without following a symlink and must be a regular file that only root
// or the agent's own user owns and that no group or other user can write, so an
// application user cannot point a privileged agent at another process.
func readPIDFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-configured pid file, opened with O_NOFOLLOW (CWE-22)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok {
		return nil, errors.New("secretrender: the pid file is not a regular file")
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("secretrender: the pid file is owned by user %d; it must be owned by root or the agent's user", st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("secretrender: the pid file is writable by its group or others")
	}
	return io.ReadAll(io.LimitReader(f, 64))
}

// checkedDestinationDir refuses, for a root renderer, a destination whose
// directory sits below an ancestor another user owns or can change (C0267).
// Create, chown, rename and unlink resolve the directory by name, so a user who
// controls an ancestor could redirect them with a symlink. The directory is
// resolved once; every ancestor above the destination's own directory must be
// owned by root (or a trusted owner) and not writable by group or others, unless
// sticky. The destination's own directory may belong to the application.
// It returns the directory it walked, with every symlink resolved; that is
// empty when nothing was checked.
func checkedDestinationDir(destination string) (string, error) {
	if !rootAgent() {
		return "", nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(filepath.Clean(destination)))
	if err != nil {
		return "", err
	}
	for anc := filepath.Dir(dir); ; anc = filepath.Dir(anc) {
		fi, err := os.Lstat(anc)
		if err != nil {
			return "", err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.IsDir() {
			return "", fmt.Errorf("secretrender: %s is not a directory", anc)
		}
		if !trustedOwner(st.Uid) {
			return "", fmt.Errorf("secretrender: %s, above the destination %s, is owned by user %d; a root renderer needs every ancestor directory owned by root", anc, destination, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return "", fmt.Errorf("secretrender: %s, above the destination %s, is writable by its group or others", anc, destination)
		}
		if anc == filepath.Dir(anc) {
			return dir, nil
		}
	}
}

// openDestinationDir opens the destination's directory once, so the create,
// chown, rename and unlink that follow act inside that directory whatever
// happens to the names that led to it (C0267).
//
// For a root renderer the order matters. The directory is opened first, the
// ancestors are checked second, and the checked directory must then be the one
// already open. Trusted ancestors cannot be changed by another user, so a
// directory that passes was not swapped in between the check and the use: it
// was open before the check began.
func openDestinationDir(destination string) (*os.Root, error) {
	root, err := os.OpenRoot(filepath.Dir(filepath.Clean(destination)))
	if err != nil {
		return nil, err
	}
	walked, err := checkedDestinationDir(destination)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	if walked == "" {
		return root, nil
	}
	checked, err := os.Lstat(walked)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	if !os.SameFile(checked, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("secretrender: the directory of %s changed while it was being checked", destination)
	}
	return root, nil
}
