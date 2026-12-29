// SPDX-License-Identifier: BUSL-1.1

// Package privatesocket validates directories used for local identity sockets.
// The directory is the access boundary while a Unix socket is being bound.
package privatesocket

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// maxPath is the longest socket path this system binds: the kernel's address
// field without its closing NUL (103 bytes on macOS, 107 on Linux).
const maxPath = len(syscall.RawSockaddrUnix{}.Path) - 1

// CheckPathLength refuses a socket path the kernel cannot bind. Binding it
// fails with only "invalid argument", and only when the listener starts.
func CheckPathLength(path string) error {
	if len(path) > maxPath {
		return fmt.Errorf("socket path is %d bytes long and this system allows at most %d: choose a shorter path", len(path), maxPath)
	}
	return nil
}

// EnsureDirectory creates one missing socket directory with mode 0700, or
// verifies an existing one. It never changes permissions on an existing path.
// Every ancestor must be owned by root or this process and must prevent other
// users from replacing the next path component. A root-owned sticky directory
// such as the system temporary directory can safely contain a private child.
func EnsureDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("socket directory must be an absolute clean path")
	}
	parent := filepath.Dir(dir)
	if err := verifyAncestors(parent); err != nil {
		return err
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create socket directory: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect socket directory: %w", err)
	}
	return checkPrivateDirectory(dir)
}

// CheckDirectory verifies the private socket directory without creating it.
// A missing path is returned only after every existing ancestor was validated.
func CheckDirectory(dir string) error {
	return checkDirectory(dir, false)
}

// CheckDirectoryOrParent checks the same boundary as EnsureDirectory without
// creating anything. Only the last directory may be missing.
func CheckDirectoryOrParent(dir string) error {
	return checkDirectory(dir, true)
}

func checkDirectory(dir string, allowMissing bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("socket directory must be an absolute clean path")
	}
	if err := verifyAncestors(filepath.Dir(dir)); err != nil {
		return err
	}
	err := checkPrivateDirectory(dir)
	if allowMissing && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func checkPrivateDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect socket directory: %w", err)
	}
	uid, err := ownerUID(info)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || uid != os.Geteuid() {
		return fmt.Errorf("socket directory must be a 0700 directory owned by this process: %s", dir)
	}
	return nil
}

// OwnedByProcess reports whether an existing socket path belongs to the uid
// that will serve it. A platform without a verifiable Unix uid fails closed.
func OwnedByProcess(info os.FileInfo) (bool, error) {
	uid, err := ownerUID(info)
	return uid == os.Geteuid(), err
}

// VerifyLocation verifies every existing component from the root to dir.
// It permits a trusted public ancestor, but never a symlink or a directory
// in which another user can replace a child owned by the current process.
func VerifyLocation(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("socket location must be an absolute clean path")
	}
	return verifyAncestors(dir)
}

func verifyAncestors(dir string) error {
	if parent := filepath.Dir(dir); parent != dir {
		if err := verifyAncestors(parent); err != nil {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect socket directory ancestor %s: %w", dir, err)
	}
	uid, err := ownerUID(info)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return fmt.Errorf("socket directory ancestor is not trusted: %s is a symbolic link; write its real path, %s", dir, real)
		}
	}
	if !info.IsDir() || (uid != 0 && uid != os.Geteuid()) {
		return fmt.Errorf("socket directory ancestor is not trusted: %s", dir)
	}
	if info.Mode().Perm()&0o022 != 0 && (info.Mode()&os.ModeSticky == 0 || uid != 0) {
		return fmt.Errorf("socket directory ancestor is writable by another user: %s", dir)
	}
	return nil
}
