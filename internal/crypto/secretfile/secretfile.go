// SPDX-License-Identifier: BUSL-1.1

// Package secretfile loads persisted secret material from local files with
// custody checks before bytes enter process memory.
package secretfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// Load reads path after verifying the file and its parent directories are safe
// for secret material. The returned bytes belong to the caller and must be wiped
// after use.
func Load(path string) ([]byte, error) { return load(path, 0) }

func load(path string, limit int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("secretfile: path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := validateParents(path); err != nil {
		return nil, err
	}
	if err := validateFile(path, info); err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- operator-configured local secret path; parents and file mode validated above (CWE-22)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("secretfile: %s changed while opening", path)
	}
	if err := validateFile(path, opened); err != nil {
		return nil, err
	}
	if limit > 0 {
		if opened.Size() > int64(limit) {
			return nil, errors.New("secretfile: material exceeds byte bound")
		}
		raw, err := secret.ReadBounded(f, limit+1)
		if err != nil {
			return nil, err
		}
		if len(raw) > limit {
			secret.Wipe(raw)
			return nil, errors.New("secretfile: material exceeds byte bound")
		}
		return raw, nil
	}
	return io.ReadAll(f)
}

// Create writes data to a new 0600 secret file after creating and validating the
// parent directory path. It refuses to overwrite an existing file.
func Create(path string, data []byte) error {
	if path == "" {
		return errors.New("secretfile: path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := validateParents(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-configured local secret path; O_EXCL + 0600, parents validated above (CWE-22)
	if err != nil {
		return err
	}
	// POSIX mode bits do not restrict an NTFS ACL. Tighten the newly-created,
	// still-empty file before secret bytes are written; other platforms enforce
	// the equivalent owner-only mode through the same helper.
	if err := securePrivateFilePermissions(path); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	n, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return validateFile(path, info)
}

// LoadOrCreate loads an existing secret file or creates it with bytes returned
// by generate. If another process wins the create race, it validates and loads
// that file instead of truncating it.
func LoadOrCreate(path string, generate func() ([]byte, error)) ([]byte, error) {
	raw, err := Load(path)
	if err == nil {
		return raw, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	fresh, err := generate()
	if err != nil {
		return nil, err
	}
	if err := Create(path, fresh); err != nil {
		wipe(fresh)
		if errors.Is(err, fs.ErrExist) {
			return Load(path)
		}
		return nil, err
	}
	return fresh, nil
}

// ValidateFolders refuses a path whose folders another account could swap it
// in: what is read from it is then no longer what an administrator put there.
// The folders are those that the path leads to, so a caller resolves its links
// first. On Windows a folder that others may add entries to passes, because
// they cannot replace a file that is already there.
func ValidateFolders(path string) error {
	if supportsUnixModeCustody() {
		return validateParents(path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		if err := validateNonUnixFolder(dir); err != nil {
			return err
		}
		if filepath.Dir(dir) == dir {
			return nil
		}
	}
}

func validateParents(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	start, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return err
	}
	for dir := start; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("secretfile: parent %s is not a directory", dir)
		}
		if err := validateParentMode(dir, info); err != nil {
			return err
		}
		next := filepath.Dir(dir)
		if next == dir {
			return nil
		}
	}
}

func validateParentMode(path string, info os.FileInfo) error {
	if !supportsUnixModeCustody() {
		return validateNonUnixParent(path, info)
	}
	perm := info.Mode().Perm()
	if perm&0o022 != 0 {
		if isTrustedStickyParent(info) {
			return nil
		}
		return fmt.Errorf("secretfile: parent directory %s has unsafe mode %o. Remove group and other write access if this directory is dedicated to the service, or use a private location for the same key", path, perm)
	}
	own, ok := fileOwner(info)
	if !ok {
		return nil
	}
	euid := os.Geteuid()
	if own.uid != euid && own.uid != 0 {
		return fmt.Errorf("secretfile: parent directory %s owner uid %d does not match process uid %d or root", path, own.uid, euid)
	}
	return nil
}

func isTrustedStickyParent(info os.FileInfo) bool {
	if info.Mode()&os.ModeSticky == 0 {
		return false
	}
	own, ok := fileOwner(info)
	return ok && own.uid == 0
}

func validateFile(path string, info os.FileInfo) error {
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("secretfile: %s is a symlink", path)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("secretfile: %s is not a regular file", path)
	}
	if !supportsUnixModeCustody() {
		return validateNonUnixFile(path, info)
	}
	perm := mode.Perm()
	if perm&0o111 != 0 {
		return fmt.Errorf("secretfile: %s has executable mode %o", path, perm)
	}
	own, ok := fileOwner(info)
	if !ok {
		if perm&0o077 != 0 || perm&0o400 == 0 {
			return fmt.Errorf("secretfile: %s has unsafe mode %o", path, perm)
		}
		return nil
	}
	euid := os.Geteuid()
	if own.uid == euid {
		if perm&0o077 != 0 || perm&0o400 == 0 {
			return fmt.Errorf("secretfile: %s has unsafe mode %o", path, perm)
		}
		return nil
	}
	if own.uid == 0 && processHasGroup(own.gid) {
		if perm&0o027 != 0 || perm&0o040 == 0 {
			return fmt.Errorf("secretfile: %s has unsafe Kubernetes secret mode %o", path, perm)
		}
		return nil
	}
	return fmt.Errorf("secretfile: %s owner uid %d does not match process uid %d or root", path, own.uid, euid)
}

// SecurePrivateDirectory applies the platform's real owner-only custody model
// to an existing directory. On Windows that means a protected NTFS DACL, not
// Go FileMode bits.
func SecurePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("secretfile: %s is not a real directory", path)
	}
	return securePrivateDirectoryPermissions(path)
}

// SecurePrivateFile applies the platform's real owner-only custody model to an
// existing regular, non-symlink file.
func SecurePrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("secretfile: %s is not a regular non-symlink file", path)
	}
	return securePrivateFilePermissions(path)
}

// IsPrivate reports whether the platform authority permits only the owner,
// the local system, and administrators to read the named regular file.
func IsPrivate(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	return privateFilePermissions(path, info)
}

// SecurePublicFile makes a public certificate readable by local users while
// keeping mutation confined to the owner, system, and administrators.
func SecurePublicFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("secretfile: %s is not a regular non-symlink file", path)
	}
	return securePublicFilePermissions(path)
}

// PublicFileTamperSafe reports whether broad principals can read but cannot
// mutate a public certificate file.
func PublicFileTamperSafe(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	return publicFilePermissions(path, info)
}

// TamperSafeForService is PublicFileTamperSafe as a Windows service running
// as Local System sees it. An administrator's own account is trusted by
// PublicFileTamperSafe in that administrator's shell and not by the service, so
// setup asks this. Elsewhere the two are the same.
func TamperSafeForService(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	if runtime.GOOS == "windows" {
		return tamperSafeForService(path)
	}
	return publicFilePermissions(path, info)
}

func processHasGroup(gid int) bool {
	if gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
