// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package upgradeguard

import (
	"fmt"
	"os"
	"syscall"
)

const windowsHost = false

func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed names under the upgrade folders; links are refused (CWE-22)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

func replaceFile(src, dst string) error { return os.Rename(src, dst) }

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the parent of a file just written (CWE-22)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// ownedByAdministrator refuses a consent file that somebody without
// administrator rights could have written. A process without root also accepts
// its own file, which is how a foreground agent is consented to by its user.
func ownedByAdministrator(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("others may write it; run: chmod 0644 %s", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("it belongs to another account than root; run: chown root %s", path)
	}
	return nil
}

// checkKeyFile holds the owner's publisher key to the same rule as the consent
// file.
func checkKeyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := ownedByAdministrator(path, info); err != nil {
		return fmt.Errorf("%s is not used: %w", path, err)
	}
	return nil
}

// checkKeyFileForService adds nothing here: the service and the guard take a
// file of root, as checkKeyFile does when setup runs as root.
func checkKeyFileForService(path string) error { return checkKeyFile(path) }
