// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package upgradeguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const windowsHost = true

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path) // #nosec G304 -- fixed names under the upgrade folders (CWE-22)
}

// replaceFile moves a running program aside first: Windows allows renaming it,
// not writing over it.
func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	old := dst + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		old = dst + ".older"
		_ = os.Remove(old)
	}
	if err := os.Rename(dst, old); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	return nil
}

func syncDir(string) error { return nil }

// ownedByAdministrator relies on the folder's access list, which the installer
// restricts to Administrators and Local System.
func ownedByAdministrator(string, os.FileInfo) error { return nil }

// checkKeyFile refuses a publisher key that another account than
// Administrators, Local System or the one running this may change. It may lie
// anywhere, so its own access list is read.
func checkKeyFile(path string) error { return keyFileVerdict(path, secretfile.PublicFileTamperSafe) }

// checkKeyFileForService leaves out the account running this: setup runs as an
// administrator, and the service that reads the key later runs as Local System.
func checkKeyFileForService(path string) error {
	return keyFileVerdict(path, secretfile.TamperSafeForService)
}

func keyFileVerdict(path string, check func(string) (bool, error)) error {
	safe, err := check(path)
	if err != nil {
		return err
	}
	if !safe {
		return fmt.Errorf("%s is not used: an account other than Administrators and Local System owns it or may write it; run: "+
			"icacls \"%s\" /setowner *S-1-5-32-544 and then icacls \"%s\" /inheritance:r /grant:r *S-1-5-32-544:F *S-1-5-18:F", path, path, path)
	}
	return nil
}
