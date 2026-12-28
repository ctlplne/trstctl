// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package upgradeguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const windowsHost = true

// openRegular opens the file that path names and never the one that a link
// there leads to.
func openRegular(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(handle), path)
	var data windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &data); err != nil ||
		data.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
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

// ownedByAdministrator refuses an open file that another account than
// Administrators, Local System or the one running this owns or may change. An
// ordinary account may add files to a new folder under ProgramData, so the
// folder's list says nothing about who made this one.
func ownedByAdministrator(f *os.File, path string) error {
	safe, err := secretfile.OpenFileTamperSafe(f)
	if err != nil {
		return err
	}
	if !safe {
		return notAdministrators(path)
	}
	return nil
}

// checkKeyFileForService leaves out the account running this: setup runs as an
// administrator, and the service that reads the key later runs as Local System.
func checkKeyFileForService(path string) error {
	f, err := openAdministratorFile(path)
	if err != nil {
		return err
	}
	_ = f.Close()
	safe, err := secretfile.TamperSafeForService(path)
	if err != nil {
		return err
	}
	if !safe {
		return notAdministrators(path)
	}
	return nil
}

func notAdministrators(path string) error {
	return fmt.Errorf("an account other than Administrators and Local System owns it or may write it; run: "+
		"icacls \"%s\" /setowner *S-1-5-32-544 and then icacls \"%s\" /inheritance:r /grant:r *S-1-5-32-544:F *S-1-5-18:F *S-1-5-32-545:R", path, path)
}

func shareWithServices(path string) error { return secretfile.ShareWithServices(path) }
