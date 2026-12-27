// SPDX-License-Identifier: BUSL-1.1

package fileaccess

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const accessACL = "system.posix_acl_access"

// mayChown reports whether the process holds CAP_CHOWN. A root service whose
// unit leaves it out may not change a file's owner.
func mayChown() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return false
	}
	return data[0].Effective&(1<<unix.CAP_CHOWN) != 0
}

func readACL(f *os.File) ([]byte, error) {
	buffer := make([]byte, 64<<10)
	n, err := unix.Fgetxattr(int(f.Fd()), accessACL, buffer)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return buffer[:n], nil
}

// writeACL gives f exactly the access list of the old file, also none, whatever
// the directory's default list gave it.
func writeACL(f *os.File, acl []byte) error {
	if len(acl) > 0 {
		return unix.Fsetxattr(int(f.Fd()), accessACL, acl, 0)
	}
	err := unix.Fremovexattr(int(f.Fd()), accessACL)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	return err
}
