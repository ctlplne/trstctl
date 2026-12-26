// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func sameFileOwner(a, b os.FileInfo) bool {
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid
}

// suggestedGID is the group of the file that is there now, when a profile may
// name it: root's group is never one.
func suggestedGID(info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Gid != 0 {
		return strconv.FormatUint(uint64(st.Gid), 10)
	}
	return "<the service's group id>"
}

// The open staging descriptor still has mode 0600. Never broaden an
// inherited ACL mask when enabling the owning group's read bit.
func grantServiceRead(f *os.File, gid int) error {
	if _, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) {
		if err != nil {
			return err
		}
		return errors.New("the destination inherits an extended access ACL. Use a dedicated service directory without a default ACL")
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if int64(st.Gid) != int64(gid) {
		if err := f.Chown(-1, gid); err != nil {
			return err
		}
	}
	if err := f.Chmod(0o640); err != nil {
		return err
	}
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if int64(st.Gid) != int64(gid) || st.Mode&0o7777 != 0o640 || int64(st.Uid) != int64(os.Geteuid()) {
		return errors.New("service group, owner or permissions did not match the configured policy")
	}
	return nil
}
