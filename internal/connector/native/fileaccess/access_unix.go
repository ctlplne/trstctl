// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package fileaccess

import (
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"
)

type owner struct {
	known    bool
	uid, gid int
	acl      []byte
}

func ownerOf(prior *os.File, info os.FileInfo) (owner, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return owner{}, nil
	}
	result := owner{known: true, uid: int(st.Uid), gid: int(st.Gid)}
	if prior == nil {
		return result, nil
	}
	acl, err := readACL(prior)
	result.acl = acl
	return result, err
}

// Check reports, without writing anything, whether this process may give a new
// file the owner and group of the old one.
func (a Access) Check() error {
	if !a.owner.known || mayChown() {
		return nil
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	member := a.owner.gid == os.Getegid() || slices.Contains(groups, a.owner.gid)
	if a.owner.uid == os.Geteuid() && (member || !a.groupMatters()) {
		return nil
	}
	return a.ownerError()
}

// groupMatters reports whether the group of the old file decides who may use it:
// with no access list and the same rights for the group as for everybody, it
// does not.
func (a Access) groupMatters() bool {
	return len(a.owner.acl) > 0 || (a.mode>>3)&7 != a.mode&7
}

// Apply gives the staged file its access. The group and the permissions are set
// while the process still owns the file, and the owner last, so that no
// capability beyond the right to change the owner is needed.
func (a Access) Apply(f *os.File) error {
	if err := a.Check(); err != nil {
		return err
	}
	if a.owner.known {
		if err := writeACL(f, a.owner.acl); err != nil {
			return fmt.Errorf("fileaccess: copy the access list of %q: %w", a.path, err)
		}
		if err := f.Chown(-1, a.owner.gid); err != nil && a.groupMatters() {
			return fmt.Errorf("%w: %w", a.ownerError(), err)
		}
	}
	if err := f.Chmod(a.mode); err != nil {
		return err
	}
	if a.owner.known && a.owner.uid != os.Geteuid() {
		if err := f.Chown(a.owner.uid, -1); err != nil {
			return fmt.Errorf("%w: %w", a.ownerError(), err)
		}
	}
	return nil
}

func userName(uid int) string {
	if found, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return found.Username
	}
	return strconv.Itoa(uid)
}

func groupName(gid int) string {
	if found, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil {
		return found.Name
	}
	return strconv.Itoa(gid)
}
