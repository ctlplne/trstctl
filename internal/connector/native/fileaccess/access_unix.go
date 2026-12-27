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

type ownerError struct{ message string }

func (e ownerError) Error() string        { return e.message }
func (e ownerError) Is(target error) bool { return target == ErrOwner }

// ownerError says what is in the way and what to do. The agent has changed
// nothing when it is returned.
func (a Access) ownerError() error {
	self := userName(os.Geteuid())
	remedy := fmt.Sprintf("Either give the file to the agent once, if its service can still read it then (sudo chown %s %s), or run the agent as root (sudo /usr/lib/trstctl-agent/enable-root)", self, a.path)
	if a.owner.uid == os.Geteuid() {
		remedy = fmt.Sprintf("Add the agent to that group (sudo usermod -a -G %s %s), then restart the agent", groupName(a.owner.gid), self)
	}
	return ownerError{fmt.Sprintf("%q is not replaced: it belongs to %s:%s (mode %04o) and the agent runs as %s, which may not give a new file that owner and group, so the service that reads it could lose it. %s",
		a.path, userName(a.owner.uid), groupName(a.owner.gid), a.mode|a.narrowed, self, remedy)}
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
