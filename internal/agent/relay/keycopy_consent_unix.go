// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"trstctl.com/trstctl/internal/connector/native/fileaccess"
)

// profileAdministrator is the account that may hold a permission to copy keys:
// root. Tests, which cannot make a file of root, add their own.
var profileAdministrators = []uint32{0}

// requireAdministratorOnlyFile checks that only root can change the file, and
// that nobody else can put another file in its place: every folder above it is
// root's and closed to others, or sticky.
func requireAdministratorOnlyFile(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for _, link := range []string{path, resolved} {
		for current, isFile := link, true; ; current, isFile = filepath.Dir(current), false {
			info, err := os.Lstat(current)
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("the owner of %s cannot be read", current)
			}
			if !administratorOwns(stat.Uid) {
				return fmt.Errorf("%s belongs to user %d; give it to root (sudo chown root %s)", current, stat.Uid, fileaccess.ShellWord(current))
			}
			// A link's own mode says nothing; its folder protects it.
			sticky := !isFile && info.Mode()&os.ModeSticky != 0
			if info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o022 != 0 && !sticky {
				return fmt.Errorf("%s may be changed by other accounts (mode %04o); run sudo chmod go-w %s", current, info.Mode().Perm(), fileaccess.ShellWord(current))
			}
			if parent := filepath.Dir(current); parent == current {
				break
			}
		}
	}
	return nil
}

func administratorOwns(uid uint32) bool {
	for _, allowed := range profileAdministrators {
		if uid == allowed {
			return true
		}
	}
	return false
}
