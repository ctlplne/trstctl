// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package connector

import (
	"os"
	"path/filepath"
	"syscall"
)

// administratorOnly says whether only root can have made the link at path, or
// put another in its place: root owns it, and root alone may write each folder
// that holds it.
func administratorOnly(path string) bool {
	for first := true; ; first = false {
		info, err := os.Lstat(path)
		if err != nil {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || !first && info.Mode().Perm()&0o022 != 0 {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return true
		}
		path = parent
	}
}
