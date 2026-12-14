// SPDX-License-Identifier: BUSL-1.1

package secretfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// CheckDestination checks the existing part of a LoadOrCreate path without
// creating directories, opening the file, or reading its contents. The real
// load or create must still repeat all custody checks at the time of use.
func CheckDestination(path string) error {
	if path == "" {
		return errors.New("secretfile: path is required")
	}
	info, err := os.Lstat(path)
	if err == nil {
		if err := validateParents(path); err != nil {
			return err
		}
		return validateFile(path, info)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Missing private subdirectories are normal during first boot. Stop at
	// the first existing parent, including a symlink, and apply the same
	// resolved-parent policy used to create a file there.
	for {
		dir := filepath.Dir(path)
		if _, err := os.Lstat(dir); err == nil {
			return validateParents(path)
		} else if !errors.Is(err, fs.ErrNotExist) || dir == path {
			return err
		}
		path = dir
	}
}
