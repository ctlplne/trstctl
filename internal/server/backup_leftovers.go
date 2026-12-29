// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/internal/backup"
)

// partialBackupRemover returns the function that takes away what a failed backup
// wrote into dir, so that nothing that looks like a backup is left. It removes
// only what was not there before. A folder that holds a backup already is
// refused: a second run would write over the first one's files.
func partialBackupRemover(dir string) (func() error, error) {
	if _, err := os.Lstat(filepath.Join(dir, backup.FullManifestName)); err == nil {
		return nil, fmt.Errorf("full backup: %s holds a backup already; name a new folder, or end the name with a slash to make a new set inside it", dir)
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return func() error { return os.RemoveAll(dir) }, nil // #nosec G703 -- the backup folder that this run creates (CWE-22)
	}
	if err != nil {
		return nil, fmt.Errorf("full backup: read %s: %w", dir, err)
	}
	before := make(map[string]bool, len(entries))
	for _, entry := range entries {
		before[entry.Name()] = true
	}
	return func() error {
		now, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var errs []error
		for _, entry := range now {
			if !before[entry.Name()] {
				errs = append(errs, os.RemoveAll(filepath.Join(dir, entry.Name()))) // #nosec G703 -- an entry that this run wrote into the backup folder (CWE-22)
			}
		}
		return errors.Join(errs...)
	}, nil
}
