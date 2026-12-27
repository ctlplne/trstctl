// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

// A delivery writes each file beside its place first, and keeps the file that it
// replaces under a second name until the change is complete. A crash in between
// leaves those hidden files, with a new or an old private key in them, and no
// later delivery uses them.

// maxLeftoverWalk bounds how many entries of an approved root are looked at.
const maxLeftoverWalk = 200000

func isStagedLeftover(name string) bool {
	for _, prefix := range []string{".trstctl-credential-", ".trstctl-previous-"} {
		if id, ok := strings.CutPrefix(name, prefix); ok {
			_, err := uuid.Parse(id)
			return err == nil
		}
	}
	return false
}

// RemoveStagedLeftovers removes the leftovers of interrupted deliveries under every
// approved root, wiped first. It is for the start of an agent, before any delivery
// runs. It returns how many it removed.
func RemoveStagedLeftovers(cfg LocalOpsConfig) (int, error) {
	removed, seen := 0, 0
	var errs []error
	for _, root := range cfg.AllowedRoots {
		handle, err := os.OpenRoot(root)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		err = fs.WalkDir(handle.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
			seen++
			if seen > maxLeftoverWalk {
				return fs.SkipAll
			}
			// A folder that the agent may not read holds nothing that it wrote.
			if walkErr != nil || entry.IsDir() || !isStagedLeftover(entry.Name()) {
				return nil
			}
			done, err := wipeLeftover(handle, filepath.FromSlash(name))
			if done {
				removed++
			}
			errs = append(errs, err)
			return nil
		})
		errs = append(errs, err, handle.Close())
	}
	return removed, errors.Join(errs...)
}

// RemoveStagedLeftoversBeside removes the leftovers in the folders of paths that
// are older than age, so that a delivery that runs now keeps its staged files.
func RemoveStagedLeftoversBeside(cfg LocalOpsConfig, paths []string, age time.Duration) error {
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops, ok := raw.(*localOps)
	if !ok {
		return errors.New("connector: local removal boundary is unavailable")
	}
	var errs []error
	for _, beside := range paths {
		if beside == "" {
			continue
		}
		clean, err := ops.allowedPath(beside)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		handle, rel, err := ops.openConfined(clean)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		folder := filepath.Dir(rel)
		entries, err := fs.ReadDir(handle.FS(), filepath.ToSlash(folder))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil || !isStagedLeftover(entry.Name()) || time.Since(info.ModTime()) < age {
				continue
			}
			_, err = wipeLeftover(handle, path.Join(filepath.ToSlash(folder), entry.Name()))
			errs = append(errs, err)
		}
		errs = append(errs, handle.Close())
	}
	return errors.Join(errs...)
}

// wipeLeftover overwrites and removes one leftover. A kept previous file is a
// second name of the file that was live then: where that file still has another
// name in the folder, only the second name goes, and the live file keeps its bytes.
func wipeLeftover(root *os.Root, name string) (bool, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	shared, err := hasOtherName(root, name, info)
	if err != nil {
		return false, err
	}
	if !shared {
		if err := zeroFile(root, name, info.Size()); err != nil {
			return false, err
		}
	}
	if err := root.Remove(name); err != nil {
		return false, err
	}
	return true, nil
}

func hasOtherName(root *os.Root, name string, info os.FileInfo) (bool, error) {
	folder := filepath.ToSlash(filepath.Dir(name))
	entries, err := fs.ReadDir(root.FS(), folder)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.Name() == filepath.Base(name) || isStagedLeftover(entry.Name()) {
			continue
		}
		other, err := entry.Info()
		if err == nil && os.SameFile(info, other) {
			return true, nil
		}
	}
	return false, nil
}

func zeroFile(root *os.Root, name string, size int64) error {
	// A file that was made read-only for its service is still the agent's to wipe.
	if err := root.Chmod(name, 0o600); err != nil {
		return err
	}
	file, err := root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	zeros := make([]byte, 32*1024)
	for left := size; left > 0 && err == nil; left -= int64(len(zeros)) {
		_, err = file.Write(zeros[:min(left, int64(len(zeros)))])
	}
	return errors.Join(err, file.Sync(), file.Close())
}
