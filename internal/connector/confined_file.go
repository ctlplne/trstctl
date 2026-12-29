// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The agent may run as root while an ordinary account owns the folder that it
// writes in. That account can swap a folder or a file for a link, or give a name
// there to another service's file. What the agent changes on a file it found is
// therefore reached one folder at a time, without following a link, and changed
// through the open file that was looked at.

var errLinked = errors.New("connector: a part of the path is a link or was swapped while it was opened")

// errOtherNames says that a file has a second name, so changing it would change
// a file somewhere else too.
var errOtherNames = errors.New("connector: the file has a second name and is left as it is")

// openFolder returns the folder that holds rel below root, and the file's name in it.
func openFolder(root *os.Root, rel string) (*os.Root, string, error) {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/")
	folder, err := root.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := openSubfolder(folder, part)
		_ = folder.Close()
		if err != nil {
			return nil, "", err
		}
		folder = next
	}
	return folder, parts[len(parts)-1], nil
}

func openSubfolder(folder *os.Root, name string) (*os.Root, error) {
	looked, err := folder.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !looked.IsDir() {
		return nil, errLinked
	}
	next, err := folder.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := next.Stat(".")
	if err != nil || !os.SameFile(looked, opened) {
		_ = next.Close()
		return nil, errors.Join(errLinked, err)
	}
	return next, nil
}

// openLookedAt opens name in folder and returns it only when it is the regular
// file that looked describes.
func openLookedAt(folder *os.Root, name string, looked os.FileInfo, flag int) (*os.File, error) {
	if !looked.Mode().IsRegular() {
		return nil, errLinked
	}
	file, err := folder.OpenFile(name, flag|openNonblock, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(looked, opened) {
		_ = file.Close()
		return nil, errors.Join(errLinked, err)
	}
	return file, nil
}

// OpenSingleFile opens, for reading, a regular file below an approved root that
// has one name, following no link on the way. The owner and permissions of the
// returned file may be changed through it. A missing file is fs.ErrNotExist.
func OpenSingleFile(cfg LocalOpsConfig, path string) (*os.File, error) {
	for _, raw := range cfg.AllowedRoots {
		approved, err := canonicalExistingDir(raw)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(approved, filepath.Clean(path))
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return openSingleBelow(approved, rel)
	}
	return nil, refusedPath("connector: local path %q is outside operator-approved roots", path)
}

func openSingleBelow(approved, rel string) (*os.File, error) {
	root, err := os.OpenRoot(approved)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	folder, name, err := openFolder(root, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = folder.Close() }()
	looked, err := folder.Lstat(name)
	if err != nil {
		return nil, err
	}
	file, err := openLookedAt(folder, name, looked, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	if err := requireOneName(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func requireOneName(file *os.File) error {
	names, err := linkCount(file)
	if err != nil {
		return err
	}
	if names != 1 {
		return errOtherNames
	}
	return nil
}

// overwriteWithZeros destroys the bytes of the one file that name in folder is.
// A file with a second name is refused: the other name keeps its content. A
// missing file is nothing to destroy.
func overwriteWithZeros(folder *os.Root, name string) error {
	looked, err := folder.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	file, err := openLookedAt(folder, name, looked, os.O_WRONLY)
	if errors.Is(err, fs.ErrPermission) {
		// A file that was made read-only for its service is still the agent's to wipe.
		if err = makeWritable(folder, name, looked); err == nil {
			file, err = openLookedAt(folder, name, looked, os.O_WRONLY)
		}
	}
	if err != nil {
		return err
	}
	err = requireOneName(file)
	if err == nil {
		err = writeZeros(file, looked.Size())
	}
	return errors.Join(err, file.Close())
}

// makeWritable gives the owner the right to write, through the open file.
func makeWritable(folder *os.Root, name string, looked os.FileInfo) error {
	file, err := openLookedAt(folder, name, looked, os.O_RDONLY)
	if err != nil {
		return err
	}
	err = requireOneName(file)
	if err == nil {
		err = allowOwnerWrite(folder, name, file)
	}
	return errors.Join(err, file.Close())
}

func writeZeros(file *os.File, size int64) error {
	zeros := make([]byte, 32*1024)
	for left := size; left > 0; left -= int64(len(zeros)) {
		if _, err := file.Write(zeros[:min(left, int64(len(zeros)))]); err != nil {
			return err
		}
	}
	return file.Sync()
}
