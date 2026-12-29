// SPDX-License-Identifier: BUSL-1.1

package upgradeguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/internal/crypto"
)

// maxDocumentBytes bounds every small document read from a shared folder.
const maxDocumentBytes = 64 << 10

// MaxBinaryBytes bounds a build.
const MaxBinaryBytes = 512 << 20

// writeAtomic replaces path so that a power cut leaves either the old file or
// the complete new one.
func writeAtomic(path string, mode os.FileMode, fill func(io.Writer) error) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = fill(tmp); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) && !windowsHost {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = replaceFile(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func writeDocument(path string, mode os.FileMode, doc any) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return writeAtomic(path, mode, func(w io.Writer) error { _, err := w.Write(raw); return err })
}

// readDocument reads one small document. It never follows a link: the folder
// may belong to an account with fewer rights than the reader.
func readDocument(path string, doc any) error {
	f, err := openRegular(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxDocumentBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxDocumentBytes {
		return fmt.Errorf("%s is too large", path)
	}
	return json.Unmarshal(raw, doc)
}

// copyFile copies a regular file and returns the SHA-256 of what it wrote, so
// that what was checked is what was copied.
func copyFile(src, dst string, mode os.FileMode) (string, error) {
	in, err := openRegular(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	if err := writeAtomic(dst, mode, func(w io.Writer) error {
		n, err := io.Copy(w, io.LimitReader(in, MaxBinaryBytes+1))
		if err == nil && n > MaxBinaryBytes {
			err = fmt.Errorf("%s exceeds the size limit of a build", src)
		}
		return err
	}); err != nil {
		return "", err
	}
	return digestFile(dst)
}

func digestFile(path string) (string, error) {
	f, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	digest, _, err := crypto.SHA256ReaderHex(f)
	return digest, err
}
