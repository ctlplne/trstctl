// SPDX-License-Identifier: BUSL-1.1

package safefile

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var (
	ErrNotRegular = errors.New("path must name a regular file")
	ErrFileLimit  = errors.New("regular file exceeds the read limit")
)

// OpenDirectory refuses special files before and after a nonblocking open.
// This is needed when expanding a tenant-supplied glob: a path that used to be
// a directory could be swapped for a FIFO between the check and open.
func OpenDirectory(ctx context.Context, root *os.Root, name string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrNotRegular
	}
	dir, err := root.OpenFile(name, readOnlyNonblockingNoFollow, 0)
	if err != nil {
		return nil, err
	}
	info, err = dir.Stat()
	if err != nil || !info.IsDir() {
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrNotRegular
	}
	return dir, nil
}

// ReadRegularFile opens a filesystem-relative name within root and reads at
// most maxBytes. It checks the open descriptor, so replacement between the
// preliminary mode check and the open cannot turn this into a device read.
func ReadRegularFile(ctx context.Context, root *os.Root, name string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, ErrFileLimit
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	return readRegularOpened(ctx, info, func() (*os.File, error) {
		return root.OpenFile(name, readOnlyNonblocking, 0)
	}, maxBytes)
}

// ReadRegularFileNoFollow adds a final-component no-follow check. os.Root
// already confines every intermediate path component to root; this refuses a
// selected file replaced by a symlink between enumeration and opening.
func ReadRegularFileNoFollow(ctx context.Context, root *os.Root, name string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, ErrFileLimit
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	return readRegularOpened(ctx, info, func() (*os.File, error) {
		return root.OpenFile(name, readOnlyNonblockingNoFollow, 0)
	}, maxBytes)
}

// SHA256RegularFileNoFollow hashes a root-confined regular file through a
// checked descriptor. It never materializes the file in memory and detects a
// file that grows beyond the configured limit while being read.
func SHA256RegularFileNoFollow(ctx context.Context, root *os.Root, name string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, ErrFileLimit
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	file, err := root.OpenFile(name, readOnlyNonblockingNoFollow, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Size() > maxBytes {
		return nil, ErrFileLimit
	}
	hexDigest, readBytes, err := boundarycrypto.SHA256ReaderHex(io.LimitReader(contextReader{ctx: ctx, reader: file}, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if readBytes > maxBytes || readBytes > info.Size() {
		return nil, ErrFileLimit
	}
	return hex.DecodeString(hexDigest)
}

// CopyRegularFileNoFollow stages one root-confined regular file through a
// checked descriptor. The destination is a caller-owned private directory.
func CopyRegularFileNoFollow(ctx context.Context, root *os.Root, name, dst string, maxBytes int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if maxBytes <= 0 || maxBytes >= math.MaxInt64-1 {
		return 0, ErrFileLimit
	}
	info, err := root.Lstat(name)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return 0, ErrNotRegular
	}
	in, err := root.OpenFile(name, readOnlyNonblockingNoFollow, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = in.Close() }()
	info, err = in.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return 0, ErrNotRegular
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- destination under the caller's private staging directory (CWE-22)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(out, io.LimitReader(contextReader{ctx: ctx, reader: in}, maxBytes+1))
	closeErr := out.Close()
	if err := errors.Join(copyErr, closeErr, ctx.Err()); err != nil || n > maxBytes || n > info.Size() {
		_ = os.Remove(dst)
		if err != nil {
			return n, err
		}
		return n, ErrFileLimit
	}
	return n, nil
}

// ReadRegularPath is for an agent's own operator-configured path, where a
// symlink to another host directory is legitimate. The opened descriptor is
// still checked and read with O_NONBLOCK and a strict size limit.
func ReadRegularPath(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, ErrFileLimit
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return readRegularOpened(ctx, info, func() (*os.File, error) {
		return os.OpenFile(path, readOnlyNonblocking, 0) // #nosec G304 -- agent-owned path; the opened descriptor is regular/size checked before reading
	}, maxBytes)
}

// OpenRegularPath opens an agent's own path for streaming reads, refusing
// anything that is not a regular file. A FIFO, device or socket is rejected
// before the open can block on it (O_NONBLOCK), and the opened descriptor is
// checked again so a swap between the stat and the open is also refused. The
// caller reads through its own limit and closes the file.
func OpenRegularPath(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	file, err := os.OpenFile(path, readOnlyNonblocking, 0) // #nosec G304 -- agent-owned path; the opened descriptor is regular-file checked before any read (CWE-22, CWE-367)
	if err != nil {
		return nil, err
	}
	if info, err = file.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err == nil {
			err = ErrNotRegular
		}
		return nil, err
	}
	return file, nil
}

func readRegularOpened(ctx context.Context, info os.FileInfo, open func() (*os.File, error), maxBytes int64) ([]byte, error) {
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	file, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Size() > maxBytes {
		return nil, ErrFileLimit
	}
	if info.Size() >= int64(^uint(0)>>1) {
		return nil, ErrFileLimit
	}
	// One owned allocation avoids io.ReadAll growth copies that a caller
	// cannot wipe after hashing a credential file.
	data, err := secret.ReadBounded(io.LimitReader(contextReader{ctx: ctx, reader: file}, info.Size()+1), int(info.Size()+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > info.Size() || int64(len(data)) > maxBytes {
		secret.Wipe(data)
		return nil, ErrFileLimit
	}
	if err := ctx.Err(); err != nil {
		secret.Wipe(data)
		return nil, err
	}
	return data, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
