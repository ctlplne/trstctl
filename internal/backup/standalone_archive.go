// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// StandaloneSummary counts authenticated contents, including empty directories.
type StandaloneSummary struct {
	TakenAt     time.Time
	Files       int64
	Directories int64
	Bytes       int64
}

type coldEntry struct {
	Name      string
	Directory bool
	Size      int64
}

func (c *StandaloneSummary) add(e coldEntry) {
	if e.Directory {
		c.Directories++
	} else {
		c.Files++
		c.Bytes += e.Size
	}
}

func privateSingleFile(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode().IsRegular() && st.Nlink == 1
}

// WriteStandalone seals an exclusively locked, stopped installation. The
// caller controls the source root, holds the service locks and publishes only
// after success. Do not include the key file or destination under that root.
func WriteStandalone(ctx context.Context, src *os.Root, w io.Writer, key seal.KeyWrapper) (StandaloneSummary, error) {
	var count StandaloneSummary
	if err := ctx.Err(); err != nil {
		return count, err
	}
	buf, err := secret.NewProtected(coldBlock)
	if err != nil {
		return count, err
	}
	defer buf.Destroy()
	stream, err := newColdWriter(w, key)
	if err != nil {
		return count, err
	}
	count.TakenAt = time.Now().UTC()
	stamp, err := count.TakenAt.MarshalBinary()
	if err != nil {
		return count, err
	}
	if err = stream.write(ctx, w, 't', stamp); err != nil {
		return count, err
	}
	err = fs.WalkDir(src.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if !utf8.ValidString(name) || !fs.ValidPath(name) {
			return errors.New("standalone: invalid source path")
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		e := coldEntry{Name: name, Directory: d.IsDir()}
		if e.Directory {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 {
				return fmt.Errorf("standalone: unsafe source directory %q", name)
			}
		}
		if !e.Directory {
			if !privateSingleFile(info) {
				return fmt.Errorf("standalone: %q must be a regular, singly linked file owned by this user", name)
			}
			e.Size = info.Size()
		}
		meta, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if err = stream.write(ctx, w, 'm', meta); err != nil {
			return err
		}
		if !e.Directory {
			if err := stream.packFile(ctx, src, w, e, info, buf); err != nil {
				return fmt.Errorf("standalone: read %q: %w", name, err)
			}
		}
		count.add(e)
		return nil
	})
	if err == nil {
		err = stream.write(ctx, w, 'm', []byte{1})
	}
	return count, err
}

func (s *coldStream) packFile(ctx context.Context, src *os.Root, w io.Writer, e coldEntry, before fs.FileInfo, buf *secret.Buffer) error {
	f, err := src.OpenFile(e.Name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	check := func() error {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !privateSingleFile(info) || !os.SameFile(before, info) || !before.ModTime().Equal(info.ModTime()) || info.Size() != e.Size {
			return errors.New("file changed during backup")
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	if err = s.writeBody(ctx, w, f, e.Size, buf); err != nil {
		return err
	}
	return check()
}

// ReadStandalone authenticates every record to the exact end of the snapshot.
// Pass nil to verify, or a private empty staging root to restore. Discard
// staging on any error. Never publish a partially authenticated database.
func ReadStandalone(ctx context.Context, dst *os.Root, r io.Reader, key seal.KeyWrapper) (StandaloneSummary, error) {
	var count StandaloneSummary
	if err := ctx.Err(); err != nil {
		return count, err
	}
	stream, err := newColdReader(r, key)
	if err != nil {
		return count, err
	}
	if err = stream.read(ctx, r, 't', count.TakenAt.UnmarshalBinary); err != nil {
		return count, err
	}
	if dst != nil {
		list, err := fs.ReadDir(dst.FS(), ".")
		if err != nil {
			return count, err
		}
		if len(list) != 0 {
			return count, errors.New("standalone: restore requires an empty staging root")
		}
	}
	for {
		var e coldEntry
		end := false
		err = stream.read(ctx, r, 'm', func(b []byte) error {
			if len(b) == 1 && b[0] == 1 {
				end = true
				return nil
			}
			if json.Unmarshal(b, &e) != nil || !fs.ValidPath(e.Name) || e.Name == "." || e.Size < 0 || (e.Directory && e.Size != 0) {
				return errors.New("standalone: invalid backup entry")
			}
			return nil
		})
		if err != nil {
			return count, err
		}
		if end {
			var trailing [1]byte
			if n, err := io.ReadFull(r, trailing[:]); n != 0 || err != io.EOF {
				return count, errors.New("standalone: unexpected data after the end of the backup")
			}
			return count, nil
		}
		if e.Directory {
			if dst != nil {
				err = dst.Mkdir(e.Name, 0700)
			}
		} else if dst == nil {
			err = stream.readBody(ctx, r, io.Discard, e.Size)
		} else {
			var f *os.File
			f, err = dst.OpenFile(e.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				err = stream.readBody(ctx, r, f, e.Size)
				if err == nil {
					err = f.Sync()
				}
				err = errors.Join(err, f.Close())
			}
		}
		if err != nil {
			return count, fmt.Errorf("standalone: restore %q: %w", e.Name, err)
		}
		count.add(e)
	}
}
