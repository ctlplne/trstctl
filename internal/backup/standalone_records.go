// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package backup

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"

	cryptoutil "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The physical database and pinned PostgreSQL runtime are platform specific.
// A public random snapshot ID and ordered, typed AAD bind each independently
// sealed record to its position in this one backup. The encrypted end marker
// is mandatory even at a record boundary. Paths and file bodies are private.
const (
	coldFormat    = "trstctl-standalone/v1/" + runtime.GOOS + "/" + runtime.GOARCH + "\n"
	coldDomain    = "trstctl/standalone/v1"
	coldBlock     = 32 << 10
	coldMaxRecord = coldBlock + 1024
	coldIDBytes   = 32
)

type coldStream struct {
	key      seal.KeyWrapper
	id       []byte
	sequence uint64
}

func (s *coldStream) aad(kind byte) []byte {
	s.sequence++
	b := append([]byte(coldFormat), s.id...)
	return binary.BigEndian.AppendUint64(append(b, kind), s.sequence)
}

func newColdWriter(w io.Writer, k seal.KeyWrapper) (*coldStream, error) {
	id, err := cryptoutil.RandomBytes(coldIDBytes)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(append([]byte(coldFormat), id...)); err != nil {
		return nil, err
	}
	return &coldStream{key: k, id: id}, nil
}

func newColdReader(r io.Reader, k seal.KeyWrapper) (*coldStream, error) {
	var header [len(coldFormat) + coldIDBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("standalone: missing backup header: %w", err)
	}
	if string(header[:len(coldFormat)]) != coldFormat {
		return nil, errors.New("standalone: unsupported backup format or platform")
	}
	return &coldStream{key: k, id: header[len(coldFormat):]}, nil
}

func (s *coldStream) write(ctx context.Context, w io.Writer, kind byte, body []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(body) == 0 || len(body) > coldBlock {
		return errors.New("standalone: invalid backup record size")
	}
	b, err := seal.SealDomain(s.key, body, s.aad(kind), []byte(coldDomain))
	if err != nil {
		return err
	}
	size := len(b)
	if size < 1 || size > coldMaxRecord {
		return errors.New("standalone: oversized sealed record")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(size)); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// read authenticates before calling use. Plaintext can never outlive that call.
func (s *coldStream) read(ctx context.Context, r io.Reader, kind byte, use func([]byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return fmt.Errorf("standalone: incomplete backup at record %d: %w", s.sequence+1, err)
	}
	if n == 0 || n > coldMaxRecord {
		return errors.New("standalone: invalid sealed record length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return fmt.Errorf("standalone: incomplete sealed record: %w", err)
	}
	plain, err := seal.OpenIntoLocked(s.key, b, s.aad(kind), []byte(coldDomain))
	if err != nil {
		return fmt.Errorf("standalone: cannot authenticate or open record %d: %w", s.sequence, err)
	}
	defer plain.Destroy()
	if plain.Len() > coldBlock {
		return errors.New("standalone: invalid plaintext length")
	}
	return plain.Use(use)
}

func (s *coldStream) writeBody(ctx context.Context, w io.Writer, r io.Reader, n int64, buf *secret.Buffer) error {
	return buf.Use(func(mem []byte) error {
		for n > 0 {
			part := mem[:min(n, int64(len(mem)))]
			if _, err := io.ReadFull(r, part); err != nil {
				return err
			}
			err := s.write(ctx, w, 'b', part)
			secret.Wipe(part)
			if err != nil {
				return err
			}
			n -= int64(len(part))
		}
		return nil
	})
}

func (s *coldStream) readBody(ctx context.Context, r io.Reader, w io.Writer, n int64) error {
	for n > 0 {
		expected := min(n, int64(coldBlock))
		err := s.read(ctx, r, 'b', func(part []byte) error {
			if int64(len(part)) != expected {
				return errors.New("standalone: wrong file block size")
			}
			_, err := w.Write(part)
			return err
		})
		if err != nil {
			return err
		}
		n -= expected
	}
	return nil
}
