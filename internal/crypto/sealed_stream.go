// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A sealed stream holds data of any length, encrypted in blocks with AES-256-GCM. Each block's
// nonce holds its number and says whether it is the last (the STREAM construction), so a block
// that was changed, moved, left out or cut off is refused. The key of a stream comes from the
// caller's key, the caller's binding and a random salt at its beginning; no two streams share it.
const (
	sealedStreamBlock = 64 * 1024
	sealedStreamSalt  = 16
	sealedStreamLabel = "trstctl/sealed-stream/v1\x00"
)

// ErrSealedStream means that a sealed stream is damaged, incomplete, or sealed with another key
// or binding.
var ErrSealedStream = errors.New("crypto: sealed stream does not verify")

type sealedStream struct {
	aead  cipher.AEAD
	key   []byte
	block uint64
}

func newSealedStream(key, binding, salt []byte) (sealedStream, error) {
	if len(key) != 32 {
		return sealedStream{}, fmt.Errorf("crypto: a sealed stream needs a 32-byte key, not %d", len(key))
	}
	material := append([]byte(sealedStreamLabel), salt...)
	derived := HMACSHA256(key, append(material, binding...))
	block, err := aes.NewCipher(derived)
	if err != nil {
		secret.Wipe(derived)
		return sealedStream{}, err
	}
	aead, err := cipher.NewGCM(block)
	return sealedStream{aead: aead, key: derived}, err
}

// nonce returns the next block's nonce: its number and whether it is the last.
func (s *sealedStream) nonce(last bool) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[3:11], s.block)
	if last {
		nonce[11] = 1
	}
	s.block++
	return nonce
}

// SealWriter encrypts what is written to it. Only Close completes the stream: without it, a
// reader refuses the end.
type SealWriter struct {
	sealedStream
	dst    io.Writer
	buf    []byte
	out    []byte
	closed bool
}

// NewSealWriter begins a sealed stream in dst. binding names what the stream is and where it
// belongs; the reader has to give the same.
func NewSealWriter(dst io.Writer, key, binding []byte) (*SealWriter, error) {
	salt := make([]byte, sealedStreamSalt)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	s, err := newSealedStream(key, binding, salt)
	if err != nil {
		return nil, err
	}
	if _, err := dst.Write(salt); err != nil {
		secret.Wipe(s.key)
		return nil, err
	}
	return &SealWriter{sealedStream: s, dst: dst, buf: make([]byte, 0, sealedStreamBlock)}, nil
}

func (w *SealWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("crypto: write to a closed sealed stream")
	}
	written := 0
	for len(p) > 0 {
		// A full block waits for more data, because the last one is marked.
		if len(w.buf) == sealedStreamBlock {
			if err := w.flush(false); err != nil {
				return written, err
			}
		}
		n := copy(w.buf[len(w.buf):sealedStreamBlock], p)
		w.buf = w.buf[:len(w.buf)+n]
		p, written = p[n:], written+n
	}
	return written, nil
}

func (w *SealWriter) flush(last bool) error {
	w.out = w.aead.Seal(w.out[:0], w.nonce(last), w.buf, nil)
	w.buf = w.buf[:0]
	_, err := w.dst.Write(w.out)
	return err
}

// Close writes the last block. It does not close the writer below.
func (w *SealWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	err := w.flush(true)
	w.wipe(w.buf[:cap(w.buf)])
	return err
}

func (s *sealedStream) wipe(buffer []byte) {
	secret.Wipe(s.key)
	secret.Wipe(buffer)
}

// OpenReader decrypts a sealed stream. It returns only data whose block verified, and io.EOF
// only after the block that is marked as the last. A caller that acts on the data before it has
// seen io.EOF acts on data that may be cut off.
type OpenReader struct {
	sealedStream
	src   *bufio.Reader
	in    []byte
	plain []byte
	rest  []byte
	err   error
}

// NewOpenReader reads the stream that NewSealWriter wrote with the same key and binding.
func NewOpenReader(src io.Reader, key, binding []byte) (*OpenReader, error) {
	salt := make([]byte, sealedStreamSalt)
	if _, err := io.ReadFull(src, salt); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSealedStream, err)
	}
	s, err := newSealedStream(key, binding, salt)
	if err != nil {
		return nil, err
	}
	return &OpenReader{sealedStream: s, src: bufio.NewReaderSize(src, sealedStreamBlock+s.aead.Overhead()),
		in: make([]byte, sealedStreamBlock+s.aead.Overhead())}, nil
}

func (r *OpenReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		r.next()
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// next opens one block into rest, and sets err to what follows it.
func (r *OpenReader) next() {
	n, err := io.ReadFull(r.src, r.in)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // The last block is missing.
		}
		r.err = fmt.Errorf("%w: %w", ErrSealedStream, err)
		return
	}
	last := err != nil
	if !last {
		_, peek := r.src.Peek(1)
		last = errors.Is(peek, io.EOF)
		if peek != nil && !last {
			r.err = peek
			return
		}
	}
	r.plain, err = r.aead.Open(r.plain[:0], r.nonce(last), r.in[:n], nil)
	if err != nil {
		r.err = ErrSealedStream
		return
	}
	r.rest = r.plain
	if last {
		r.err = io.EOF
	}
}

// Close wipes the key and the last block. It does not close the reader below.
func (r *OpenReader) Close() error {
	r.wipe(r.plain[:cap(r.plain)])
	r.rest, r.err = nil, errors.New("crypto: read from a closed sealed stream")
	return nil
}
