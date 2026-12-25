// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	streamBlock  = 64 * 1024
	streamSealed = streamBlock + 16
	streamSalt   = 16
)

func sealStream(t testing.TB, key, binding, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := crypto.NewSealWriter(&out, key, binding)
	if err != nil {
		t.Fatal(err)
	}
	for rest := data; len(rest) > 0; { // odd pieces, so that they cross the blocks
		n := min(len(rest), 7919)
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func openStream(key, binding, sealed []byte) ([]byte, error) {
	r, err := crypto.NewOpenReader(iotest.HalfReader(bytes.NewReader(sealed)), key, binding)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(r)
}

func TestSealedStreamReturnsWhatWasWritten(t *testing.T) {
	key, binding := bytes.Repeat([]byte{7}, 32), []byte("events")
	for _, size := range []int{0, 1, streamBlock - 1, streamBlock, streamBlock + 1, 3 * streamBlock, 3*streamBlock + 5} {
		data := bytes.Repeat([]byte("trstctl "), size/8+1)[:size]
		sealed := sealStream(t, key, binding, data)
		got, err := openStream(key, binding, sealed)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("%d bytes came back as %d, %v", size, len(got), err)
		}
		if size > 8 && bytes.Contains(sealed, []byte("trstctl")) {
			t.Errorf("%d bytes are readable in the sealed stream", size)
		}
	}
}

func TestSealedStreamRefusesEveryChange(t *testing.T) {
	key, binding := bytes.Repeat([]byte{7}, 32), []byte("events")
	data := bytes.Repeat([]byte("0123456789abcdef"), 3*streamBlock/16)
	sealed := sealStream(t, key, binding, data)
	block := func(i int) []byte { return sealed[streamSalt+i*streamSealed : streamSalt+(i+1)*streamSealed] }
	join := func(parts ...[]byte) []byte { return bytes.Join(append([][]byte{sealed[:streamSalt]}, parts...), nil) }
	flipped := bytes.Clone(sealed)
	flipped[streamSalt+streamSealed+9] ^= 1
	salted := bytes.Clone(sealed)
	salted[0] ^= 1
	other := sealStream(t, key, binding, data)
	for name, damaged := range map[string][]byte{
		"a changed byte":                 flipped,
		"a changed beginning":            salted,
		"the last block missing":         join(block(0), block(1)),
		"cut in a block":                 sealed[:len(sealed)-1],
		"two blocks changed about":       join(block(1), block(0), block(2)),
		"a block left out":               join(block(0), block(2)),
		"a block twice":                  join(block(0), block(0), block(1), block(2)),
		"something appended":             append(bytes.Clone(sealed), 0),
		"a block of another stream":      join(block(0), other[streamSalt+streamSealed:streamSalt+2*streamSealed], block(2)),
		"nothing but the beginning":      sealed[:streamSalt],
		"less than the beginning":        sealed[:3],
		"an empty stream put at the end": append(bytes.Clone(sealed), sealStream(t, key, binding, nil)[streamSalt:]...),
	} {
		if _, err := openStream(key, binding, damaged); !errors.Is(err, crypto.ErrSealedStream) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if _, err := openStream(bytes.Repeat([]byte{8}, 32), binding, sealed); !errors.Is(err, crypto.ErrSealedStream) {
		t.Errorf("another key: %v, want a refusal", err)
	}
	if _, err := openStream(key, []byte("rows"), sealed); !errors.Is(err, crypto.ErrSealedStream) {
		t.Errorf("another binding: %v, want a refusal", err)
	}
	if _, err := crypto.NewSealWriter(io.Discard, []byte("short"), binding); err == nil {
		t.Error("a short key was accepted")
	}
}

// A writer that stopped half-way leaves a stream that nobody takes for complete.
func TestSealedStreamWithoutItsEndIsRefused(t *testing.T) {
	key, binding := bytes.Repeat([]byte{7}, 32), []byte("events")
	var out bytes.Buffer
	w, err := crypto.NewSealWriter(&out, key, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 2*streamBlock+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := openStream(key, binding, out.Bytes()); !errors.Is(err, crypto.ErrSealedStream) {
		t.Errorf("an unfinished stream: %v, want a refusal", err)
	}
}

func FuzzOpenSealedStream(f *testing.F) {
	key, binding := bytes.Repeat([]byte{7}, 32), []byte("events")
	f.Add(sealStream(f, key, binding, []byte("hello")))
	f.Add(sealStream(f, key, binding, nil))
	f.Fuzz(func(t *testing.T, sealed []byte) {
		got, err := openStream(key, binding, sealed)
		if err == nil && !bytes.Equal(got, []byte("hello")) && len(got) != 0 {
			t.Fatalf("a stream that nobody sealed opened to %q", got)
		}
	})
}
