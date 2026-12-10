// SPDX-License-Identifier: MIT
//go:build unix

package embeddedpostgres

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/xi2/xz"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
)

func TestPinnedPostgresXZReadsTheCompleteArchive(t *testing.T) {
	ref, err := xz.NewReader(bytes.NewReader(verifiedFixtureArchive), maxPostgresDictionaryBytes)
	if err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(ref)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := openPinnedPostgresXZ(verifiedFixtureArchive)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	got := make([]byte, len(want))
	for start := 0; start < len(got); start += 17 {
		if _, err := io.ReadFull(reader, got[start:min(start+17, len(got))]); err != nil {
			t.Fatal(err)
		}
	}
	var final [1]byte
	if n, err := reader.Read(final[:]); n != 0 || err != io.EOF || !bytes.Equal(want, got) {
		t.Fatalf("decoded TAR differs or has trailing output: n=%d, err=%v", n, err)
	}
}

func TestPinnedPostgresXZRejectsTruncatedInput(t *testing.T) {
	reader, err := openPinnedPostgresXZ(verifiedFixtureArchive[:len(verifiedFixtureArchive)/2])
	if err != nil {
		return
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := io.Copy(io.Discard, reader); err == nil {
		t.Fatal("decoder accepted a truncated XZ stream")
	}
}

func TestDecodedPostgresTarChecksAllBytesBeforePublication(t *testing.T) {
	z, err := xz.NewReader(bytes.NewReader(verifiedFixtureArchive), maxPostgresDictionaryBytes)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	// Cover the bytes after the logical end of the TAR entries too.
	raw = append(raw, make([]byte, 512)...)
	changed := bytes.Clone(raw)
	changed[len(changed)-1] = 1
	digest := boundarycrypto.SHA256Hex(raw)
	for _, tc := range []struct {
		name  string
		input []byte
		valid bool
	}{
		{"complete", raw, true},
		{"short output", raw[:len(raw)-1], false},
		{"changed padding", changed, false},
		{"excess output", append(bytes.Clone(raw), make([]byte, 1024)...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			source := bytes.NewReader(tc.input)
			err = extractPinnedTar(source, root, int64(len(raw)), digest)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, extraction returned %v", tc.valid, err)
			}
			if consumed := len(tc.input) - source.Len(); consumed > len(raw)+1 {
				t.Fatalf("read %d bytes for a %d-byte release", consumed, len(raw))
			}
		})
	}
}
