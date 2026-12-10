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
