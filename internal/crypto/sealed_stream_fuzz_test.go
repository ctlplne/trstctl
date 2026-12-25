// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"io"
	"testing"
)

// Nobody can make a stream that opens without the key. This file is in the package itself and
// uses no helper of the other tests, because the fuzzing service builds it alone; its runner goes
// on after a Fatal in the setup, so each one returns.
func FuzzOpenSealedStream(f *testing.F) {
	key, binding := bytes.Repeat([]byte{7}, 32), []byte("events")
	for _, data := range []string{"hello", ""} {
		var sealed bytes.Buffer
		w, err := NewSealWriter(&sealed, key, binding)
		if err != nil {
			f.Fatal(err)
			return
		}
		if _, err := io.WriteString(w, data); err != nil {
			f.Fatal(err)
			return
		}
		if err := w.Close(); err != nil {
			f.Fatal(err)
			return
		}
		f.Add(sealed.Bytes())
	}
	f.Fuzz(func(t *testing.T, sealed []byte) {
		r, err := NewOpenReader(bytes.NewReader(sealed), key, binding)
		if err != nil {
			return
		}
		defer func() { _ = r.Close() }()
		got, err := io.ReadAll(r)
		if err == nil && len(got) != 0 && !bytes.Equal(got, []byte("hello")) {
			t.Fatalf("a stream that nobody sealed opened to %q", got)
		}
	})
}
