// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
)

func standaloneTestRoot(t *testing.T) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func standaloneKEK(t *testing.T) *seal.LocalKEK {
	t.Helper()
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	k, err := seal.NewLocalKEK(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k
}

func TestStandaloneArchiveRoundTrip(t *testing.T) {
	ctx := t.Context()
	src := standaloneTestRoot(t)
	key := standaloneKEK(t)
	if err := src.MkdirAll("data/pg_empty", 0700); err != nil {
		t.Fatal(err)
	}
	expected := bytes.Repeat([]byte("private-test-marker"), 7001)
	for name, body := range map[string][]byte{"data/private-name": expected, "data/empty": {}} {
		if err := src.WriteFile(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pack := func() []byte {
		t.Helper()
		var b bytes.Buffer
		result, err := WriteStandalone(ctx, src, &b, key)
		if err != nil {
			t.Fatal(err)
		}
		if result.Files != 2 || result.Directories != 2 || result.Bytes != int64(len(expected)) {
			t.Fatalf("inventory: %+v", result)
		}
		if bytes.Contains(b.Bytes(), expected[:20]) || bytes.Contains(b.Bytes(), []byte("private-name")) {
			t.Fatal("plaintext leaked")
		}
		return b.Bytes()
	}
	a, b := pack(), pack()
	if bytes.Equal(a, b) {
		t.Fatal("snapshots repeated")
	}
	dst := standaloneTestRoot(t)
	restore := func(dest *os.Root, raw []byte, k *seal.LocalKEK) error {
		info, err := ReadStandalone(ctx, dest, bytes.NewReader(raw), k)
		if err == nil && (info.Files != 2 || info.Directories != 2 || info.Bytes != int64(len(expected))) {
			t.Fatal("counts changed")
		}
		return err
	}
	if err := restore(dst, a, key); err != nil {
		t.Fatal(err)
	}
	if err := restore(nil, a, key); err != nil {
		t.Fatal("verification", err)
	}
	got, err := dst.ReadFile("data/private-name")
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatal("content mismatch", err)
	}
	if d, err := dst.Stat("data/pg_empty"); err != nil || !d.IsDir() {
		t.Fatal("empty directory lost", err)
	}
	if d, err := dst.Stat("data/empty"); err != nil || d.Size() != 0 {
		t.Fatal("empty file lost", err)
	}
	if err := restore(dst, b, key); err == nil {
		t.Fatal("overwrote destination")
	}
	if err := restore(nil, a, standaloneKEK(t)); err == nil {
		t.Fatal("wrong key accepted")
	}
	edited := bytes.Clone(a)
	edited[len(a)/2] ^= 1
	for name, data := range map[string][]byte{"corrupt": edited, "trailing": append(bytes.Clone(a), 0), "truncated": a[:len(a)-1], "missing records": a[:len(a)/2], "empty": nil, "spliced": append(bytes.Clone(a[:len(a)/2]), b[len(b)/2:]...), "substituted tail": append(bytes.Clone(a[:len(a)-256]), b[len(b)-256:]...)} {
		t.Run(name, func(t *testing.T) {
			if err := restore(nil, data, key); err == nil {
				t.Fatal("accepted unauthenticated archive")
			}
		})
	}
	ctxOff, stop := context.WithCancel(ctx)
	stop()
	if _, err := ReadStandalone(ctxOff, nil, bytes.NewReader(a), key); !errors.Is(err, context.Canceled) {
		t.Fatal("read ignored cancellation", err)
	}
	var out bytes.Buffer
	if _, err := WriteStandalone(ctxOff, src, &out, key); !errors.Is(err, context.Canceled) {
		t.Fatal("write ignored cancellation", err)
	}
}

func TestStandaloneArchiveRejectsLinks(t *testing.T) {
	key := standaloneKEK(t)
	for _, hard := range []bool{false, true} {
		r := standaloneTestRoot(t)
		target := filepath.Join(t.TempDir(), "external")
		if err := os.WriteFile(target, []byte("must stay external"), 0600); err != nil {
			t.Fatal(err)
		}
		link := os.Symlink
		if hard {
			link = os.Link
		}
		if err := link(target, filepath.Join(r.Name(), "data")); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := WriteStandalone(t.Context(), r, &b, key); err == nil {
			t.Fatal("followed a link")
		}
	}
}
