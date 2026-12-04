// SPDX-License-Identifier: BUSL-1.1

package kemcustody

import (
	"bytes"
	"context"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/pqc"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// N0280: a zeroize clears every spelling of a handle, and a cached key whose
// file another replica removed is no longer served.
func TestN0280ZeroizeClearsAliasesAndFilelessCache(t *testing.T) {
	ctx := context.Background()
	wrapper, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x7b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	s, err := NewStore(dir, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DestroyAll()
	_, pub, err := s.GenerateSuccessorKEM(ctx, "t:id:1", signerpb.Algorithm_ALGORITHM_LICENSED_2)
	if err != nil {
		t.Fatal(err)
	}
	ct, shared, err := pqc.Encapsulate(crypto.PublicKey{Algorithm: pqc.MLKEM768, DER: pub})
	if err != nil {
		t.Fatal(err)
	}
	_ = shared
	if _, err := s.Decapsulate(ctx, "t_id_1", ct); err != nil {
		t.Fatalf("alias spelling should resolve: %v", err)
	}
	// Another replica zeroized the key: its file is gone.
	if err := os.Remove(s.path("t:id:1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decapsulate(ctx, "t:id:1", ct); err == nil {
		t.Fatal("a key whose file was removed was still served from memory")
	}
	if _, err := s.Decapsulate(ctx, "t_id_1", ct); err == nil {
		t.Fatal("the alias still serves a zeroized key")
	}
}

// TestN0280ZeroizeLeavesTombstone proves a zeroized handle cannot be loaded by a
// second replica sharing the directory, nor recreated under any alias spelling.
func TestN0280ZeroizeLeavesTombstone(t *testing.T) {
	ctx := context.Background()
	wrapper, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x7c}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	a, _ := NewStore(dir, wrapper)
	b, _ := NewStore(dir, wrapper)
	defer a.DestroyAll()
	defer b.DestroyAll()
	_, pub, err := a.GenerateSuccessorKEM(ctx, "t:id:2", signerpb.Algorithm_ALGORITHM_LICENSED_2)
	if err != nil {
		t.Fatal(err)
	}
	ct, _, err := pqc.Encapsulate(crypto.PublicKey{Algorithm: pqc.MLKEM768, DER: pub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decapsulate(ctx, "t:id:2", ct); err != nil {
		t.Fatalf("replica load: %v", err)
	}
	if err := a.ZeroizeKey(ctx, "t:id:2"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decapsulate(ctx, "t:id:2", ct); err == nil {
		t.Fatal("replica still serves a zeroized key")
	}
	for _, h := range []string{"t:id:2", "t_id_2"} {
		if _, _, err := a.GenerateSuccessorKEM(ctx, h, signerpb.Algorithm_ALGORITHM_LICENSED_2); err == nil {
			t.Fatalf("zeroized handle %q was recreated", h)
		}
	}
	if err := a.ZeroizeKey(ctx, "t:id:2"); err != nil {
		t.Fatalf("second zeroize: %v", err)
	}
}
