// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// TestC0031TwoSignersOnOneStoreCannotMintDifferentKeysAtOneHandle starts two
// signer processes' worth of state over one sealed key store, as two
// control-plane replicas with sidecar signers do. Both start before the handle
// exists; both are asked to generate it. The second must be told the handle
// exists, must leave the first key on disk, and must then serve that key.
func TestC0031TwoSignersOnOneStoreCannotMintDifferentKeysAtOneHandle(t *testing.T) {
	dir := t.TempDir()
	kek := testKEK(t)
	ctx := context.Background()
	a, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
	if err != nil {
		t.Fatal(err)
	}
	b, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
	if err != nil {
		t.Fatal(err)
	}
	req := func() *signerpb.GenerateKeyRequest {
		return &signerpb.GenerateKeyRequest{Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: "audit-export"}
	}
	first, err := a.GenerateKey(ctx, req())
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	if _, err := b.GenerateKey(ctx, req()); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("second signer on the same store minted over the first key: err=%v", err)
	}
	for name, s := range map[string]*signing.Server{"first": a, "second": b} {
		got, err := s.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: "audit-export"}})
		if err != nil {
			t.Fatalf("%s signer: %v", name, err)
		}
		if !bytes.Equal(got.GetPublicKey(), first.GetPublicKey()) {
			t.Fatalf("%s signer serves a different key than the one first published", name)
		}
	}
	// A third process that starts later loads the same key.
	c, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: "audit-export"}})
	if err != nil || !bytes.Equal(got.GetPublicKey(), first.GetPublicKey()) {
		t.Fatalf("restarted signer does not hold the first key: %v", err)
	}
}
