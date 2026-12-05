// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

// A successor prepared before its approval is held under its own handle and
// bound to the epoch handle only by the approved mint (N0273). The bound key is
// a separate sealed copy that survives a restart, a rebind is idempotent, and
// a different key already bound at the epoch handle is never replaced.
func TestN0273BindSuccessorKeyPublishesTheApprovedKeyAtTheEpochHandle(t *testing.T) {
	dir := t.TempDir()
	kek := testKEK(t)
	s, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "00000000-0000-4000-8000-000000000273"
	prepared := succession.TenantRecoveryKeyHandle(tenant, "id", 1)
	epoch := succession.TenantKeyHandle(tenant, "id", 1)
	key, err := s.GenerateSuccessorKey(prepared, crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolvePredecessor(epoch); status.Code(err) != codes.NotFound {
		t.Fatalf("preparing a successor occupied the epoch handle: %v", err)
	}
	bound, err := s.BindSuccessorKey(prepared, epoch)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if !bytes.Equal(bound.Public().DER, key.Public().DER) {
		t.Fatal("bound key differs from the prepared key")
	}
	again, err := s.BindSuccessorKey(prepared, epoch)
	if err != nil || !bytes.Equal(again.Public().DER, key.Public().DER) {
		t.Fatalf("rebind of the same key: %v", err)
	}
	// Generic Sign refuses the bound key: it is custody-only.
	if _, err := s.Sign(context.Background(), &signerpb.SignRequest{
		Handle: &signerpb.KeyHandle{Id: epoch}, Digest: make([]byte, 32), Hash: signerpb.Hash_HASH_SHA256,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("generic Sign on the bound successor: %v", err)
	}

	// A different key already at the epoch handle is never replaced.
	other := succession.TenantRecoveryKeyHandle(tenant, "id", 2)
	if _, err := s.GenerateSuccessorKey(other, crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BindSuccessorKey(other, epoch); !errors.Is(err, signing.ErrSuccessorHandleTaken) {
		t.Fatalf("bind over a different key: %v, want ErrSuccessorHandleTaken", err)
	}

	// A restarted signer serves the bound key from its own sealed file.
	restarted, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := restarted.ResolvePredecessor(epoch)
	if err != nil || !bytes.Equal(reloaded.Public().DER, key.Public().DER) {
		t.Fatalf("restarted signer epoch key: %v", err)
	}
}

// A workload-held successor generated before the agent's approval is pending
// under a per-algorithm handle: GenerateKey marks it custody-only, so it never
// signs through generic Sign, and requests for different algorithms do not
// collide (N0273).
func TestN0273PendingWorkloadSuccessorIsCustodyOnlyPerAlgorithm(t *testing.T) {
	ctx := context.Background()
	s := signing.NewServer()
	const tenant = "00000000-0000-4000-8000-000000000274"
	p256 := succession.TenantPendingKeyHandle(tenant, "id", 1, crypto.ECDSAP256)
	p384 := succession.TenantPendingKeyHandle(tenant, "id", 1, crypto.ECDSAP384)
	if p256 == p384 {
		t.Fatal("pending handles for two algorithms collide")
	}
	for handle, alg := range map[string]signerpb.Algorithm{
		p256: signerpb.Algorithm_ALGORITHM_ECDSA_P256, p384: signerpb.Algorithm_ALGORITHM_ECDSA_P384,
	} {
		if _, err := s.GenerateKey(ctx, &signerpb.GenerateKeyRequest{Algorithm: alg, RequestedId: handle}); err != nil {
			t.Fatalf("generate pending %s: %v", alg, err)
		}
		if _, err := s.Sign(ctx, &signerpb.SignRequest{
			Handle: &signerpb.KeyHandle{Id: handle}, Digest: make([]byte, 32), Hash: signerpb.Hash_HASH_SHA256,
		}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("generic Sign on a pending successor: %v", err)
		}
	}
	if _, err := s.ResolvePredecessor(succession.TenantKeyHandle(tenant, "id", 1)); status.Code(err) != codes.NotFound {
		t.Fatalf("a pending successor occupied the epoch handle: %v", err)
	}
}
