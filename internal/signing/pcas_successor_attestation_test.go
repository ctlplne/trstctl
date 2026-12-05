// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

// attestationAliases are every spelling that names the reserved attestation key,
// directly or through the keystore's handle-to-file-stem mapping.
func attestationAliases() []string {
	return []string{
		succession.SuccessorAttestationHandle,
		"pcas_successor-attestation_v1",
		"pcas:successor-attestation:v1",
		"PCAS/Successor-Attestation/V1",
	}
}

// shortTempDir returns a short directory: a Unix socket path must fit in sun_path.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "n0071")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func persistentServer(t *testing.T, opts ...signing.ServerOption) (*signing.Server, *signing.KeyStore) {
	t.Helper()
	store := signing.NewKeyStore(t.TempDir(), testKEK(t))
	s, err := signing.NewPersistentServer(store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	return s, store
}

func requireReserved(t *testing.T, what string, err error) {
	t.Helper()
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("%s on the reserved attestation handle = %v, want PermissionDenied", what, err)
	}
}

// TestN0071ReservedAttestationHandleIsRefusedByEveryHandleRPC: the control plane
// can name any handle on the signer's RPCs. None may sign with, read, replace,
// revoke or destroy the attestation key, under any alias of its file stem.
func TestN0071ReservedAttestationHandleIsRefusedByEveryHandleRPC(t *testing.T) {
	ctx := context.Background()
	custody := &fakeKEMCustody{}
	s, store := persistentServer(t, signing.WithKEMCustody(custody))
	want, err := s.ProvisionPCASSuccessorAttestationKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range attestationAliases() {
		h := &signerpb.KeyHandle{Id: handle}
		t.Run("sign/"+handle, func(t *testing.T) {
			_, err := s.Sign(ctx, &signerpb.SignRequest{Handle: h, Digest: make([]byte, 32), Hash: signerpb.Hash_HASH_SHA256})
			requireReserved(t, "Sign", err)
		})
		t.Run("generate/"+handle, func(t *testing.T) {
			_, err := s.GenerateKey(ctx, &signerpb.GenerateKeyRequest{Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P384, RequestedId: handle})
			requireReserved(t, "GenerateKey", err)
		})
		t.Run("public key/"+handle, func(t *testing.T) {
			_, err := s.GetPublicKey(ctx, &signerpb.GetPublicKeyRequest{Handle: h})
			requireReserved(t, "GetPublicKey", err)
		})
		t.Run("destroy/"+handle, func(t *testing.T) {
			_, err := s.DestroyKey(ctx, &signerpb.DestroyKeyRequest{Handle: h})
			requireReserved(t, "DestroyKey", err)
		})
		t.Run("revoke/"+handle, func(t *testing.T) {
			_, err := s.RevokeKey(ctx, &signerpb.RevokeKeyRequest{Handle: h, OperationId: "op-1", Reason: "key_compromise"})
			requireReserved(t, "RevokeKey", err)
		})
		t.Run("gated destroy/"+handle, func(t *testing.T) {
			_, err := s.GatedDestroy(ctx, &signerpb.GatedDestroyRequest{TenantId: "t", Handle: h, SubjectRef: "s", LedgerPosition: 1})
			requireReserved(t, "GatedDestroy", err)
		})
		t.Run("zeroize/"+handle, func(t *testing.T) {
			_, err := s.ZeroizeKey(ctx, &signerpb.ZeroizeKeyRequest{Handle: handle})
			requireReserved(t, "ZeroizeKey", err)
		})
		t.Run("kem/"+handle, func(t *testing.T) {
			_, err := s.GenerateSuccessorKEM(ctx, &signerpb.GenerateSuccessorKEMRequest{Handle: handle, Algorithm: signerpb.Algorithm_ALGORITHM_LICENSED_1})
			requireReserved(t, "GenerateSuccessorKEM", err)
			_, err = s.Decapsulate(ctx, &signerpb.DecapsulateRequest{Handle: handle, Ciphertext: []byte("ct")})
			requireReserved(t, "Decapsulate", err)
			_, err = s.RewrapKEMDataKey(ctx, &signerpb.RewrapKEMDataKeyRequest{PredecessorHandle: handle, SuccessorHandle: "other",
				KemCiphertext: []byte("ct"), WrappedDek: []byte("dek")})
			requireReserved(t, "RewrapKEMDataKey predecessor", err)
			_, err = s.RewrapKEMDataKey(ctx, &signerpb.RewrapKEMDataKeyRequest{PredecessorHandle: "other", SuccessorHandle: handle,
				KemCiphertext: []byte("ct"), WrappedDek: []byte("dek")})
			requireReserved(t, "RewrapKEMDataKey successor", err)
			_, err = s.VerifyKEMDataKey(ctx, &signerpb.VerifyKEMDataKeyRequest{Handle: handle, KemCiphertext: []byte("ct"), WrappedDek: []byte("dek")})
			requireReserved(t, "VerifyKEMDataKey", err)
		})
		t.Run("key import/"+handle, func(t *testing.T) {
			_, err := s.PrepareKeyImportV2(ctx, &signerpb.PrepareKeyImportV2Request{Version: crypto.KeyImportOfferVersion,
				Policy: &signerpb.KeyImportPolicyV2{TenantId: "t", OperationId: "op", RequestedId: handle}})
			requireReserved(t, "PrepareKeyImportV2", err)
			_, err = s.ImportWrappedKeyV2(ctx, &signerpb.ImportWrappedKeyV2Request{Version: crypto.KeyImportOfferVersion,
				Policy: &signerpb.KeyImportPolicyV2{TenantId: "t", OperationId: "op", RequestedId: handle}, SealedKey: []byte("sealed")})
			requireReserved(t, "ImportWrappedKeyV2", err)
		})
		t.Run("custody lookups/"+handle, func(t *testing.T) {
			// A successor mint names its predecessor handle; the minter resolves it here.
			_, err := s.ResolvePredecessor(handle)
			requireReserved(t, "ResolvePredecessor", err)
			_, err = s.GenerateSuccessorKey(handle, crypto.ECDSAP384)
			if err == nil {
				t.Fatal("GenerateSuccessorKey replaced or created the reserved attestation key")
			}
			_, err = s.MigrateLegacySigningKeyFile(filepath.Join(t.TempDir(), "legacy.pem"), "pcas_successor-attestation_v1", nil)
			if err == nil {
				t.Fatal("legacy migration targeted the reserved attestation key")
			}
		})
	}
	if custody.generatedHandle != "" || custody.zeroizedHandle != "" || custody.decapHandle != "" {
		t.Fatalf("a refused reserved handle still reached KEM custody: %+v", custody)
	}
	// The key survived all of it, unchanged, in this process and on disk.
	got, err := s.ProvisionPCASSuccessorAttestationKey()
	if err != nil || !bytes.Equal(got.DER, want.DER) {
		t.Fatalf("attestation key changed or vanished: %v", err)
	}
	reopened, err := signing.ProvisionPCASSuccessorAttestationKey(store)
	if err != nil || !bytes.Equal(reopened.DER, want.DER) {
		t.Fatalf("attestation key changed on disk: %v", err)
	}
}

// TestN0071AttestRefusesWithoutAHeldSuccessorKey: the signer vouches only for keys
// it holds, at the tenant-bound handle, for the epoch asked.
func TestN0071AttestRefusesWithoutAHeldSuccessorKey(t *testing.T) {
	ctx := context.Background()
	s, _ := persistentServer(t)
	if _, err := s.AttestPCASSuccessorKey(ctx, &signerpb.AttestPCASSuccessorKeyRequest{TenantId: "t", IdentityId: "id", SuccessorEpoch: 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("attest with no key held = %v, want FailedPrecondition", err)
	}
	if _, err := s.GenerateSuccessorKey(succession.TenantKeyHandle("t", "id", 1), crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	// A key is held, but the attestation key is not provisioned yet.
	if _, err := s.AttestPCASSuccessorKey(ctx, &signerpb.AttestPCASSuccessorKeyRequest{TenantId: "t", IdentityId: "id", SuccessorEpoch: 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("attest before the attestation key exists = %v, want FailedPrecondition", err)
	}
	if _, err := s.ProvisionPCASSuccessorAttestationKey(); err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]*signerpb.AttestPCASSuccessorKeyRequest{
		"other epoch":    {TenantId: "t", IdentityId: "id", SuccessorEpoch: 2},
		"other identity": {TenantId: "t", IdentityId: "other", SuccessorEpoch: 1},
		"other tenant":   {TenantId: "u", IdentityId: "id", SuccessorEpoch: 1},
	} {
		if _, err := s.AttestPCASSuccessorKey(ctx, req); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("%s: attest = %v, want FailedPrecondition", name, err)
		}
	}
	for name, req := range map[string]*signerpb.AttestPCASSuccessorKeyRequest{
		"nil":           nil,
		"no tenant":     {IdentityId: "id", SuccessorEpoch: 1},
		"no identity":   {TenantId: "t", SuccessorEpoch: 1},
		"epoch zero":    {TenantId: "t", IdentityId: "id"},
		"long tenant":   {TenantId: string(make([]byte, 65)), IdentityId: "id", SuccessorEpoch: 1},
		"long identity": {TenantId: "t", IdentityId: string(make([]byte, 2049)), SuccessorEpoch: 1},
	} {
		if _, err := s.AttestPCASSuccessorKey(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: attest = %v, want InvalidArgument", name, err)
		}
	}
	// A revoked successor is not vouched for.
	if _, err := s.RevokeKey(ctx, &signerpb.RevokeKeyRequest{Handle: &signerpb.KeyHandle{Id: succession.TenantKeyHandle("t", "id", 1)}, OperationId: "op", Reason: "key_compromise"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AttestPCASSuccessorKey(ctx, &signerpb.AttestPCASSuccessorKeyRequest{TenantId: "t", IdentityId: "id", SuccessorEpoch: 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("attest of a revoked successor = %v, want FailedPrecondition", err)
	}
}

// TestN0071AttestOverTheServedTransport: the attestation the signer returns over a
// real gRPC socket verifies against the key an operator reads from the keystore,
// binds exactly the held successor key, and survives a signer restart on the
// same keystore.
func TestN0071AttestOverTheServedTransport(t *testing.T) {
	dir := t.TempDir()
	kek := testKEK(t)
	store := signing.NewKeyStore(dir, kek)
	// The operator command runs before the signer ever serves.
	pinned, err := signing.ProvisionPCASSuccessorAttestationKey(store)
	if err != nil {
		t.Fatal(err)
	}
	if pinned.Algorithm != succession.SuccessorAttestationAlgorithm {
		t.Fatalf("attestation key algorithm = %s", pinned.Algorithm)
	}

	serve := func(t *testing.T) (*signing.Client, func()) {
		t.Helper()
		sock := filepath.Join(shortTempDir(t), "s.sock")
		srv, err := signing.NewPersistentServer(signing.NewKeyStore(dir, kek))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- signing.ServeServerWithOptions(ctx, sock, srv, devServeOptions()) }()
		client := waitReady(t, sock)
		return client, func() {
			_ = client.Close()
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("signer did not stop")
			}
		}
	}

	client, stop := serve(t)
	ctx := context.Background()
	handle := succession.TenantKeyHandle("tenant-a", "spiffe://d/app", 1)
	successor, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP256, handle)
	if err != nil {
		t.Fatal(err)
	}
	att, err := client.AttestPCASSuccessorKey(ctx, "tenant-a", "spiffe://d/app", 1, "")
	if err != nil {
		t.Fatalf("AttestPCASSuccessorKey: %v", err)
	}
	if att.Algorithm != crypto.ECDSAP256 || !bytes.Equal(att.PublicKeyDER, successor.Public().DER) {
		t.Fatalf("attestation names %s / a different key than the held successor", att.Algorithm)
	}
	if err := succession.VerifySuccessorAttestation(pinned.DER, "tenant-a", "spiffe://d/app", 1, att.Algorithm, att.PublicKeyDER, att.Signature); err != nil {
		t.Fatalf("attestation does not verify under the key read from the keystore: %v", err)
	}
	for name, mutate := range map[string]func() error{
		"epoch": func() error {
			return succession.VerifySuccessorAttestation(pinned.DER, "tenant-a", "spiffe://d/app", 2, att.Algorithm, att.PublicKeyDER, att.Signature)
		},
		"identity": func() error {
			return succession.VerifySuccessorAttestation(pinned.DER, "tenant-a", "spiffe://d/x", 1, att.Algorithm, att.PublicKeyDER, att.Signature)
		},
		"tenant": func() error {
			return succession.VerifySuccessorAttestation(pinned.DER, "tenant-b", "spiffe://d/app", 1, att.Algorithm, att.PublicKeyDER, att.Signature)
		},
		"key": func() error {
			return succession.VerifySuccessorAttestation(pinned.DER, "tenant-a", "spiffe://d/app", 1, att.Algorithm, pinned.DER, att.Signature)
		},
	} {
		if mutate() == nil {
			t.Fatalf("attestation verified for another %s", name)
		}
	}
	if _, err := client.AttestPCASSuccessorKey(ctx, "tenant-a", "spiffe://d/app", 2, ""); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("attest for an epoch with no key = %v, want FailedPrecondition", err)
	}
	// The generic RPCs, over the wire, still cannot touch the reserved key.
	if _, err := client.SignerForHandle(ctx, succession.SuccessorAttestationHandle); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SignerForHandle(reserved) = %v, want PermissionDenied", err)
	}
	if _, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP384, succession.SuccessorAttestationHandle); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("GenerateKeyHandle(reserved) = %v, want PermissionDenied", err)
	}
	stop()

	// Restart on the same keystore: the same attestation key signs.
	client, stop = serve(t)
	defer stop()
	again, err := client.AttestPCASSuccessorKey(ctx, "tenant-a", "spiffe://d/app", 1, "")
	if err != nil {
		t.Fatalf("attest after restart: %v", err)
	}
	if err := succession.VerifySuccessorAttestation(pinned.DER, "tenant-a", "spiffe://d/app", 1, again.Algorithm, again.PublicKeyDER, again.Signature); err != nil {
		t.Fatalf("attestation after restart does not verify under the pinned key: %v", err)
	}
}
