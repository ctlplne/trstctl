// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// CR-188: custody-minted CA and agent keys belong to in-signer issuance. A
// socket peer that knows their public handle must not turn either key into a
// generic digest signer, even when it asserts the expected CA purpose.
func TestCR188CustodyMintedKeyRefusesGenericSignAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	store := NewKeyStore(filepath.Join(dir, "keys"), wrapper)
	first, err := NewPersistentServer(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const handle = "agid-issuing-ca-22222222-2222-4222-8222-222222222222"
	inside, err := first.GenerateSuccessorKey(handle, crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("approved in-signer issuance")
	sig, err := inside.Sign(message, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil || crypto.VerifyMessage(inside.Public().DER, message, sig) != nil {
		t.Fatalf("in-signer custody path cannot sign and verify: %v", err)
	}
	request := &signerpb.SignRequest{
		Handle: &signerpb.KeyHandle{Id: handle}, Digest: crypto.SHA256Sum([]byte("attacker-chosen certificate")),
		Hash: signerpb.Hash_HASH_SHA256, Purpose: signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN,
	}
	if _, err := first.Sign(ctx, request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("generic Sign before restart = %v, want FailedPrecondition", err)
	}
	first.Shutdown()
	second, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Shutdown()
	if _, err := second.Sign(ctx, request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("generic Sign after restart = %v, want FailedPrecondition", err)
	}
	restored, err := second.ResolvePredecessor(handle)
	if err != nil {
		t.Fatal(err)
	}
	restoredSignature, err := restored.Sign(message, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil || crypto.VerifyMessage(restored.Public().DER, message, restoredSignature) != nil {
		t.Fatalf("restored in-signer custody path cannot sign and verify: %v", err)
	}
}

// Old sealed files lack the custodyOnly flag. The reserved production handle
// namespaces must still refuse generic Sign after upgrading the signer.
func TestCR188LegacyCustodyHandleNamespacesRefuseGenericSign(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	first, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	handles := []string{
		"agid-issuing-ca-22222222-2222-4222-8222-222222222222",
		"agid-agent:0123456789abcdef0123456789abcdef",
		"pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:2",
		"pcas:tenant-root:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:0",
		"pcas:delegation:receipt:v1",
		"ordinary-app-key",
	}
	for _, handle := range handles {
		// Emulate a pre-marker sealed file: the old generic GenerateKey path
		// persisted an empty constraint header for every requested handle.
		key, err := first.keyspec.GenerateSigningKeyFromProto(signerpb.Algorithm_ALGORITHM_ECDSA_P256)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.mintHeldKey(handle, &heldKey{signer: key}); err != nil {
			key.Destroy()
			t.Fatal(err)
		}
	}
	first.Shutdown()
	second, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Shutdown()
	for _, handle := range handles {
		_, err := second.Sign(context.Background(), &signerpb.SignRequest{
			Handle: &signerpb.KeyHandle{Id: handle}, Digest: crypto.SHA256Sum([]byte("peer-chosen digest")),
			Hash: signerpb.Hash_HASH_SHA256, Purpose: signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN,
		})
		if handle == "ordinary-app-key" ||
			handle == "pcas:tenant-root:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" ||
			handle == "pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:0" ||
			handle == "pcas:delegation:receipt:v1" {
			if err != nil {
				t.Fatalf("ordinary key generic Sign = %v, want success", err)
			}
		} else if strings.HasPrefix(handle, "agid-agent:") {
			// C0050: a kept agent key from an earlier release is removed at
			// start, so there is no key left to sign with.
			if status.Code(err) != codes.NotFound {
				t.Errorf("retired agent key %q generic Sign = %v, want NotFound", handle, err)
			}
		} else if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("legacy custody handle %q generic Sign = %v, want FailedPrecondition", handle, err)
		}
	}
}

func TestCR188LegacyGenericPCASPairedKeyCannotSignAfterRestart(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	first, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	const generic = "pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:1"
	const custody = "pcas:v2:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210:1"
	if _, err := first.GenerateKey(context.Background(), &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: generic,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.GenerateSuccessorKey(custody, crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	request := func(handle string) *signerpb.SignRequest {
		return &signerpb.SignRequest{Handle: &signerpb.KeyHandle{Id: handle},
			Digest: crypto.SHA256Sum([]byte("paired KEM commitment")), Hash: signerpb.Hash_HASH_SHA256}
	}
	if _, err := first.Sign(context.Background(), request(generic)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("legacy paired key signed through generic RPC: %v", err)
	}
	if _, err := first.Sign(context.Background(), request(custody)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("custody-minted successor signed through generic RPC: %v", err)
	}
	first.Shutdown()
	second, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Shutdown()
	if _, err := second.Sign(context.Background(), request(generic)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("restored legacy paired key signed through generic RPC: %v", err)
	}
	if _, err := second.Sign(context.Background(), request(custody)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("restored custody-minted successor signed through generic RPC: %v", err)
	}
}

func TestCR188PCASPairedSuccessorRefusesAttackerDigestAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	const handle = "pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:2"
	first, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.GenerateKey(context.Background(), &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: handle,
	}); err != nil {
		t.Fatal(err)
	}
	request := &signerpb.SignRequest{
		Handle: &signerpb.KeyHandle{Id: handle},
		Digest: crypto.SHA256Sum([]byte("attacker-selected certificate TBS")),
		Hash:   signerpb.Hash_HASH_SHA256, Purpose: signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN,
	}
	if _, err := first.Sign(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("paired successor signed attacker digest before restart: %v", err)
	}
	first.Shutdown()
	second, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Shutdown()
	if _, err := second.Sign(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("paired successor signed attacker digest after restart: %v", err)
	}
}

// TestC0178FoldedAliasOfCustodyHandleRefusesGenericSign: the key store folds ':' to '_'
// in file stems, so an alias spelled with underscores must hit the same reserved-namespace
// refusal as the colon spelling.
func TestC0178FoldedAliasOfCustodyHandleRefusesGenericSign(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	s, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	const sealed = "pcas:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:3"
	key, err := s.keyspec.GenerateSigningKeyFromProto(signerpb.Algorithm_ALGORITHM_ECDSA_P256)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.mintHeldKey(sealed, &heldKey{signer: key}); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{
		"pcas_v2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_3",
	} {
		_, err := s.Sign(context.Background(), &signerpb.SignRequest{
			Handle: &signerpb.KeyHandle{Id: alias}, Digest: crypto.SHA256Sum([]byte("alias")),
			Hash: signerpb.Hash_HASH_SHA256, Purpose: signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN,
		})
		// The folded spelling is refused either by the namespace check or, since the
		// sealed handle is compared on load, as an unknown handle.
		if c := status.Code(err); c != codes.FailedPrecondition && c != codes.NotFound {
			t.Errorf("alias %q generic Sign = %v, want a refusal", alias, err)
		}
	}
}

// C0178: differently cased spellings of a custody namespace are refused too, since a
// case-insensitive filesystem resolves them to the same sealed file.
func TestC0178CaseFoldedAliasesAreCustodyNamespaces(t *testing.T) {
	const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, h := range []string{"PCAS_v2_" + hex + "_3", "Pcas_v2_" + hex + "_3", "AGID-Agent_x", "AGID-ISSUING-CA-x"} {
		if !isCustodyHandleNamespace(h) {
			t.Errorf("%q is not treated as a custody handle namespace", h)
		}
	}
	if isCustodyHandleNamespace("issuing-ca") {
		t.Error("an ordinary handle was treated as custody")
	}
}

// TestC0178SealedHandleRefusesFoldedAliasAcrossRestart: a key minted as "ns:key:1"
// is sealed with that exact handle, so "ns_key_1" (same file stem) neither
// loads it on demand nor after a restart, while the real handle still works.
func TestC0178SealedHandleRefusesFoldedAliasAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	keys := filepath.Join(dir, "keys")
	first, err := NewPersistentServer(NewKeyStore(keys, wrapper))
	if err != nil {
		t.Fatal(err)
	}
	key, err := first.keyspec.GenerateSigningKeyFromProto(signerpb.Algorithm_ALGORITHM_ECDSA_P256)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.mintHeldKey("ns:key:1", &heldKey{signer: key}); err != nil {
		t.Fatal(err)
	}
	first.Shutdown()
	second, err := NewPersistentServer(NewKeyStore(keys, wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Shutdown()
	get := func(id string) error {
		_, err := second.GetPublicKey(context.Background(), &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: id}})
		return err
	}
	if err := get("ns:key:1"); err != nil {
		t.Fatalf("real handle after restart: %v", err)
	}
	if err := get("ns_key_1"); status.Code(err) != codes.NotFound {
		t.Fatalf("folded alias = %v, want NotFound", err)
	}
}
