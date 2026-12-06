// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// pqProvider models an HSM or KMS that holds ML-DSA keys: it signs the whole
// message it is given and refuses a digest, like the real providers.
type pqProvider struct {
	mu    sync.Mutex
	keys  map[string]*pqc.Signer
	signs int
}

func (p *pqProvider) GenerateManagedKey(_ context.Context, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	key, err := pqc.GenerateKey(alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	id := fmt.Sprintf("pq-key-%d", len(p.keys)+1)
	p.keys[id] = key
	return key, crypto.KeyRef{ID: id, Algorithm: alg}, nil
}

func (p *pqProvider) RotateKey(ctx context.Context, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	return p.GenerateManagedKey(ctx, ref.Algorithm)
}
func (p *pqProvider) RevokeKey(context.Context, crypto.KeyRef) error  { return nil }
func (p *pqProvider) ZeroizeKey(context.Context, crypto.KeyRef) error { return nil }

func (p *pqProvider) SignManagedDigest(_ context.Context, ref crypto.KeyRef, message []byte, opts crypto.SignOptions) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := p.keys[ref.ID]
	if key == nil || opts.Hash != crypto.HashNone {
		return nil, fmt.Errorf("unknown key or a digest for a whole-message key")
	}
	p.signs++
	return key.Sign(message, crypto.SignOptions{})
}

func pqAuthorizedSignRequest(t *testing.T, authorizer *crypto.SignAuthorizer, keyID string, alg crypto.Algorithm, protoAlg signerpb.Algorithm, payload []byte, hash crypto.Hash, protoHash signerpb.Hash, nonce byte) *signerpb.SignManagedKeyRequest {
	t.Helper()
	request := managedKeySignRequest(keyID, payload, nonce, time.Now().Add(time.Minute), signing.PurposeCASign)
	request.Algorithm, request.Hash = protoAlg, protoHash
	intent, err := signing.ManagedKeySignAuthorizationIntent(
		request.GetTenantId(), request.GetProvider(), request.GetKeyId(), alg,
		request.GetPurpose(), request.GetAuthorizationExpiresUnix(), request.GetAuthorizationNonce(),
		request.GetDigest(), crypto.SignOptions{Hash: hash, RSAPadding: crypto.RSAPKCS1v15},
	)
	if err != nil {
		t.Fatal(err)
	}
	token, err := authorizer.Authorize(intent)
	if err != nil {
		t.Fatal(err)
	}
	request.AuthorizationToken = token
	return request
}

// A post-quantum key held by a provider is generated through the signer with
// a whole-message custody proof, signs whole messages (HASH_NONE) under the
// same authorization rules as a classical key, and proves custody again on
// request. A digest is refused for it, and a classical key refuses a whole
// message: neither key type takes the other's input.
func TestManagedKeySignsWholeMessagesForPostQuantumKeys(t *testing.T) {
	ctx := context.Background()
	pq := &pqProvider{keys: map[string]*pqc.Signer{}}
	classical := newJournalProvider()
	t.Cleanup(classical.cleanup)
	t.Cleanup(func() {
		for _, key := range pq.keys {
			key.Destroy()
		}
	})
	authorizer := managedKeyTestAuthorizer(t)
	server := signing.NewServer(
		signing.WithAuthorizer(authorizer),
		signing.WithManagedKeyProviders(t.TempDir(), map[string]crypto.RemoteKeyLifecycle{"aws-kms": pq, "gcp-kms": classical}),
	)
	alg, protoAlg := crypto.Algorithm("ML-DSA-65"), signerpb.Algorithm_ALGORITHM_LICENSED_2
	created, err := server.ManageKey(ctx, &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "aws-kms", OperationId: "create-pq-key",
		Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: protoAlg,
	})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	public := crypto.PublicKey{Algorithm: alg, DER: created.GetPublicKey()}
	if err := crypto.CheckMLDSAPublicKey(public); err != nil {
		t.Fatalf("public key: %v", err)
	}

	message := bytes.Repeat([]byte("to-be-signed certificate "), 400) // 10 kB
	signed, err := server.SignManagedKey(ctx, pqAuthorizedSignRequest(t, authorizer, created.GetKeyId(), alg, protoAlg, message, crypto.HashNone, signerpb.Hash_HASH_NONE, 1))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := crypto.VerifyPureSignature(public, message, signed.GetSignature()); err != nil {
		t.Fatalf("signature: %v", err)
	}

	// A digest for the post-quantum key, an empty message and an oversized
	// one are refused before the provider is called.
	before := pq.signs
	for name, request := range map[string]*signerpb.SignManagedKeyRequest{
		"digest":    pqAuthorizedSignRequest(t, authorizer, created.GetKeyId(), alg, protoAlg, make([]byte, 32), crypto.SHA256, signerpb.Hash_HASH_SHA256, 2),
		"oversized": pqAuthorizedSignRequest(t, authorizer, created.GetKeyId(), alg, protoAlg, make([]byte, (256<<10)+1), crypto.HashNone, signerpb.Hash_HASH_NONE, 4),
	} {
		if _, err := server.SignManagedKey(ctx, request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: status %v, want InvalidArgument", name, status.Code(err))
		}
	}
	empty := pqAuthorizedSignRequest(t, authorizer, created.GetKeyId(), alg, protoAlg, []byte{1}, crypto.HashNone, signerpb.Hash_HASH_NONE, 3)
	empty.Digest = nil
	if _, err := server.SignManagedKey(ctx, empty); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty message: status %v, want InvalidArgument", status.Code(err))
	}
	if pq.signs != before {
		t.Fatal("a refused request reached the provider")
	}

	// A classical key refuses a whole message.
	rsa, err := server.ManageKey(ctx, &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "gcp-kms", OperationId: "create-rsa-key",
		Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	wholeForRSA := pqAuthorizedSignRequest(t, authorizer, rsa.GetKeyId(), crypto.RSA2048, signerpb.Algorithm_ALGORITHM_RSA_2048, message, crypto.HashNone, signerpb.Hash_HASH_NONE, 5)
	wholeForRSA.Provider = "gcp-kms"
	if _, err := server.SignManagedKey(ctx, wholeForRSA); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("whole message for an RSA key: status %v, want InvalidArgument", status.Code(err))
	}
	if classical.sign != 0 {
		t.Fatal("the classical provider signed a whole message")
	}

	// Custody verification signs a fresh probe as a whole message.
	before = pq.signs
	verified, err := server.ManageKey(ctx, &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "aws-kms", OperationId: "verify-pq-key",
		Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY, KeyId: created.GetKeyId(), Algorithm: protoAlg,
	})
	if err != nil || verified.GetState() != "verified" || pq.signs != before+1 {
		t.Fatalf("verify custody: state %q signs %d->%d err %v", verified.GetState(), before, pq.signs, err)
	}
}
