// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

type stalledProofSigner struct{ crypto.Signer }

func (stalledProofSigner) Sign([]byte, crypto.SignOptions) ([]byte, error) {
	return nil, context.DeadlineExceeded
}

type proofTestProvider struct {
	*operationAwareJournalProvider
	stalled     bool
	interrupted bool
}

func (p *proofTestProvider) ProofAllocationID(operation string, _ crypto.KeyRef) string {
	return "reserved-" + operation
}
func (p *proofTestProvider) ConfirmProofAbsent(_ context.Context, operation string, _ crypto.KeyRef) error {
	if ref, ok := p.generated[operation]; ok && p.delegate.keys[ref.ID] != nil {
		return errors.New("unconfirmed key exists")
	}
	return nil
}
func (p *proofTestProvider) ForKeyTenant(string) crypto.OperationAwareRemoteKeyLifecycle { return p }
func (p *proofTestProvider) GenerateManagedKeyForOperation(ctx context.Context, operation string, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	s, ref, err := p.operationAwareJournalProvider.GenerateManagedKeyForOperation(ctx, operation, alg)
	if p.stalled {
		s = stalledProofSigner{s}
	}
	return s, ref, err
}
func (p *proofTestProvider) RotateKeyForOperation(ctx context.Context, operation string, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	return p.GenerateManagedKeyForOperation(ctx, operation, ref.Algorithm)
}
func (p *proofTestProvider) SignManagedDigest(ctx context.Context, ref crypto.KeyRef, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return p.delegate.SignManagedDigest(ctx, ref, digest, opts)
}
func (p *proofTestProvider) ResumeKeyProof(_ context.Context, _ string, ref crypto.KeyRef) (crypto.Signer, error) {
	return p.signer(ref)
}
func (p *proofTestProvider) ProofRetryAt(err error) (time.Time, bool) {
	return time.Now().Add(time.Hour), errors.Is(err, context.DeadlineExceeded)
}
func (p *proofTestProvider) DiscardKeyProof(ctx context.Context, tenant string, ref crypto.KeyRef, pub []byte) error {
	if p.interrupted {
		p.interrupted = false
		return context.Canceled
	}
	if tenant != "tenant-a" || ref != p.generated["pending"] || !bytes.Equal(pub, p.delegate.keys[ref.ID].Public().DER) {
		return errors.New("unexpected key")
	}
	return p.ZeroizeKey(ctx, ref)
}

func TestManagedKeyProofAllowsOtherTenantDuringBackoffAndCancelsExactReservation(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		action := "generate"
		if rotate {
			action = "rotate"
		}
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			p := &proofTestProvider{operationAwareJournalProvider: newOperationAwareJournalProvider()}
			t.Cleanup(p.delegate.cleanup)
			auth := managedKeyTestAuthorizer(t)
			dir := t.TempDir()
			start := func() *signing.Server {
				return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"azure-key-vault": p}))
			}
			server := start()
			defer func() { server.Shutdown() }()
			request := func(tenant, op string) *signerpb.ManageKeyRequest {
				return &signerpb.ManageKeyRequest{
					Provider: "azure-key-vault", TenantId: tenant, OperationId: op, Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE,
				}
			}
			other := request("tenant-b", "ready")
			ready, err := server.ManageKey(ctx, other)
			if err != nil {
				t.Fatal(err)
			}
			pending := request("tenant-a", "pending")
			if rotate {
				source, err := server.ManageKey(ctx, request("tenant-a", "source"))
				if err != nil {
					t.Fatal(err)
				}
				pending.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE
				pending.KeyId = source.GetKeyId()
			}
			p.stalled = true
			if res, err := server.ManageKey(ctx, pending); status.Code(err) != codes.Aborted || res.GetKeyId() != "" {
				t.Fatalf("expected unconfirmed request: %v", err)
			}
			if _, err := server.ManageKey(ctx, pending); status.Code(err) != codes.ResourceExhausted {
				t.Fatalf("retry during delay: %v", err)
			}
			sign := func(tenant, key string, nonce byte) {
				t.Helper()
				req := managedKeySignRequest(key, bytes.Repeat([]byte{8}, 32), nonce, time.Now().Add(time.Minute), signing.PurposeCASign)
				req.Provider = "azure-key-vault"
				req.TenantId = tenant
				managedKeyAuthorizeRequest(t, auth, req)
				short, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				reply, err := server.SignManagedKey(short, req)
				if err != nil || len(reply.GetSignature()) == 0 || short.Err() != nil {
					t.Fatalf("independent sign blocked by proof wait: %v", err)
				}
			}
			sign("tenant-b", ready.GetKeyId(), 11)
			if rotate {
				sign("tenant-a", pending.KeyId, 12)
			}

			rollback := func(cmd *signerpb.ManageKeyRequest) *signerpb.ManageKeyRequest {
				kind := signing.ManagedKeyGenerate
				if cmd.GetAction() == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE {
					kind = signing.ManagedKeyRotate
				}
				alias := signing.ManagedKeyProofRollback(signing.ManagedKeyCommand{Action: kind, TenantID: cmd.GetTenantId(), Provider: cmd.GetProvider(), OperationID: cmd.GetOperationId(), Algorithm: crypto.RSA2048, KeyID: cmd.GetKeyId()})
				r := proto.Clone(cmd).(*signerpb.ManageKeyRequest)
				r.KeyId = alias.KeyID
				r.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE
				return r
			}
			abort := rollback(pending)
			if _, err := server.ManageKey(ctx, abort); status.Code(err) != codes.PermissionDenied {
				t.Fatal("unsigned cancellation")
			}
			for _, mutate := range []func(*signerpb.ManageKeyRequest){
				func(r *signerpb.ManageKeyRequest) { r.TenantId = "tenant-b" },
				func(r *signerpb.ManageKeyRequest) { r.KeyId += "bad" },
				func(r *signerpb.ManageKeyRequest) { r.Algorithm = signerpb.Algorithm_ALGORITHM_RSA_3072 },
			} {
				bad := proto.Clone(abort).(*signerpb.ManageKeyRequest)
				mutate(bad)
				if _, err := server.ManageKey(managedLifecycleCtx(t, auth, bad), bad); status.Code(err) != codes.PermissionDenied || p.delegate.zeroize != 0 {
					t.Fatalf("mismatched cancellation: %v", err)
				}
			}
			p.interrupted = true
			if _, err := server.ManageKey(managedLifecycleCtx(t, auth, abort), abort); status.Code(err) != codes.Aborted {
				t.Fatal("cleanup interruption lost")
			}
			server.Shutdown()
			server = start()
			p.stalled = false
			for range 2 {
				res, err := server.ManageKey(managedLifecycleCtx(t, auth, abort), abort)
				if err != nil || res.GetState() != "deletion_pending" || res.GetKeyId() != abort.KeyId || len(res.GetPublicKey()) != 0 || p.delegate.zeroize != 1 {
					t.Fatalf("exact cleanup replay: %v", err)
				}
			}
			if _, err := server.ManageKey(ctx, pending); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("cancelled reservation recreated: %v", err)
			}
			if rotate {
				sign("tenant-a", pending.KeyId, 13)
			}

			// The worker lost a successful reply, then exhausted its budget.
			completed := rollback(other)
			res, err := server.ManageKey(managedLifecycleCtx(t, auth, completed), completed)
			if err != nil || res.GetKeyId() != ready.GetKeyId() || !res.GetReplayed() || res.GetState() != "active" || p.delegate.zeroize != 1 {
				t.Fatalf("lost committed key: %v", err)
			}
			// Cancellation may also arrive before a delayed original RPC.
			delayed := request("tenant-a", "delayed")
			stop := rollback(delayed)
			if _, err := server.ManageKey(managedLifecycleCtx(t, auth, stop), stop); err != nil {
				t.Fatal(err)
			}
			if _, err := server.ManageKey(ctx, delayed); err == nil {
				t.Fatal("late delivery recreated cancelled command")
			}
		})
	}
}

func TestManagedKeyLostCreateDoesNotClaimDeletionOfUnconfirmedKey(t *testing.T) {
	ctx := context.Background()
	p := &proofTestProvider{operationAwareJournalProvider: newOperationAwareJournalProvider()}
	p.failAfterEffect = true
	t.Cleanup(p.delegate.cleanup)
	auth := managedKeyTestAuthorizer(t)
	dir := t.TempDir()
	start := func() *signing.Server {
		return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"azure-key-vault": p}), signing.WithManagedKeyTenantLimits(map[string]int{"azure-key-vault": 1}))
	}
	server := start()
	defer func() { server.Shutdown() }()
	req := &signerpb.ManageKeyRequest{Provider: "azure-key-vault", TenantId: "tenant-a", OperationId: "lost", Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE}
	if result, err := server.ManageKey(ctx, req); status.Code(err) != codes.Aborted || result.GetKeyId() != "" {
		t.Fatalf("missing ambiguous create: %v", err)
	}
	server.Shutdown()
	server = start()
	another := proto.Clone(req).(*signerpb.ManageKeyRequest)
	another.OperationId = "attempt"
	if _, err := server.ManageKey(ctx, another); err == nil || p.delegate.generate != 1 {
		t.Fatal("lost create released its quota slot")
	}
	abort := proto.Clone(req).(*signerpb.ManageKeyRequest)
	abort.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE
	abort.KeyId = signing.ManagedKeyProofRollback(signing.ManagedKeyCommand{TenantID: req.TenantId, Provider: req.Provider, OperationID: req.OperationId, Algorithm: crypto.RSA2048, Action: signing.ManagedKeyGenerate}).KeyID

	if _, err := server.ManageKey(managedLifecycleCtx(t, auth, abort), abort); status.Code(err) != codes.Aborted {
		t.Fatalf("unconfirmed cancellation acknowledged: %v", err)
	}
	server.Shutdown()
	server = start()
	if result, err := server.ManageKey(ctx, req); err == nil || result.GetKeyId() != "" || p.delegate.zeroize != 0 || p.delegate.generate != 1 {
		t.Fatal("unconfirmed key activated or removed")
	}
	// Model the operator reconciling the original object in the vault.
	if err := p.ZeroizeKey(ctx, p.generated["lost"]); err != nil {
		t.Fatal(err)
	}
	if result, err := server.ManageKey(managedLifecycleCtx(t, auth, abort), abort); err != nil || result.GetState() != "cancelled" || p.delegate.zeroize != 1 {
		t.Fatalf("absence confirmation failed: %v", err)
	}
}

func TestManagedKeyProofProtocolAcrossUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "bp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &proofTestProvider{operationAwareJournalProvider: newOperationAwareJournalProvider(), stalled: true}
	t.Cleanup(p.delegate.cleanup)
	auth := managedKeyTestAuthorizer(t)
	svc := signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"azure-key-vault": p}))
	done := make(chan error, 1)
	go func() { done <- signing.ServeServerWithOptions(ctx, socket, svc, devServeOptions()) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("unbounded signer shutdown")
		}
	}()
	client := waitReady(t, socket)
	defer func() { _ = client.Close() }()
	cmd := signing.ManagedKeyCommand{Provider: "azure-key-vault", TenantID: "tenant-a", OperationID: "pending", Algorithm: crypto.RSA2048, Action: signing.ManagedKeyGenerate}
	var observed time.Time
	for _, want := range []codes.Code{codes.Aborted, codes.ResourceExhausted} {
		result, err := client.ManageKey(ctx, cmd)
		at, ok := signing.ManagedKeyProofResumeAt(err)
		if !ok || errors.Is(err, crypto.ErrSignerUnavailable) || status.Code(err) != want || (!observed.IsZero() && !at.Equal(observed)) || result.KeyID != "" || len(result.PublicDER) != 0 {
			t.Fatalf("proof status: %v", err)
		}
		observed = at
		t.Logf("served reply=%s, hidden id=true", want)
	}

	rollback := signing.ManagedKeyProofRollback(cmd)
	if _, err := client.ManageKey(ctx, rollback); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("missing auth not refused: %v", err)
	}
	client.SetLifecycleTokenProvider(auth)
	for range 2 {
		result, err := client.ManageKey(ctx, rollback)
		if err != nil || result.State != "deletion_pending" || result.KeyID != rollback.KeyID || p.delegate.zeroize != 1 || p.delegate.generate != 1 {
			t.Fatalf("invalid cleanup: %v", err)
		}
	}
	t.Log("authorized rollback retried once, one create and one cleanup")
}
