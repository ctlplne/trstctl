// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

type refusedChallenge struct{ crypto.Signer }

func (refusedChallenge) Sign([]byte, crypto.SignOptions) ([]byte, error) {
	return nil, errors.New("never-return-this-text")
}

type refusedRotation struct {
	*operationAwareJournalProvider
	targetSource bool
}

func (p *refusedRotation) RotateKeyForOperation(ctx context.Context, id string, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	if p.targetSource {
		s, err := p.signer(ref)
		return refusedChallenge{s}, ref, err
	}
	s, next, err := p.operationAwareJournalProvider.RotateKeyForOperation(ctx, id, ref)
	return refusedChallenge{s}, next, err
}

func (p *refusedRotation) SignManagedDigest(ctx context.Context, ref crypto.KeyRef, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return p.delegate.SignManagedDigest(ctx, ref, digest, opts)
}

// Model a stop after the ownership write and before the operation's terminal
// write, preserving the exact binding of the executing intent.
func restoreProofIntent(t *testing.T, dir, operation string) {
	t.Helper()
	path := filepath.Join(dir, "managed-key-operations", crypto.SHA256Hex([]byte(operation))+".json")
	data, err := os.ReadFile(path) // #nosec G304 -- test reads its own private journal fixture (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	var op map[string]any
	if err := json.Unmarshal(data, &op); err != nil {
		t.Fatal(err)
	}
	if op["status"] != "failed" || strings.Contains(string(data), "never-return-this-text") {
		t.Fatal("unsafe or nonterminal proof failure journal")
	}
	op["status"] = "executing"
	delete(op, "failure")
	data, err = json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestManagedKeyFailedRotationDoesNotReleaseCloudCapacity(t *testing.T) {
	for _, provider := range []string{"aws-kms", "gcp-kms", "tpm2"} {
		t.Run(provider, func(t *testing.T) {
			p := &refusedRotation{operationAwareJournalProvider: newOperationAwareJournalProvider()}
			t.Cleanup(p.delegate.cleanup)
			dir := t.TempDir()
			auth := managedKeyTestAuthorizer(t)
			start := func() *signing.Server {
				return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{provider: p}), signing.WithManagedKeyTenantLimits(map[string]int{provider: 2}))
			}
			srv := start()
			defer func() { srv.Shutdown() }()
			manage := func(tenant, id, key string) (*signerpb.ManageKeyResponse, error) {
				req := &signerpb.ManageKeyRequest{TenantId: tenant, OperationId: id, Provider: provider, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE}
				if key != "" {
					req.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE
					req.KeyId = key
				}
				return srv.ManageKey(managedLifecycleCtx(t, auth, req), req)
			}
			first, err := manage("first", "issue", "")
			if err != nil {
				t.Fatal(err)
			}
			p.targetSource = true
			if _, err := manage("first", "same-key", first.GetKeyId()); err == nil || p.delegate.zeroize != 0 {
				t.Fatal("failed challenge scheduled deletion of the source")
			}
			p.targetSource = false
			for i := 0; i < 3; i++ {
				if i > 0 {
					srv.Shutdown()
					if i == 2 {
						restoreProofIntent(t, dir, "rotate")
					}
					srv = start()
				}
				reply, err := manage("first", "rotate", first.GetKeyId())
				if reply != nil || status.Code(err) != codes.FailedPrecondition || strings.Contains(err.Error(), "never-return-this-text") {
					t.Errorf("attempt %d: rotation refused with %v", i, status.Code(err))
				}
			}
			if p.delegate.keys[first.GetKeyId()] == nil || p.delegate.zeroize != 1 || p.delegate.generate != 2 {
				t.Fatal("rejected successor cleanup changed the source or repeated provider effects")
			}
			check := &signerpb.ManageKeyRequest{TenantId: "first", OperationId: "verify", Provider: provider, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY, KeyId: first.GetKeyId()}
			if _, err := srv.ManageKey(managedLifecycleCtx(t, auth, check), check); err != nil {
				t.Fatalf("source lost the ability to sign: %v", err)
			}
			_, err = manage("first", "next", "")
			if provider == "tpm2" {
				if err != nil {
					t.Errorf("confirmed destruction did not return capacity: %v", err)
				}
			} else if status.Code(err) != codes.ResourceExhausted {
				t.Errorf("provider accepted another key after scheduled deletion: %v", err)
			}
			if _, err := manage("second", "other", ""); err != nil {
				t.Errorf("another tenant lost capacity: %v", err)
			}
		})
	}
}

// A provider commits an allocation but its reply is lost. While it is absent
// from the read API the same command cannot create again or lose its slot.
type ambiguousProvider struct {
	*operationAwareJournalProvider
	stale    bool
	deny     bool
	scope    string
	requests int
}

func (p *ambiguousProvider) ManagedAllocationScope() string { return p.scope }
func (p *ambiguousProvider) AllocateManagedKey(ctx context.Context, op, tenant string, source crypto.KeyRef, beforeCreate func() error) (crypto.Signer, crypto.KeyRef, error) {
	p.requests++
	if p.deny {
		return nil, crypto.KeyRef{}, errors.New("read denied before create")
	}
	if _, ok := p.generated[op]; !ok || p.stale {
		if err := beforeCreate(); err != nil {
			return nil, crypto.KeyRef{}, err
		}
	}
	return p.GenerateManagedKeyForOperation(ctx, op, source.Algorithm)
}
func TestManagedKeyUncertainCreateKeepsItsSlot(t *testing.T) {
	for _, provider := range []string{"aws-kms", "gcp-kms"} {
		t.Run(provider, func(t *testing.T) {
			p := &ambiguousProvider{operationAwareJournalProvider: newOperationAwareJournalProvider(), scope: "first"}
			t.Cleanup(p.delegate.cleanup)
			p.failAfterEffect = true
			dir := t.TempDir()
			auth := managedKeyTestAuthorizer(t)
			start := func() *signing.Server {
				return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{provider: p}), signing.WithManagedKeyTenantLimits(map[string]int{provider: 1}))
			}
			srv := start()
			defer func() { srv.Shutdown() }()
			manage := func(id string, rollback bool) (*signerpb.ManageKeyResponse, error) {
				req := &signerpb.ManageKeyRequest{TenantId: "first", OperationId: id, Provider: provider, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256}
				if rollback {
					r := signing.ManagedKeyProofRollback(signing.ManagedKeyCommand{TenantID: "first", Action: signing.ManagedKeyGenerate, OperationID: id, Provider: provider, Algorithm: crypto.ECDSAP256})
					req.KeyId = r.KeyID
					req.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE
				}
				return srv.ManageKey(managedLifecycleCtx(t, auth, req), req)
			}
			p.deny = true
			if _, err := manage("denied", false); status.Code(err) != codes.Aborted {
				t.Errorf("unexpected preflight status: %v", err)
			}
			srv.Shutdown()
			srv = start()
			for range 2 {
				if r, err := manage("denied", true); err != nil || r.GetState() != "cancelled" {
					t.Errorf("no dispatch was possible, got %q: %v", r.GetState(), err)
				}
			}
			srv.Shutdown()
			srv = start()
			p.deny = false
			if _, err := manage("denied", false); err == nil || p.delegate.generate != 0 {
				t.Fatal("delayed request dispatched after cancellation")
			}
			if _, err := manage("lost", false); status.Code(err) != codes.Aborted {
				t.Errorf("lost reply status %v", status.Code(err))
			}
			srv.Shutdown()
			srv = start()
			if _, err := manage("other", false); status.Code(err) != codes.ResourceExhausted || p.delegate.generate != 1 {
				t.Errorf("another operation took the reserved slot, status=%v effects=%d", status.Code(err), p.delegate.generate)
			}
			for range 2 {
				if r, err := manage("other", true); err != nil || r.GetState() != "cancelled" {
					t.Errorf("known pre-dispatch refusal: %v, %v", r.GetState(), err)
				}
			}
			p.stale = true
			if _, err := manage("lost", false); status.Code(err) != codes.Aborted {
				t.Errorf("ambiguous replay became %v", status.Code(err))
			}
			for range 2 {
				r, err := manage("lost", true)
				if err != nil || r.GetState() != "allocation_unconfirmed" || len(r.GetPublicKey()) != 0 {
					t.Errorf("unknown allocation treated as %q: %v", r.GetState(), err)
				}
			}
			p.stale = false
			p.scope = "second"
			calls := p.requests
			if _, err := manage("lost", false); status.Code(err) != codes.Aborted || p.requests != calls {
				t.Error("different provider authority was consulted")
			}
			p.scope = "first"
			srv.Shutdown()
			srv = start()
			result, err := manage("lost", false)
			if err != nil || !result.GetReplayed() || result.GetState() != "active" || result.GetKeyId() != p.generated["lost"].ID || p.delegate.generate != 1 || p.delegate.zeroize != 0 {
				t.Fatalf("reconciliation did not recover exactly the first allocation: %v, creates=%d cleanup=%d", err, p.delegate.generate, p.delegate.zeroize)
			}
		})
	}
}

// Before reservations, an executing intent and no owner could mean a lost
// reply. A later local quota refusal is not evidence about the earlier call.
func TestManagedKeyLegacyUnknownSurvivesOccupiedCapacity(t *testing.T) {
	p := &ambiguousProvider{operationAwareJournalProvider: newOperationAwareJournalProvider(), scope: "fixed"}
	t.Cleanup(p.delegate.cleanup)
	dir := t.TempDir()
	auth := managedKeyTestAuthorizer(t)
	start := func() *signing.Server {
		return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"aws-kms": p}), signing.WithManagedKeyTenantLimits(map[string]int{"aws-kms": 1}))
	}
	srv := start()
	defer func() { srv.Shutdown() }()
	call := func(id string, alias string) (*signerpb.ManageKeyResponse, error) {
		req := &signerpb.ManageKeyRequest{TenantId: "first", OperationId: id, Provider: "aws-kms", Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256}
		if alias != "" {
			req.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE
			req.KeyId = alias
		}
		return srv.ManageKey(managedLifecycleCtx(t, auth, req), req)
	}
	p.failAfterEffect = true
	if _, err := call("legacy", ""); status.Code(err) != codes.Aborted {
		t.Fatal("expected lost reply")
	}
	srv.Shutdown()
	// Retain the executing operation, remove only the new-format reservation
	// from this private test fixture to model the historical file format.
	if err := os.WriteFile(filepath.Join(dir, "managed-key-operations", "ownership.json"), []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	srv = start()
	if _, err := call("competitor", ""); err != nil {
		t.Fatal(err)
	}
	p.stale = true
	command := signing.ManagedKeyCommand{TenantID: "first", Action: signing.ManagedKeyGenerate, OperationID: "legacy", Provider: "aws-kms", Algorithm: crypto.ECDSAP256}
	alias := signing.ManagedKeyProofRollback(command).KeyID
	for range 2 {
		reply, err := call("legacy", alias)
		if err != nil || reply.GetState() != "allocation_unconfirmed" {
			t.Fatalf("unverified historical result: %q %v", reply.GetState(), err)
		}
		if _, err := call("legacy", ""); status.Code(err) != codes.Aborted {
			t.Fatalf("cannot prove original absence: %v", err)
		}
		srv.Shutdown()
		srv = start()
	}
	p.stale = false
	got, err := call("legacy", "")
	if err != nil || got.GetKeyId() != p.generated["legacy"].ID || p.delegate.generate != 2 || p.delegate.zeroize != 0 {
		t.Fatalf("historical command failed to recover its exact original key: %v", err)
	}
}
