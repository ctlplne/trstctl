// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// C0080: the signer holds the per-tenant key ceiling itself. A control plane
// that asks for one generation too many gets no key from the provider, the
// ceiling survives a signer restart, and another tenant still gets its share.
// Destroying a key gives its slot back; revoking one does not.
func TestManagedKeyGenerationStopsAtTheTenantsShareC0080(t *testing.T) {
	provider := newJournalProvider()
	t.Cleanup(provider.cleanup)
	dir := t.TempDir()
	authorizer := managedKeyTestAuthorizer(t)
	newServer := func() *signing.Server {
		return signing.NewServer(signing.CombineServerOptions(
			signing.WithAuthorizer(authorizer),
			signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"tpm2": provider}),
			signing.WithManagedKeyTenantLimits(map[string]int{"tpm": 2})))
	}
	server := newServer()
	manage := func(tenant, operation string, action signerpb.ManagedKeyAction, keyID string) (*signerpb.ManageKeyResponse, error) {
		req := &signerpb.ManageKeyRequest{
			TenantId: tenant, Provider: "tpm2", OperationId: operation, Action: action, KeyId: keyID,
			Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256,
		}
		return server.ManageKey(managedLifecycleCtx(t, authorizer, req), req)
	}
	generate := func(tenant string, n int) (*signerpb.ManageKeyResponse, error) {
		return manage(tenant, fmt.Sprintf("generate-%s-%d", tenant, n), signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, "")
	}
	var keys []string
	for n := 0; n < 2; n++ {
		created, err := generate("tenant-a", n)
		if err != nil {
			t.Fatalf("generation %d within the share: %v", n, err)
		}
		keys = append(keys, created.GetKeyId())
	}
	if _, err := generate("tenant-a", 2); err == nil || provider.generate != 2 {
		t.Fatalf("a third key for a share of two: err=%v provider generations=%d, want a refusal and 2", err, provider.generate)
	}
	server = newServer()
	if _, err := generate("tenant-a", 3); err == nil || provider.generate != 2 {
		t.Fatalf("after a signer restart: err=%v provider generations=%d, want a refusal and 2", err, provider.generate)
	}
	if _, err := manage("tenant-a", "rotate-full", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE, keys[1]); err == nil || provider.generate != 2 {
		t.Fatalf("rotation allocated beyond the share: err=%v generations=%d", err, provider.generate)
	}
	if _, err := generate("tenant-b", 0); err != nil {
		t.Fatalf("another tenant's first key: %v", err)
	}
	if _, err := manage("tenant-a", "revoke-0", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_REVOKE, keys[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := generate("tenant-a", 4); err == nil {
		t.Fatal("a revoked key still occupies the provider, yet its slot was reused")
	}
	if _, err := manage("tenant-a", "zeroize-0", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE, keys[0]); err != nil {
		t.Fatal(err)
	}
	remaining, err := generate("tenant-a", 5)
	if err != nil {
		t.Fatalf("a destroyed key did not give its slot back: %v", err)
	}

	if _, err := manage("tenant-a", "zeroize-1", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE, keys[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := manage("tenant-a", "rotate-with-room", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE, remaining.GetKeyId()); err != nil {
		t.Fatalf("rotation with one free slot: %v", err)
	}
	if _, err := generate("tenant-a", 6); err == nil {
		t.Fatal("superseded source no longer counted")
	}
}

// A separate signer can enforce a lower resource ceiling than its caller.
// A reached signer refusing a known-full request must not pause the outbox
// failure budget as if the transport had failed.
func TestManagedKeyLimitDoesNotReportSignerOutage(t *testing.T) {
	p := newOperationAwareJournalProvider()
	t.Cleanup(p.delegate.cleanup)
	dir := t.TempDir()
	authorizer := managedKeyTestAuthorizer(t)
	start := func() *signing.Server {
		return signing.NewServer(signing.WithAuthorizer(authorizer),
			signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"aws-kms": p}),
			signing.WithManagedKeyTenantLimits(map[string]int{"aws-kms": 1}))
	}
	server := start()
	defer func() { server.Shutdown() }()
	manage := func(id string, action signerpb.ManagedKeyAction, key string) (*signerpb.ManageKeyResponse, error) {
		req := &signerpb.ManageKeyRequest{TenantId: "tenant-a", Provider: "aws-kms", OperationId: id, Action: action, KeyId: key, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256}
		return server.ManageKey(managedLifecycleCtx(t, authorizer, req), req)
	}
	const generate = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE
	source, err := manage("initial", generate, "")
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		for _, test := range []struct {
			id     string
			action signerpb.ManagedKeyAction
			key    string
		}{
			{"blocked-generation", generate, ""},
			{"blocked-rotation", signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE, source.GetKeyId()},
		} {
			if _, err := manage(test.id, test.action, test.key); status.Code(err) != codes.ResourceExhausted || p.delegate.generate != 1 {
				t.Errorf("%s attempt %d: status=%s provider generations=%d", test.id, attempt, status.Code(err), p.delegate.generate)
			}
		}
		if attempt == 1 {
			server.Shutdown()
			server = start()
		}
	}
}

func TestManagedKeyLastSlotReplayAfterOwnerWrite(t *testing.T) {
	p := newOperationAwareJournalProvider()
	t.Cleanup(p.delegate.cleanup)
	dir := t.TempDir()
	auth := managedKeyTestAuthorizer(t)
	start := func() *signing.Server {
		return signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(dir, map[string]crypto.RemoteKeyLifecycle{"aws-kms": p}), signing.WithManagedKeyTenantLimits(map[string]int{"aws-kms": 2}))
	}
	server := start()
	defer func() { server.Shutdown() }()
	manage := func(id, key string) (*signerpb.ManageKeyResponse, error) {
		req := &signerpb.ManageKeyRequest{TenantId: "tenant-a", Provider: "aws-kms", OperationId: id, KeyId: key, Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256}
		if key != "" {
			req.Action = signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE
		}
		return server.ManageKey(managedLifecycleCtx(t, auth, req), req)
	}
	first, err := manage("first", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manage("rotate", first.GetKeyId())
	if err != nil {
		t.Fatal(err)
	}
	server.Shutdown()
	// Simulate power loss after the ownership file reached disk and
	// before the completed operation replaced the executing intent.
	rewrite := func(name string, modify func([]byte) ([]byte, error)) {
		t.Helper()
		path := filepath.Join(dir, "managed-key-operations", name+".json")
		data, err := os.ReadFile(path) // #nosec G304 -- test reads the exact journal file beneath its own TempDir (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		data, err = modify(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rewrite(crypto.SHA256Hex([]byte("rotate")), func(data []byte) ([]byte, error) {
		var op map[string]any
		if err := json.Unmarshal(data, &op); err != nil {
			return nil, err
		}
		op["status"] = "executing"
		delete(op, "result")
		return json.Marshal(op)
	})
	server = start()
	if _, err := manage("unrelated", ""); status.Code(err) != codes.ResourceExhausted {
		t.Error("another request consumed the reserved slot")
	}
	for range 2 {
		replay, err := manage("rotate", first.GetKeyId())
		if err != nil || !replay.GetReplayed() || replay.GetKeyId() != second.GetKeyId() || !bytes.Equal(replay.GetPublicKey(), second.GetPublicKey()) || p.delegate.generate != 2 {
			t.Errorf("recovery lost the committed successor or issued twice: %v", err)
			break
		}
	}
	server.Shutdown()
	// Old cloud journals called an accepted deletion zeroized. The
	// hardware destruction test above must still release an actual TPM slot.
	rewrite("ownership", func(data []byte) ([]byte, error) {
		var owners []map[string]any
		if err := json.Unmarshal(data, &owners); err != nil {
			return nil, err
		}
		for _, o := range owners {
			if o["key_id"] == first.GetKeyId() {
				o["state"] = "zeroized"
			}
		}
		return json.Marshal(owners)
	})
	server = start()
	if _, err := manage("after-legacy-delete", ""); status.Code(err) != codes.ResourceExhausted || p.delegate.generate != 2 {
		t.Errorf("legacy cloud deletion incorrectly freed a slot: %v", err)
	}
}
