// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"fmt"
	"testing"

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
	if _, err := generate("tenant-a", 5); err != nil {
		t.Fatalf("a destroyed key did not give its slot back: %v", err)
	}
}
