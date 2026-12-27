// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// When the license lapses the signer goes on signing with, revoking and
// destroying the managed keys that exist, and refuses a new or rotated one. A
// generation accepted before the lapse still answers with its result.
func TestLapsedLicenseRefusesOnlyNewManagedKeys(t *testing.T) {
	provider := newJournalProvider()
	t.Cleanup(provider.cleanup)
	authorizer := managedKeyTestAuthorizer(t)
	var lapsed atomic.Bool
	server := signing.NewServer(signing.CombineServerOptions(
		signing.WithAuthorizer(authorizer),
		signing.WithManagedKeyProviders(t.TempDir(), map[string]crypto.RemoteKeyLifecycle{"aws-kms": provider}),
		signing.WithHeldKeyCreationGate(func() error {
			if lapsed.Load() {
				return signing.ErrHeldKeyNotLicensed
			}
			return nil
		})))
	generate := &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "aws-kms", OperationId: "before-lapse",
		Action:    signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE,
		Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048,
	}
	created, err := server.ManageKey(context.Background(), generate)
	if err != nil {
		t.Fatal(err)
	}
	lapsed.Store(true)

	if again, err := server.ManageKey(context.Background(), generate); err != nil || again.GetKeyId() != created.GetKeyId() {
		t.Fatalf("redelivery of a generation accepted before the lapse = %v", err)
	}
	digest, err := crypto.Digest(crypto.SHA256, []byte("renewal"))
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []signing.KeyPurpose{signing.PurposeCASign, signing.PurposeCodeSign} {
		nonce := byte(20)
		if purpose == signing.PurposeCodeSign {
			nonce = 21
		}
		request := managedKeyAuthorizedSignRequest(t, authorizer, created.GetKeyId(), digest, nonce, time.Now().Add(time.Minute), purpose)
		if _, err := server.SignManagedKey(context.Background(), request); err != nil {
			t.Fatalf("signing with a held key (purpose %v) after the lapse: %v", purpose, err)
		}
	}
	for _, action := range []signerpb.ManagedKeyAction{
		signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE,
	} {
		request := &signerpb.ManageKeyRequest{
			TenantId: "tenant-a", Provider: "aws-kms", OperationId: "after-lapse-" + action.String(),
			Action: action, Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048,
		}
		if action == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE {
			request.KeyId = created.GetKeyId()
		}
		if _, err := server.ManageKey(context.Background(), request); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s after the lapse = %v, want PermissionDenied", action, err)
		}
	}
	revoke := &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "aws-kms", OperationId: "revoke-after-lapse", KeyId: created.GetKeyId(),
		Action: signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_REVOKE, Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048,
	}
	if _, err := server.ManageKey(managedLifecycleCtx(t, authorizer, revoke), revoke); err != nil {
		t.Fatalf("revoke after the lapse: %v", err)
	}
}

// The same for tenant domain KEKs: an existing one opens, wraps and unwraps,
// and no new one is made. The client names the refusal.
func TestLapsedLicenseRefusesOnlyNewTenantDomainKEKs(t *testing.T) {
	custody := &fakeTenantKEK{wrappers: map[string]bool{"hsm-a": true}}
	var lapsed atomic.Bool
	server := signing.NewServer(signing.CombineServerOptions(signing.WithTenantKEKCustody(custody),
		signing.WithHeldKeyCreationGate(func() error {
			if lapsed.Load() {
				return errors.New("lapsed")
			}
			return nil
		})))
	ctx := context.Background()
	binding := []byte("tenant=t1;domain=d1;generation=1")
	created, err := server.CreateTenantDomainKEK(ctx, &signerpb.CreateTenantDomainKEKRequest{WrapperId: "hsm-a", Binding: binding})
	if err != nil {
		t.Fatal(err)
	}
	lapsed.Store(true)
	if _, err := server.OpenTenantDomainKEK(ctx, &signerpb.OpenTenantDomainKEKRequest{
		WrapperId: "hsm-a", WrappedDomainKek: created.GetWrappedDomainKek(), Binding: binding}); err != nil {
		t.Fatalf("open a held tenant KEK after the lapse: %v", err)
	}
	if _, err := server.WrapTenantDataKey(ctx, &signerpb.WrapTenantDataKeyRequest{
		WrapperId: "hsm-a", WrappedDomainKek: created.GetWrappedDomainKek(), Binding: binding, DataKey: make([]byte, 32)}); err != nil {
		t.Fatalf("wrap under a held tenant KEK after the lapse: %v", err)
	}
	_, err = server.CreateTenantDomainKEK(ctx, &signerpb.CreateTenantDomainKEKRequest{WrapperId: "hsm-a", Binding: binding})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a new tenant KEK after the lapse = %v, want PermissionDenied", err)
	}
}
