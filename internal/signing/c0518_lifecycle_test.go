// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

func requireCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("%s: code %v (%v), want %v", what, status.Code(err), err, want)
	}
}

// C0518: a bare handle cannot destroy, zeroize or revoke a dual-control key; a
// token bound to the handle and operation can, and cannot be reused elsewhere.
func TestC0518LifecycleNeedsBoundTokenForDualControlKey(t *testing.T) {
	authz := dualControlAuthorizer(t)
	client := serveDualControl(t, authz)
	defer func() { _ = client.Close() }()
	ctx := context.Background()
	for _, h := range []string{"c0518-a", "c0518-b", "c0518-c"} {
		if _, err := client.GenerateDualControlKeyHandle(ctx, crypto.ECDSAP256, h,
			[]signing.KeyPurpose{signing.PurposeCASign}, signing.PurposeCASign, authz); err != nil {
			t.Fatal(err)
		}
	}
	// No token: every bare call is refused and the key stays.
	requireCode(t, "zeroize", client.ZeroizeKey(ctx, "c0518-a"), codes.PermissionDenied)
	_, _, err := client.RevokeKey(ctx, "c0518-b", "op-1", "key_compromise")
	requireCode(t, "revoke", err, codes.PermissionDenied)
	rs, err := client.SignerForDualControlHandle(ctx, "c0518-c", signing.PurposeCASign, authz)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, "destroy", rs.Destroy(ctx), codes.PermissionDenied)
	if _, err := client.SignerForHandle(ctx, "c0518-a"); err != nil {
		t.Fatalf("key vanished after refused zeroize: %v", err)
	}

	// With a provider the control plane's own flows still work.
	client.SetLifecycleTokenProvider(authz)
	if err := client.ZeroizeKey(ctx, "c0518-a"); err != nil {
		t.Fatalf("authorized zeroize: %v", err)
	}
	if _, _, err := client.RevokeKey(ctx, "c0518-b", "op-1", "key_compromise"); err != nil {
		t.Fatalf("authorized revoke: %v", err)
	}
	if err := rs.Destroy(ctx); err != nil {
		t.Fatalf("authorized destroy: %v", err)
	}
	if _, err := client.SignerForHandle(ctx, "c0518-a"); status.Code(err) != codes.NotFound {
		t.Fatalf("zeroized key still held: %v", err)
	}
}

// A token minted for one operation or handle does not authorize another.
func TestC0518LifecycleTokenIsBoundToOperationAndHandle(t *testing.T) {
	authz := dualControlAuthorizer(t)
	client := serveDualControl(t, authz)
	defer func() { _ = client.Close() }()
	ctx := context.Background()
	for _, h := range []string{"c0518-x", "c0518-y"} {
		if _, err := client.GenerateDualControlKeyHandle(ctx, crypto.ECDSAP256, h,
			[]signing.KeyPurpose{signing.PurposeCASign}, signing.PurposeCASign, authz); err != nil {
			t.Fatal(err)
		}
	}
	// A revoke token for x does not zeroize x, and a revoke of y with another operation id fails.
	client.SetLifecycleTokenProvider(signing.LifecycleReplayForTest(authz, "c0518-x", "revoke", "op-1"))
	requireCode(t, "cross-operation", client.ZeroizeKey(ctx, "c0518-x"), codes.PermissionDenied)
	client.SetLifecycleTokenProvider(signing.LifecycleReplayForTest(authz, "c0518-y", "revoke", "op-1"))
	_, _, err := client.RevokeKey(ctx, "c0518-y", "op-2", "key_compromise")
	requireCode(t, "cross-operation-id", err, codes.PermissionDenied)
}

// Unconstrained handles keep the free path.
func TestC0518UnconstrainedHandleKeepsFreePath(t *testing.T) {
	authz := dualControlAuthorizer(t)
	client := serveDualControl(t, authz)
	defer func() { _ = client.Close() }()
	ctx := context.Background()
	if _, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP256, "c0518-free"); err != nil {
		t.Fatal(err)
	}
	if err := client.ZeroizeKey(ctx, "c0518-free"); err != nil {
		t.Fatalf("free zeroize refused: %v", err)
	}
}

// A reserved CA-hierarchy handle refuses a bare destroy or zeroize, with or
// without an authorizer; a bound token is accepted when one is configured.
func TestC0518ReservedHierarchyHandleRefusesBareDestroy(t *testing.T) {
	authz := dualControlAuthorizer(t)
	handle := crypto.CAHierarchySignerHandle("0b9a7c52-6e1d-4f0e-8a31-5c2d9e4f7a10")
	for name, a := range map[string]*crypto.SignAuthorizer{"with-authorizer": authz, "no-authorizer": nil} {
		t.Run(name, func(t *testing.T) {
			client := serveDualControl(t, a)
			defer func() { _ = client.Close() }()
			ctx := context.Background()
			requireCode(t, "zeroize", client.ZeroizeKey(ctx, handle), codes.PermissionDenied)
			if a != nil {
				client.SetLifecycleTokenProvider(a)
				if err := client.ZeroizeKey(ctx, handle); err != nil {
					t.Fatalf("authorized zeroize of an absent hierarchy handle: %v", err)
				}
			}
		})
	}
}
