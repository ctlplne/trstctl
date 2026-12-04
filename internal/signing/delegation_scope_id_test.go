// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// N0068: the signer refuses unbounded or oddly shaped scope IDs before any
// custody check, so the durable file never sees them.
func TestApplyDelegationRefusesMalformedScopeIDs(t *testing.T) {
	s := &Server{}
	for name, req := range map[string]*signerpb.ApplyDelegationRequest{
		"long scope":  {TenantId: "t", OperationId: "o", Kind: "scope", ScopeId: strings.Repeat("a", 129)},
		"bad charset": {TenantId: "t", OperationId: "o", Kind: "scope", ScopeId: "a b"},
		"long parent": {TenantId: "t", OperationId: "o", Kind: "scope", ScopeId: "a", ParentScopeId: strings.Repeat("p", 129)},
		"bad parent":  {TenantId: "t", OperationId: "o", Kind: "scope", ScopeId: "a", ParentScopeId: "p;q"},
	} {
		_, err := s.ApplyDelegation(context.Background(), req)
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: got %v, want InvalidArgument", name, err)
		}
	}
	// A valid ID gets past validation and stops at the missing custody.
	_, err := s.ApplyDelegation(context.Background(), &signerpb.ApplyDelegationRequest{TenantId: "t", OperationId: "o", Kind: "scope", ScopeId: "qa-root"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("valid id: got %v, want FailedPrecondition", err)
	}
}

// M0087: caller metadata must not reach the receipt key's GenerateKey.
func TestM0087DelegationReceiptKeyIgnoresCallerMetadata(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	authz, err := crypto.NewSignAuthorizer(secret)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(WithAuthorizer(authz))
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(mdRequireAuth, "1"))
	if _, err := s.generateDelegationReceiptKey(ctx); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	held := s.keys[delegationReceiptHandle]
	s.mu.Unlock()
	if held == nil {
		t.Fatal("receipt key was not generated")
	}
	if held.constraints.requireAuth {
		t.Fatal("caller metadata marked the delegation receipt key dual-control")
	}
}
