// SPDX-License-Identifier: BUSL-1.1

package signerwiring_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/signerwiring"
)

// The signer can finish a mint while the control plane loses the response or
// fails to record the result. Retrying the same command must return the exact
// sealed result, including after the signer process restarts.
func TestProductionMinterReplaysLostMintResultAcrossRestart(t *testing.T) {
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := seal.NewLocalKEK(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	authority := approvalAuthority(t)
	boot := func() *signing.Server {
		t.Helper()
		minter, err := signerwiring.NewProductionMinter(signerwiring.Config{FloorDir: dir, JournalWrapper: wrapper, DualControlAuthorityPubDER: authority.Public().DER})
		if err != nil {
			t.Fatal(err)
		}
		server, err := signing.NewPersistentServer(signing.NewKeyStore(dir, wrapper), signing.WithSuccessionMinter(minter))
		if err != nil {
			t.Fatal(err)
		}
		return server
	}
	const tenant = "11111111-1111-1111-1111-111111111111"
	const identity = "spiffe://qa.local/pcas-lost-response"
	server := boot()
	ctx := context.Background()
	predecessor := succession.TenantKeyHandle(tenant, identity, 0)
	if _, err := server.GenerateKey(ctx, &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: predecessor,
	}); err != nil {
		t.Fatalf("generate predecessor: %v", err)
	}
	request := &signerpb.MintSuccessorRequest{
		TenantId: tenant, IdentityId: identity, DeploymentScope: "qa-pcas-lost-response",
		PredecessorHandle: predecessor, AssertedPredecessorEpoch: 0,
		TargetAlgorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P384, PolicyRef: "qa-policy-v1",
	}
	request.Authorization = approveMint(t, authority, signing.MintRequest{
		TenantID: tenant, IdentityID: identity, DeploymentScope: request.DeploymentScope,
		PredecessorHandle: predecessor, AssertedPredecessorEpoch: 0,
		TargetAlgorithm: crypto.ECDSAP384, PolicyRef: request.PolicyRef,
	}, "lost-result-approval")
	first, err := server.MintSuccessor(ctx, request)
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	if len(first.GetEncodedRecord()) == 0 {
		t.Fatal("first mint returned no record")
	}
	second, err := server.MintSuccessor(ctx, request)
	if err != nil {
		t.Fatalf("lost-response retry: %v", err)
	}
	if !bytes.Equal(second.GetEncodedRecord(), first.GetEncodedRecord()) {
		t.Fatal("lost-response retry returned a different record")
	}
	server = boot()
	third, err := server.MintSuccessor(ctx, request)
	if err != nil {
		t.Fatalf("post-restart retry: %v", err)
	}
	if !bytes.Equal(third.GetEncodedRecord(), first.GetEncodedRecord()) {
		t.Fatal("post-restart retry returned a different record")
	}

	changed := proto.Clone(request).(*signerpb.MintSuccessorRequest)
	changed.PolicyRef = "different-policy"
	if _, err := server.MintSuccessor(ctx, changed); err == nil {
		t.Fatal("changed command reused the prior signer result")
	}
}

// An epoch handle that already holds a key it did not generate (a successor an
// earlier signer prepared there) is refused before the dual-control approval
// is read, so the approval is not spent on a mint that cannot complete
// (N0273).
func TestN0273OccupiedEpochHandleDoesNotSpendTheApproval(t *testing.T) {
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := seal.NewLocalKEK(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	authority := approvalAuthority(t)
	m, err := signerwiring.NewProductionMinter(signerwiring.Config{FloorDir: dir, JournalWrapper: wrapper, DualControlAuthorityPubDER: authority.Public().DER})
	if err != nil {
		t.Fatal(err)
	}
	server, err := signing.NewPersistentServer(signing.NewKeyStore(dir, wrapper), signing.WithSuccessionMinter(m))
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "11111111-1111-1111-1111-111111110273"
	const identity = "spiffe://qa.local/pcas-n0273"
	ctx := context.Background()
	predecessor := succession.TenantKeyHandle(tenant, identity, 0)
	if _, err := server.GenerateKey(ctx, &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: predecessor,
	}); err != nil {
		t.Fatal(err)
	}
	// An earlier signer prepared a recovery successor at the epoch handle itself.
	if _, err := server.GenerateSuccessorKey(succession.TenantKeyHandle(tenant, identity, 1), crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	request := &signerpb.MintSuccessorRequest{
		TenantId: tenant, IdentityId: identity, DeploymentScope: "qa-pcas-n0273",
		PredecessorHandle: predecessor, AssertedPredecessorEpoch: 0,
		TargetAlgorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P384, PolicyRef: "qa-policy-v1",
	}
	approved := signing.MintRequest{
		TenantID: tenant, IdentityID: identity, DeploymentScope: request.DeploymentScope,
		PredecessorHandle: predecessor, AssertedPredecessorEpoch: 0,
		TargetAlgorithm: crypto.ECDSAP384, PolicyRef: request.PolicyRef,
	}
	request.Authorization = approveMint(t, authority, approved, "n0273-approval")
	_, err = server.MintSuccessor(ctx, request)
	if err == nil || !strings.Contains(err.Error(), "already holds a key") {
		t.Fatalf("mint into an occupied epoch handle = %v, want the occupied-handle refusal", err)
	}
	// The refusal comes before the approval is read: a token that would fail
	// dual control gets the same answer, so the valid token above was never
	// presented to the single-use authorizer.
	request.Authorization = []byte(`{"not":"a token"}`)
	if _, err := server.MintSuccessor(ctx, request); err == nil || !strings.Contains(err.Error(), "already holds a key") {
		t.Fatalf("occupied-handle refusal is not ahead of dual control: %v", err)
	}
}
