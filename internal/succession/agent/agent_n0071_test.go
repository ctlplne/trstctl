// SPDX-License-Identifier: BUSL-1.1

package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/agent"
	"trstctl.com/trstctl/internal/succession/agent/cosignpb"
	"trstctl.com/trstctl/internal/succession/minter"
)

// TestN0071AgentRefusesEachStructuralViolation: the control plane forms the
// commitment, so the agent checks its shape itself. Each violation has its own
// error, and the same commitment without it is signed.
func TestN0071AgentRefusesEachStructuralViolation(t *testing.T) {
	pred := ecdsa(t)
	a := newAgent(t, pred)
	good := fullFields(pred.Public().DER, ecdsa(t).Public().DER)
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: good}); err != nil {
		t.Fatalf("legitimate commitment refused: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*succession.CommitmentFields)
		want   error
	}{
		{"epoch skips ahead", func(f *succession.CommitmentFields) { f.Epoch = 5 }, agent.ErrEpochNotNext},
		{"epoch repeats the predecessor", func(f *succession.CommitmentFields) { f.Epoch = f.PredecessorEpoch }, agent.ErrEpochNotNext},
		{"epoch zero", func(f *succession.CommitmentFields) { f.PredecessorEpoch, f.Epoch = ^uint64(0), 0 }, agent.ErrEpochNotNext},
		{"record type", func(f *succession.CommitmentFields) { f.RecordType = succession.RecordType("revocation") }, agent.ErrRecordTypeNotAllowed},
		{"delegation path", func(f *succession.CommitmentFields) { f.DelegationPath = "root>child" }, agent.ErrDelegationPathPresent},
		{"authz digest", func(f *succession.CommitmentFields) { f.AuthzDigest = []byte("digest") }, agent.ErrAuthzDigestPresent},
		{"attestation evidence digest", func(f *succession.CommitmentFields) { f.AttestationEvidenceDigest = []byte("evidence") }, agent.ErrAttestationEvidence},
		{"attestation type", func(f *succession.CommitmentFields) { f.AttestationType = "tpm" }, agent.ErrAttestationEvidence},
		{"commitment version 1", func(f *succession.CommitmentFields) { f.CommitmentVersion = 1 }, agent.ErrCommitmentVersion},
		{"commitment version 3", func(f *succession.CommitmentFields) { f.CommitmentVersion = 3 }, agent.ErrCommitmentVersion},
		{"hash algorithm", func(f *succession.CommitmentFields) { f.HashAlg = "SHA-1" }, agent.ErrHashAlg},
		{"not-before in the past", func(f *succession.CommitmentFields) {
			f.NotBefore = testNow.Add(-11 * time.Minute).Unix()
		}, agent.ErrValidityStart},
		{"not-before in the future", func(f *succession.CommitmentFields) {
			f.NotBefore = testNow.Add(11 * time.Minute).Unix()
			f.NotAfter = f.NotBefore + 3600
		}, agent.ErrValidityStart},
		{"empty window", func(f *succession.CommitmentFields) { f.NotAfter = f.NotBefore }, agent.ErrValidityWindow},
		{"negative window", func(f *succession.CommitmentFields) { f.NotAfter = f.NotBefore - 1 }, agent.ErrValidityWindow},
		{"window over 366 days", func(f *succession.CommitmentFields) {
			f.NotAfter = f.NotBefore + int64(366*24*time.Hour/time.Second) + 1
		}, agent.ErrValidityWindow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := good
			c.mutate(&f)
			_, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: f})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// The window bounds are inclusive: 366 days and a not-before ten minutes off pass.
	edge := good
	edge.NotBefore = testNow.Add(-10 * time.Minute).Unix()
	edge.NotAfter = edge.NotBefore + int64(366*24*time.Hour/time.Second)
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: edge}); err != nil {
		t.Fatalf("commitment at the window edge refused: %v", err)
	}
}

// TestN0071AgentRefusesAnUnattestedSuccessor: with a pinned signer key, the agent
// signs only a successor key the signer attested for this tenant, identity, epoch
// and key, and it refuses before the single-use approval is spent.
func TestN0071AgentRefusesAnUnattestedSuccessor(t *testing.T) {
	pred, successor, authority, attestor := ecdsa(t), ecdsa(t), ecdsa(t), attestationKey(t)
	approval, err := minter.NewDurableSignedTokenAuthorizerForCustody(authority.Public().DER, t.TempDir(), succession.PredecessorCustodyWorkload)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity, TenantID: tenant,
		Signer: pred, Approval: approval, SignerAttestationKey: attestor.Public().DER, Now: fixedClock})
	if err != nil {
		t.Fatal(err)
	}
	fields := fullFields(pred.Public().DER, successor.Public().DER)
	request := signing.MintRequest{IdentityID: identity, TenantID: tenant, DeploymentScope: deployment,
		PredecessorHandle: succession.TenantKeyHandle(tenant, identity, 0), TargetAlgorithm: crypto.ECDSAP256, PolicyRef: fields.PolicyRef}
	payload, err := json.Marshal(minter.AuthorizationToken{IdentityID: identity, TenantID: tenant,
		PredecessorCustody: succession.PredecessorCustodyWorkload, TargetAlgorithm: crypto.ECDSAP256,
		ParamsDigest: minter.RequestParamsDigest(request), Nonce: "n0071-approval"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := minter.SignEnvelope(authority, payload)
	if err != nil {
		t.Fatal(err)
	}
	req := func(f succession.CommitmentFields, attestation []byte) agent.Request {
		return agent.Request{Purpose: agent.Purpose, Fields: f, Authorization: token, SuccessorAttestation: attestation}
	}
	attackerKey := ecdsa(t)
	attackerFields := fields
	attackerFields.SuccessorPub = attackerKey.Public().DER
	otherEpoch := fields
	otherEpoch.Epoch = 2
	otherEpoch.PredecessorEpoch = 1
	otherIdentity := fields
	otherIdentity.IdentityID = "spiffe://d/other"
	otherTenant := fields
	otherTenant.TenantID = "other-tenant"
	otherAlg := fields
	otherAlg.SuccessorAlg = crypto.ECDSAP384

	cases := []struct {
		name string
		req  agent.Request
	}{
		{"no attestation", req(fields, nil)},
		{"empty attestation", req(fields, []byte{})},
		{"garbage attestation", req(fields, []byte("not a signature"))},
		{"oversized attestation", req(fields, make([]byte, succession.MaxSuccessorAttestationBytes+1))},
		{"attested by another key", req(fields, attest(t, attestationKey(t), fields))},
		{"signed by the successor key itself", req(fields, attest(t, successor, fields))},
		{"attestation for another epoch", req(fields, attest(t, attestor, otherEpoch))},
		{"attestation for another identity", req(fields, attest(t, attestor, otherIdentity))},
		{"attestation for another tenant", req(fields, attest(t, attestor, otherTenant))},
		{"attestation for another algorithm label", req(fields, attest(t, attestor, otherAlg))},
		{"attacker key under the attestation of the real key", req(attackerFields, attest(t, attestor, fields))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := a.CoSign(c.req); !errors.Is(err, agent.ErrSuccessorAttestation) {
				t.Fatalf("got %v, want ErrSuccessorAttestation", err)
			}
		})
	}
	// None of those refusals spent the approval: the genuine request still signs once.
	if _, err := a.CoSign(req(fields, attest(t, attestor, fields))); err != nil {
		t.Fatalf("approved, attested co-sign after refusals: %v", err)
	}
	if _, err := a.CoSign(req(fields, attest(t, attestor, fields))); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("approval was not single-use: %v", err)
	}
}

// TestN0071AgentRequiresAPinnedKeyWhenServed: the served agent (an approval
// verifier is set) cannot be built without the pinned signer attestation key.
func TestN0071AgentRequiresAPinnedKeyWhenServed(t *testing.T) {
	approval, err := minter.NewDurableSignedTokenAuthorizerForCustody(ecdsa(t).Public().DER, t.TempDir(), succession.PredecessorCustodyWorkload)
	if err != nil {
		t.Fatal(err)
	}
	cfg := agent.Config{DeploymentScope: deployment, IdentityID: identity, TenantID: tenant, Signer: ecdsa(t), Approval: approval}
	if _, err := agent.New(cfg); err == nil {
		t.Fatal("agent with an approval verifier and no pinned attestation key was constructed")
	}
	cfg.SignerAttestationKey = []byte("not a key")
	if _, err := agent.New(cfg); err == nil {
		t.Fatal("agent with an unparseable pinned attestation key was constructed")
	}
	cfg.SignerAttestationKey = attestationKey(t).Public().DER
	if _, err := agent.New(cfg); err != nil {
		t.Fatalf("agent with a pinned key: %v", err)
	}
}

// TestN0071CoSignOverTransportCarriesTheAttestation drives the full legitimate flow
// and the refusals through the real gRPC transport: the attestation rides in binary
// metadata, a missing or foreign one is refused, and an oversized one is rejected
// before the agent sees it.
func TestN0071CoSignOverTransportCarriesTheAttestation(t *testing.T) {
	pred, successor, attestor := ecdsa(t), ecdsa(t), attestationKey(t)
	cs, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity, TenantID: tenant,
		Signer: pred, SignerAttestationKey: attestor.Public().DER, Now: fixedClock})
	if err != nil {
		t.Fatal(err)
	}
	conn := serveCoSign(t, cs)
	remote := agent.NewRemoteCoSigner(conn)
	fields := predFields(pred.Public().DER)
	attested := fields
	attested.SuccessorAlg, attested.SuccessorPub = successor.Algorithm(), successor.Public().DER

	rec, err := agent.MintWorkloadHeldAuthorized(fields, remote, successor, nil, attest(t, attestor, attested))
	if err != nil {
		t.Fatalf("attested mint over transport: %v", err)
	}
	if err := succession.VerifyRecord(rec); err != nil {
		t.Fatalf("record: %v", err)
	}
	if _, err := agent.MintWorkloadHeldAuthorized(fields, remote, successor, nil, nil); !errors.Is(err, agent.ErrSuccessorAttestation) {
		t.Fatalf("unattested mint over transport: %v", err)
	}
	foreign := attest(t, attestationKey(t), attested)
	if _, err := agent.MintWorkloadHeldAuthorized(fields, remote, successor, nil, foreign); !errors.Is(err, agent.ErrSuccessorAttestation) {
		t.Fatalf("foreign attestation over transport: %v", err)
	}
	// A structural refusal also keeps its identity over the wire.
	bad := fields
	bad.Epoch = 9
	if _, err := agent.MintWorkloadHeldAuthorized(bad, remote, successor, nil, attest(t, attestor, attested)); !errors.Is(err, agent.ErrEpochNotNext) {
		t.Fatalf("epoch refusal over transport: %v", err)
	}
	// Size limit and duplicate metadata at the transport.
	raw := cosignpb.NewCoSignerServiceClient(conn)
	wire := agent.MarshalFields(attested)
	big := metadata.AppendToOutgoingContext(context.Background(), "trstctl-pcas-successor-attestation-bin", string(make([]byte, succession.MaxSuccessorAttestationBytes+1)))
	if _, err := raw.CoSign(big, &cosignpb.CoSignRequest{Purpose: agent.Purpose, Fields: wire}, grpc.WaitForReady(true)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized attestation: %v", err)
	}
	twice := metadata.AppendToOutgoingContext(context.Background(),
		"trstctl-pcas-successor-attestation-bin", "a", "trstctl-pcas-successor-attestation-bin", "b")
	if _, err := raw.CoSign(twice, &cosignpb.CoSignRequest{Purpose: agent.Purpose, Fields: wire}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("duplicate attestation metadata: %v", err)
	}
}
