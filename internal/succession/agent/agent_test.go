// SPDX-License-Identifier: BUSL-1.1

package agent_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/agent"
	"trstctl.com/trstctl/internal/succession/minter"
)

func TestCR332WorkloadAgentReturnsOnlyExactSavedResultAfterLostReply(t *testing.T) {
	pred, successor, authority := ecdsa(t), ecdsa(t), ecdsa(t)
	attestor := attestationKey(t)
	stateDir := t.TempDir()
	clock := testNow
	makeAgent := func() *agent.CoSigner {
		t.Helper()
		approval, err := minter.NewDurableSignedTokenAuthorizerForCustody(authority.Public().DER, stateDir, succession.PredecessorCustodyWorkload)
		if err != nil {
			t.Fatal(err)
		}
		results, err := agent.NewDurableApprovalResults(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity,
			TenantID: tenant, Signer: pred, Approval: approval, ApprovalResults: results,
			SignerAttestationKey: attestor.Public().DER, Now: func() time.Time { return clock }})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	fields := fullFields(pred.Public().DER, successor.Public().DER)
	request := signing.MintRequest{IdentityID: identity, TenantID: tenant,
		DeploymentScope: deployment, PredecessorHandle: succession.TenantKeyHandle(tenant, identity, 0),
		TargetAlgorithm: crypto.ECDSAP256, PolicyRef: fields.PolicyRef}
	payload, err := json.Marshal(minter.AuthorizationToken{IdentityID: identity, TenantID: tenant,
		PredecessorCustody: succession.PredecessorCustodyWorkload,
		TargetAlgorithm:    crypto.ECDSAP256, ParamsDigest: minter.RequestParamsDigest(request), Nonce: "lost-reply-approval"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := minter.SignEnvelope(authority, payload)
	if err != nil {
		t.Fatal(err)
	}
	req := agent.Request{Purpose: agent.Purpose, Fields: fields, Authorization: token,
		SuccessorAttestation: attest(t, attestor, fields)}
	first, err := makeAgent().CoSign(req)
	if err != nil {
		t.Fatal(err)
	}
	again, err := makeAgent().CoSign(req)
	if err != nil || !bytes.Equal(again.Signature, first.Signature) {
		t.Fatalf("lost reply did not return the exact durable signature: err=%v", err)
	}
	// The retry may arrive long after the commitment's not-before: it signs nothing
	// new, so the saved signature is still returned.
	clock = testNow.Add(3 * time.Hour)
	if again, err := makeAgent().CoSign(req); err != nil || !bytes.Equal(again.Signature, first.Signature) {
		t.Fatalf("late retry did not return the exact durable signature: err=%v", err)
	}
	// A retry whose attestation no longer verifies is refused even when saved.
	badAttest := req
	badAttest.SuccessorAttestation = attest(t, attestationKey(t), fields)
	if _, err := makeAgent().CoSign(badAttest); !errors.Is(err, agent.ErrSuccessorAttestation) {
		t.Fatalf("retry with a foreign attestation: %v", err)
	}
	clock = testNow
	req.Fields.PolicyRef = "different-policy"
	if _, err := makeAgent().CoSign(req); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("spent token replayed for a different commitment: %v", err)
	}
}

func TestCR332WorkloadAgentRequiresIndependentSingleUseApproval(t *testing.T) {
	pred, successor := ecdsa(t), ecdsa(t)
	authority := ecdsa(t)
	attestor := attestationKey(t)
	stateDir := t.TempDir()
	approval, err := minter.NewDurableSignedTokenAuthorizerForCustody(authority.Public().DER, stateDir, succession.PredecessorCustodyWorkload)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity,
		TenantID: tenant, Signer: pred, Approval: approval,
		SignerAttestationKey: attestor.Public().DER, Now: fixedClock})
	if err != nil {
		t.Fatal(err)
	}
	fields := fullFields(pred.Public().DER, successor.Public().DER)
	base := agent.Request{Purpose: agent.Purpose, Fields: fields, SuccessorAttestation: attest(t, attestor, fields)}
	if _, err := a.CoSign(base); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("unapproved co-sign: %v", err)
	}
	request := signing.MintRequest{IdentityID: identity, TenantID: tenant,
		DeploymentScope: deployment, PredecessorHandle: succession.TenantKeyHandle(tenant, identity, 0),
		TargetAlgorithm: crypto.ECDSAP256, PolicyRef: fields.PolicyRef}
	payload, err := json.Marshal(minter.AuthorizationToken{IdentityID: identity, TenantID: tenant,
		PredecessorCustody: succession.PredecessorCustodyWorkload,
		TargetAlgorithm:    crypto.ECDSAP256, ParamsDigest: minter.RequestParamsDigest(request), Nonce: "cr332-workload-1"})
	if err != nil {
		t.Fatal(err)
	}
	base.Authorization, err = minter.SignEnvelope(authority, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CoSign(base); err != nil {
		t.Fatalf("approved co-sign: %v", err)
	}
	if _, err := a.CoSign(base); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("replayed co-sign: %v", err)
	}
	reopened, err := minter.NewDurableSignedTokenAuthorizerForCustody(authority.Public().DER, stateDir, succession.PredecessorCustodyWorkload)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity,
		TenantID: tenant, Signer: pred, Approval: reopened,
		SignerAttestationKey: attestor.Public().DER, Now: fixedClock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.CoSign(base); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("replayed co-sign after restart: %v", err)
	}
	changed := base
	changed.Fields.PolicyRef = "different-policy"
	changed.SuccessorAttestation = attest(t, attestor, changed.Fields)
	if _, err := a.CoSign(changed); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("misbound co-sign: %v", err)
	}
}

const (
	deployment = "spiffe://d"
	identity   = "spiffe://d/id"
	tenant     = "t"
)

func ecdsa(t *testing.T) crypto.Signer {
	t.Helper()
	s, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testNow is the agent clock the fixtures are built around.
var testNow = time.Unix(1_700_000_000, 0)

func fixedClock() time.Time { return testNow }

// attestationKey is a stand-in for the isolated signer's successor-attestation key.
func attestationKey(t *testing.T) crypto.Signer {
	t.Helper()
	s, err := crypto.NewSoftwareBackend().GenerateKey(succession.SuccessorAttestationAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// attest signs the successor binding of f the way the isolated signer does.
func attest(t *testing.T, attestor crypto.Signer, f succession.CommitmentFields) []byte {
	t.Helper()
	msg, err := succession.SuccessorAttestationMessage(f.TenantID, f.IdentityID, f.Epoch, f.SuccessorAlg, f.SuccessorPub)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := attestor.Sign(msg, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func newAgent(t *testing.T, pred crypto.Signer) *agent.CoSigner {
	t.Helper()
	a, err := agent.New(agent.Config{DeploymentScope: deployment, IdentityID: identity, TenantID: tenant, Signer: pred, Now: fixedClock})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// predFields are the signer-supplied predecessor-side commitment fields (the
// successor is filled in by MintWorkloadHeld).
func predFields(predPub []byte) succession.CommitmentFields {
	return succession.CommitmentFields{
		DeploymentScope: deployment, IdentityID: identity, TenantID: tenant,
		PredecessorEpoch: 0, Epoch: 1,
		PredecessorAlg: crypto.ECDSAP256, PredecessorPub: predPub,
		PolicyRef: "p", HashAlg: succession.HashAlgSHA256,
		NotBefore: testNow.Unix(), NotAfter: testNow.Add(24 * time.Hour).Unix(),
		CommitmentVersion: 2,
	}
}

func fullFields(predPub, succPub []byte) succession.CommitmentFields {
	f := predFields(predPub)
	f.SuccessorAlg, f.SuccessorPub = crypto.ECDSAP256, succPub
	return f
}

// TestSuccession_WorkloadHeldPredecessor: the FIG. 5 flow yields a record VerifyRecord
// accepts; the predecessor (first) signature was obtained under signer control by
// verifying it against the commitment the signer supplied (PCAS-claim-19 / INV-1).
func TestSuccession_WorkloadHeldPredecessor(t *testing.T) {
	pred := ecdsa(t)
	succ := ecdsa(t) // successor generated by the signer
	rec, err := agent.MintWorkloadHeld(predFields(pred.Public().DER), newAgent(t, pred), succ)
	if err != nil {
		t.Fatalf("MintWorkloadHeld: %v", err)
	}
	if err := succession.VerifyRecord(rec); err != nil {
		t.Fatalf("VerifyRecord rejected the workload-held record: %v", err)
	}
	// The predecessor limb is the agent's key; the successor limb is the signer's.
	commitment, _ := succession.Commit(rec.Fields)
	if err := crypto.VerifyMessage(pred.Public().DER, commitment, rec.PredecessorAtt); err != nil {
		t.Fatalf("predecessor attestation not from the agent key: %v", err)
	}
	if rec.Fields.SuccessorAlg != succ.Algorithm() || string(rec.Fields.SuccessorPub) != string(succ.Public().DER) {
		t.Fatal("successor not the signer-generated key")
	}
}

// TestAgent_RefusesOpaqueBytes: the agent signs only under its succession co-sign
// Purpose and only a well-formed, domain-separated commitment; a foreign purpose or a
// malformed request is refused (FIG. 5 oracle-prevention).
func TestAgent_RefusesOpaqueBytes(t *testing.T) {
	pred := ecdsa(t)
	a := newAgent(t, pred)
	f := fullFields(pred.Public().DER, ecdsa(t).Public().DER)

	for _, p := range []string{"", "some.other.purpose", "sign-me"} {
		if _, err := a.CoSign(agent.Request{Purpose: p, Fields: f}); !errors.Is(err, agent.ErrForeignPurpose) {
			t.Fatalf("purpose %q: got %v, want ErrForeignPurpose", p, err)
		}
	}
	// Correct purpose + binding but a non-canonical (aliased/malformed) commitment:
	// reconstruction fails, so the agent never signs it.
	bad := f
	bad.SuccessorAlg = "NOT-AN-ALGORITHM"
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: bad}); !errors.Is(err, agent.ErrMalformed) {
		t.Fatalf("malformed commitment: got %v, want ErrMalformed", err)
	}
}

// TestAgent_RefusesForeignIdentityOrTenant: the agent refuses a commitment naming an
// identity, tenant, deployment, or predecessor key that is not its own (FIG. 5).
func TestAgent_RefusesForeignIdentityOrTenant(t *testing.T) {
	pred := ecdsa(t)
	a := newAgent(t, pred)
	succPub := ecdsa(t).Public().DER

	foreignID := fullFields(pred.Public().DER, succPub)
	foreignID.IdentityID = "spiffe://d/someone-else"
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: foreignID}); !errors.Is(err, agent.ErrForeignBinding) {
		t.Fatalf("foreign identity: got %v, want ErrForeignBinding", err)
	}
	foreignTenant := fullFields(pred.Public().DER, succPub)
	foreignTenant.TenantID = "other-tenant"
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: foreignTenant}); !errors.Is(err, agent.ErrForeignBinding) {
		t.Fatalf("foreign tenant: got %v, want ErrForeignBinding", err)
	}
	// A request naming a different predecessor key is refused even for this identity.
	notPred := fullFields(ecdsa(t).Public().DER, succPub)
	if _, err := a.CoSign(agent.Request{Purpose: agent.Purpose, Fields: notPred}); !errors.Is(err, agent.ErrNotPredecessor) {
		t.Fatalf("foreign predecessor key: got %v, want ErrNotPredecessor", err)
	}
}

// TestWorkloadHeld_RequiresInclusionProof: a workload-held-predecessor record is
// rejected by the RP without a valid transparency-log inclusion proof — which is what
// distinguishes the authentic chain from a fork minted with an exfiltrated key.
func TestWorkloadHeld_RequiresInclusionProof(t *testing.T) {
	pred := ecdsa(t)
	rec, err := agent.MintWorkloadHeld(predFields(pred.Public().DER), newAgent(t, pred), ecdsa(t))
	if err != nil {
		t.Fatal(err)
	}
	okVerify := func([]byte) error { return nil }

	// Fork simulation: the record is validly dual-signed (an exfiltrated key could
	// produce this) but is NOT logged — no inclusion proof — so the RP rejects it.
	if err := agent.VerifyWorkloadHeld(rec, okVerify); !errors.Is(err, agent.ErrInclusionRequired) {
		t.Fatalf("unlogged workload-held record: got %v, want ErrInclusionRequired", err)
	}
	// With a present, valid inclusion proof the record is accepted.
	rec.InclusionProof = []byte("inclusion-proof")
	if err := agent.VerifyWorkloadHeld(rec, okVerify); err != nil {
		t.Fatalf("logged workload-held record rejected: %v", err)
	}
	// A present-but-invalid inclusion proof is rejected.
	if err := agent.VerifyWorkloadHeld(rec, func([]byte) error { return errors.New("not included") }); err == nil {
		t.Fatal("a record with an invalid inclusion proof was accepted")
	}
}

// maliciousAgent co-signs a commitment for a DIFFERENT epoch than the signer supplied.
type maliciousAgent struct {
	signer      crypto.Signer
	bumpEpochTo uint64
}

func (m *maliciousAgent) CoSign(req agent.Request) (agent.Response, error) {
	f := req.Fields
	f.Epoch = m.bumpEpochTo // attempt to advance/regress the epoch
	commitment, err := succession.Commit(f)
	if err != nil {
		return agent.Response{}, err
	}
	sig, err := m.signer.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return agent.Response{}, err
	}
	return agent.Response{Signature: sig}, nil
}

// TestWorkloadHeld_AgentCannotChangeEpoch: the agent cannot advance or regress the
// epoch — a co-signature over any commitment other than the signer's fails the
// signer's verification, so epoch monotonicity stays solely the signer's (AC5).
func TestWorkloadHeld_AgentCannotChangeEpoch(t *testing.T) {
	pred := ecdsa(t)
	mal := &maliciousAgent{signer: pred, bumpEpochTo: 5}
	if _, err := agent.MintWorkloadHeld(predFields(pred.Public().DER), mal, ecdsa(t)); !errors.Is(err, agent.ErrCoSignInvalid) {
		t.Fatalf("agent altered the epoch undetected: got %v, want ErrCoSignInvalid", err)
	}
}
