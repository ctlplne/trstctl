// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"testing"
	"time"

	bgquorum "trstctl.com/trstctl/internal/breakglass/quorum"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/gate"
)

// N0029: operators' signed approvals are frozen into the retirement command
// and reach the signer in the approvals bytes it verifies; a command recorded
// without them keeps its earlier identity.
func TestN0029ApprovalSignaturesTravelFromTheCommandToTheSigner(t *testing.T) {
	base := validRequested()
	legacyID := CommandEventID(base)
	ops := map[string]crypto.Signer{}
	policy := gate.QuorumRequirement{Quorum: bgquorum.Quorum{Threshold: 2}, OperatorKeys: map[string]crypto.PublicKey{}}
	for _, name := range []string{"alice", "bob"} {
		signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		ops[name] = signer
		policy.Operators = append(policy.Operators, name)
		policy.OperatorKeys[name] = signer.Public()
	}
	subject := gate.ApprovalSubject{TenantID: base.TenantID, StableKeyID: base.KeyID, FinalEpoch: base.FinalEpoch}
	notAfter := time.Now().Add(time.Hour).Unix()
	var signatures []gate.QuorumApprovalSignatureV1
	for _, name := range []string{"bob", "alice"} {
		statement, err := gate.ApprovalStatement(subject, base.KeyClass, name, notAfter)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := ops[name].Sign(statement, crypto.SignOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, gate.QuorumApprovalSignatureV1{Operator: name, NotAfter: notAfter, Signature: sig})
	}

	signed := base
	signed.ApprovalSignatures = normalizedApprovalSignatures(signatures)
	if CommandEventID(signed) == legacyID {
		t.Fatal("the command identity does not bind its approval signatures")
	}
	if got := normalizedApprovalSignatures([]gate.QuorumApprovalSignatureV1{signatures[1], signatures[0]}); got[0].Operator != "alice" || got[1].Operator != "bob" {
		t.Fatalf("approval order is not canonical: %+v", got)
	}
	ev, err := EncodeRequested(signed)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRequested(ev)
	if err != nil || len(decoded.ApprovalSignatures) != 2 {
		t.Fatalf("decoded command signatures = %+v err=%v", decoded.ApprovalSignatures, err)
	}
	raw, err := EncodeApprovals(decoded.KeyClass, []string{"operator-who-asked"}, decoded.ApprovalSignatures...)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := gate.QuorumPolicy{base.KeyClass: policy}.VerifyApprovals(base.KeyClass, raw, subject, time.Now())
	if err != nil || len(evidence.Approvers) != 2 {
		t.Fatalf("signer-side verification of the frozen approvals = %+v err=%v", evidence, err)
	}
}
