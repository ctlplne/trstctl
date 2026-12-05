// SPDX-License-Identifier: BUSL-1.1

package gate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/gate"
	"trstctl.com/trstctl/internal/decommission/record"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/signing"
)

const (
	quorumTenant   = "tenant-quorum"
	quorumKey      = "key://tenant-quorum/root-ca"
	quorumKeyClass = "root-ca"
	quorumEpoch    = 7
)

// Guard for VDEC-claim-11.
func TestQuorum_RequiredAndBound(t *testing.T) {
	ctx := context.Background()
	operators := quorumOperators(t, "alice", "bob", "carol")
	policy := signedQuorumPolicy(operators, 2)
	g, err := gate.New(gate.Config{
		SignerID:     "test-signer",
		Sink:         gate.NewMemorySink(),
		QuorumPolicy: policy,
		Now:          func() time.Time { return time.Unix(1800000500, 0) },
	})
	if err != nil {
		t.Fatalf("New gate: %v", err)
	}
	t.Cleanup(g.Destroy)

	dep := depstate.Dependent{Class: depstate.DependentCredential, ID: "credential:issuer-root"}
	events := []eventspec.Event{
		mustQuorumDepEvent(t, 1, depstate.DependencyRegisteredV1{TenantID: quorumTenant, KeyID: quorumKey, Dependent: dep}),
		mustQuorumDepEvent(t, 2, depstate.ReprotectionCompletedV1{TenantID: quorumTenant, KeyID: quorumKey, JobID: "job-root", Dependent: dep, SuccessorKeyID: "key://tenant-quorum/successor"}),
	}

	repeatedOperator := quorumDestroyRequest(t, events, nil,
		operators.approve(t, "alice", quorumSubject()), operators.approve(t, "alice", quorumSubject()))
	if decision, err := g.VerifyGatedDestroy(ctx, repeatedOperator); !errors.Is(err, gate.ErrQuorumNotMet) || decision.Approved {
		t.Fatalf("repeated operator decision = %+v err = %v, want quorum refusal", decision, err)
	}

	authorizedQuorum := quorumDestroyRequest(t, events, []string{"mallory"},
		operators.approve(t, "bob", quorumSubject()), operators.approve(t, "alice", quorumSubject()))
	decision, err := g.VerifyGatedDestroy(ctx, authorizedQuorum)
	if err != nil {
		t.Fatalf("VerifyGatedDestroy authorized quorum: %v", err)
	}
	if !decision.Approved {
		t.Fatalf("authorized quorum was not approved: %+v", decision)
	}
	evidence, err := gate.DecodeQuorumEvidence(decision.Authorization)
	if err != nil {
		t.Fatalf("DecodeQuorumEvidence: %v", err)
	}
	if evidence.Threshold != 2 || evidence.ApprovalCount != 2 || !evidence.Satisfied || !bytes.Equal(evidence.ApproverDigest, gate.NormalizeQuorumEvidence(evidence).ApproverDigest) {
		t.Fatalf("quorum evidence = %+v, want threshold-satisfied distinct evidence", evidence)
	}
	if got := evidence.Approvers; len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("approvers = %#v, want distinct sorted alice/bob", got)
	}

	minter, err := record.NewMinter(record.Config{
		SignerID:  "test-vdec-signer",
		Algorithm: crypto.ECDSAP256,
		Now:       func() time.Time { return time.Unix(1800000600, 0) },
	})
	if err != nil {
		t.Fatalf("NewMinter: %v", err)
	}
	t.Cleanup(minter.Destroy)
	rec, err := minter.Mint(ctx, record.MintRequest{
		TenantID:               quorumTenant,
		StableKeyID:            quorumKey,
		FinalEpoch:             quorumEpoch,
		CompletionEventsDigest: []byte("completion-digest"),
		RequiredSetDigest:      decision.Evidence,
		QuorumEvidence:         &evidence,
		DestructionEvidence: record.EvidenceFromDestruction(gate.DestructionEvidence{
			Kind:               gate.TypeCustodyHSMDestroyed,
			TenantID:           quorumTenant,
			StableKeyID:        quorumKey,
			FinalEpoch:         quorumEpoch,
			AttestationClass:   gate.ClassCertifiedHardware,
			AttestationClassID: gate.ClassCertifiedHardware.ID(),
			Record:             []byte("destroy attestation"),
			Digest:             []byte("destroy evidence digest"),
		}),
		AuditChainHead: "audit-head-after-destroy",
	})
	if err != nil {
		t.Fatalf("Mint with quorum evidence: %v", err)
	}
	if rec.Commitment.QuorumEvidence == nil {
		t.Fatal("record commitment did not bind quorum evidence")
	}
	wantDigest, err := gate.QuorumEvidenceDigest(evidence)
	if err != nil {
		t.Fatalf("QuorumEvidenceDigest want: %v", err)
	}
	gotDigest, err := gate.QuorumEvidenceDigest(*rec.Commitment.QuorumEvidence)
	if err != nil {
		t.Fatalf("QuorumEvidenceDigest got: %v", err)
	}
	if !bytes.Equal(gotDigest, wantDigest) {
		t.Fatal("record commitment bound different quorum evidence")
	}
	if err := record.VerifyRecord(rec, minter.PublicKey()); err != nil {
		t.Fatalf("VerifyRecord with quorum evidence: %v", err)
	}

	tampered := rec
	tamperedQuorum := *rec.Commitment.QuorumEvidence
	tamperedQuorum.Approvers = []string{"alice", "carol"}
	tampered.Commitment.QuorumEvidence = &tamperedQuorum
	if err := record.VerifyRecord(tampered, minter.PublicKey()); !errors.Is(err, record.ErrUnverified) {
		t.Fatalf("VerifyRecord tampered quorum evidence error = %v, want unverified", err)
	}
}

func TestQuorum_PublicEvidenceCanOmitOperatorIdentities(t *testing.T) {
	original := gate.QuorumEvidence{
		KeyClass: quorumKeyClass, Threshold: 2, AuthorizedCount: 3,
		Approvers: []string{"alice@example.test", "bob@example.test"},
	}
	redacted, err := gate.RedactQuorumEvidence(original)
	if err != nil {
		t.Fatal(err)
	}
	if !redacted.ApproversRedacted || len(redacted.Approvers) != 0 || redacted.ApprovalCount != 2 ||
		len(redacted.ApproverDigest) != 32 || !redacted.Satisfied {
		t.Fatalf("redacted quorum = %+v", redacted)
	}
	encoded, err := gate.EncodeQuorumEvidence(redacted)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("alice")) || bytes.Contains(encoded, []byte("bob")) {
		t.Fatalf("public quorum evidence retained operator identity: %s", encoded)
	}
	decoded, err := gate.DecodeQuorumEvidence(encoded)
	if err != nil || !decoded.ApproversRedacted || decoded.ApprovalCount != 2 {
		t.Fatalf("decode redacted quorum = %+v err=%v", decoded, err)
	}
}

func quorumDestroyRequest(t *testing.T, events []eventspec.Event, approvals []string, signatures ...gate.QuorumApprovalSignatureV1) signing.GatedDestroyRequest {
	t.Helper()
	bound := uint64(len(events))
	bounded := gate.BoundEvents(events, bound)
	proj, err := depstate.Fold(bounded)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	state, ok := proj.Lookup(quorumTenant, quorumKey)
	if !ok {
		t.Fatalf("missing dependency state for quorum test")
	}
	requiredSet, err := gate.RequiredSetBytes(state)
	if err != nil {
		t.Fatalf("RequiredSetBytes: %v", err)
	}
	requiredDigest, err := gate.RequiredSetDigest(state)
	if err != nil {
		t.Fatalf("RequiredSetDigest: %v", err)
	}
	segment, err := gate.EncodeLedgerSegment(quorumEpoch, events)
	if err != nil {
		t.Fatalf("EncodeLedgerSegment: %v", err)
	}
	destroyContext, err := gate.EncodeDestroyContext(quorumKeyClass)
	if err != nil {
		t.Fatalf("EncodeDestroyContext: %v", err)
	}
	quorumApprovals, err := gate.EncodeQuorumApprovals(quorumKeyClass, approvals, signatures...)
	if err != nil {
		t.Fatalf("EncodeQuorumApprovals: %v", err)
	}
	return signing.GatedDestroyRequest{
		TenantID:             quorumTenant,
		Handle:               "signer-handle-root",
		SubjectRef:           quorumKey,
		AssertedFinalEpoch:   quorumEpoch,
		LedgerPosition:       bound,
		RequiredSet:          requiredSet,
		RequiredSetDigest:    requiredDigest,
		SatisfactionEvidence: segment,
		Approvals:            quorumApprovals,
		AuditChainHead:       gate.AuditChainHead(bounded),
		Context:              destroyContext,
	}
}

func mustQuorumDepEvent(t *testing.T, seq uint64, payload depstate.Payload) eventspec.Event {
	t.Helper()
	ev, err := depstate.Encode(payload)
	if err != nil {
		t.Fatalf("depstate.Encode(%T): %v", payload, err)
	}
	ev.Sequence = seq
	ev.SchemaVersion = depstate.SchemaV1
	return ev
}

const quorumNow = 1800000500

type quorumOperatorKeys map[string]crypto.Signer

func quorumOperators(t *testing.T, names ...string) quorumOperatorKeys {
	t.Helper()
	out := quorumOperatorKeys{}
	for _, name := range names {
		signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = signer
	}
	return out
}

func signedQuorumPolicy(ops quorumOperatorKeys, threshold int) gate.QuorumPolicy {
	req := gate.QuorumRequirement{OperatorKeys: map[string]crypto.PublicKey{}}
	req.Threshold = threshold
	for name, signer := range ops {
		req.Operators = append(req.Operators, name)
		req.OperatorKeys[name] = signer.Public()
	}
	return gate.QuorumPolicy{quorumKeyClass: req}
}

func quorumSubject() gate.ApprovalSubject {
	return gate.ApprovalSubject{TenantID: quorumTenant, StableKeyID: quorumKey, FinalEpoch: quorumEpoch}
}

func (ops quorumOperatorKeys) approve(t *testing.T, operator string, subject gate.ApprovalSubject) gate.QuorumApprovalSignatureV1 {
	t.Helper()
	return ops.approveWith(t, ops[operator], operator, subject, quorumNow+3600)
}

func (ops quorumOperatorKeys) approveWith(t *testing.T, signer crypto.Signer, operator string, subject gate.ApprovalSubject, notAfter int64) gate.QuorumApprovalSignatureV1 {
	t.Helper()
	statement, err := gate.ApprovalStatement(subject, quorumKeyClass, operator, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(statement, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return gate.QuorumApprovalSignatureV1{Operator: operator, NotAfter: notAfter, Signature: sig}
}

// N0029: the signer's quorum counts an operator only through that operator's
// signature over this exact destruction. Names the control plane writes, a
// signature by another key, an approval of another key or epoch, and an
// expired approval do not count.
func TestN0029QuorumCountsOnlyOperatorSignaturesOverThisDestruction(t *testing.T) {
	ctx := context.Background()
	ops := quorumOperators(t, "alice", "bob", "carol")
	g, err := gate.New(gate.Config{
		SignerID: "test-signer", Sink: gate.NewMemorySink(), QuorumPolicy: signedQuorumPolicy(ops, 2),
		Now: func() time.Time { return time.Unix(quorumNow, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Destroy)
	dep := depstate.Dependent{Class: depstate.DependentCredential, ID: "credential:issuer-root"}
	events := []eventspec.Event{
		mustQuorumDepEvent(t, 1, depstate.DependencyRegisteredV1{TenantID: quorumTenant, KeyID: quorumKey, Dependent: dep}),
		mustQuorumDepEvent(t, 2, depstate.ReprotectionCompletedV1{TenantID: quorumTenant, KeyID: quorumKey, JobID: "job-root", Dependent: dep, SuccessorKeyID: "key://tenant-quorum/successor"}),
	}
	alice := ops.approve(t, "alice", quorumSubject())
	otherKey := quorumSubject()
	otherKey.StableKeyID = "key://tenant-quorum/other-ca"
	otherEpoch := quorumSubject()
	otherEpoch.FinalEpoch = quorumEpoch + 1
	otherTenant := quorumSubject()
	otherTenant.TenantID = "tenant-other"
	forger, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]signing.GatedDestroyRequest{
		"names only":          quorumDestroyRequest(t, events, []string{"alice", "bob"}),
		"one signature":       quorumDestroyRequest(t, events, []string{"alice", "bob"}, alice),
		"forged bob":          quorumDestroyRequest(t, events, nil, alice, ops.approveWith(t, forger, "bob", quorumSubject(), quorumNow+60)),
		"bob approved other":  quorumDestroyRequest(t, events, nil, alice, ops.approve(t, "bob", otherKey)),
		"bob other epoch":     quorumDestroyRequest(t, events, nil, alice, ops.approve(t, "bob", otherEpoch)),
		"bob other tenant":    quorumDestroyRequest(t, events, nil, alice, ops.approve(t, "bob", otherTenant)),
		"bob expired":         quorumDestroyRequest(t, events, nil, alice, ops.approveWith(t, ops["bob"], "bob", quorumSubject(), quorumNow-1)),
		"unlisted operator":   quorumDestroyRequest(t, events, nil, alice, ops.approveWith(t, forger, "mallory", quorumSubject(), quorumNow+60)),
		"relabelled operator": quorumDestroyRequest(t, events, nil, alice, ops.approveWith(t, ops["alice"], "bob", quorumSubject(), quorumNow+60)),
	} {
		if decision, err := g.VerifyGatedDestroy(ctx, req); !errors.Is(err, gate.ErrQuorumNotMet) || decision.Approved {
			t.Fatalf("%s: decision = %+v err = %v, want quorum refusal", name, decision, err)
		}
	}
	decision, err := g.VerifyGatedDestroy(ctx, quorumDestroyRequest(t, events, nil, alice, ops.approve(t, "carol", quorumSubject())))
	if err != nil || !decision.Approved {
		t.Fatalf("two signed approvals: decision = %+v err = %v", decision, err)
	}
	evidence, err := gate.DecodeQuorumEvidence(decision.Authorization)
	if err != nil || evidence.ApprovalsUnsigned || len(evidence.Approvers) != 2 || evidence.Approvers[0] != "alice" || evidence.Approvers[1] != "carol" {
		t.Fatalf("evidence = %+v err = %v", evidence, err)
	}
}

// N0029: a policy must give every operator a key or opt out of signatures
// explicitly, and the opt-out is recorded in the quorum evidence.
func TestN0029QuorumPolicyNeedsOperatorKeysOrARecordedOptOut(t *testing.T) {
	ops := quorumOperators(t, "alice", "bob")
	pemOf := func(name string) string { return string(crypto.MarshalPublicKeyPEM(ops[name].Public().DER)) }
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"no keys":            {`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":2,"operators":["alice","bob"]}]}`, "lists no key for operator"},
		"missing one key":    {`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":2,"operators":["alice","bob"],"operator_keys":{"alice":` + jsonString(pemOf("alice")) + `}}]}`, "lists no key for operator \"bob\""},
		"key for a stranger": {`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":1,"operators":["alice"],"operator_keys":{"alice":` + jsonString(pemOf("alice")) + `,"bob":` + jsonString(pemOf("bob")) + `}}]}`, "not a listed operator"},
		"opt-out with keys":  {`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":1,"operators":["alice"],"unsigned_approvals":true,"operator_keys":{"alice":` + jsonString(pemOf("alice")) + `}}]}`, "sets unsigned_approvals and lists operator keys"},
		"bad pem":            {`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":1,"operators":["alice"],"operator_keys":{"alice":"nope"}}]}`, "operator \"alice\" key"},
	} {
		if _, err := gate.DecodeQuorumPolicy([]byte(tc.body)); err == nil || !strings.Contains(err.Error(), strings.ReplaceAll(tc.want, `\"`, `"`)) {
			t.Fatalf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	keyed, err := gate.DecodeQuorumPolicy([]byte(`{"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":2,"operators":["alice","bob"],"operator_keys":{"alice":` + jsonString(pemOf("alice")) + `,"bob":` + jsonString(pemOf("bob")) + `}}]}`))
	if err != nil {
		t.Fatalf("keyed policy: %v", err)
	}
	if req, ok := keyed.Requirement("ca-signing-key"); !ok || req.UnsignedApprovals || len(req.OperatorKeys) != 2 {
		t.Fatalf("keyed requirement = %+v", req)
	}
	unsigned, err := gate.DecodeQuorumPolicy([]byte(`{"version":1,"requirements":[{"key_class":"root-ca","threshold":2,"operators":["alice","bob"],"unsigned_approvals":true}]}`))
	if err != nil {
		t.Fatalf("opt-out policy: %v", err)
	}
	raw, err := gate.EncodeQuorumApprovals(quorumKeyClass, []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := unsigned.VerifyApprovals(quorumKeyClass, raw, quorumSubject(), time.Unix(quorumNow, 0))
	if err != nil || !ev.ApprovalsUnsigned {
		t.Fatalf("opt-out evidence = %+v err = %v, want approvals_unsigned recorded", ev, err)
	}
	redacted, err := gate.RedactQuorumEvidence(ev)
	if err != nil || !redacted.ApprovalsUnsigned {
		t.Fatalf("public evidence dropped the opt-out: %+v err = %v", redacted, err)
	}
	if err := unsigned.VerifyEvidence(quorumKeyClass, gate.QuorumEvidence{KeyClass: quorumKeyClass, Threshold: 2, AuthorizedCount: 2, Approvers: []string{"alice", "bob"}}); err == nil {
		t.Fatal("evidence claiming signed approvals verified under an unsigned policy")
	}
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
