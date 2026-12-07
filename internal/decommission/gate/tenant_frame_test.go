// SPDX-License-Identifier: BUSL-1.1

package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/signing"
)

// tenantFrameRequest builds the request the control plane sends for the first
// n events of a tenant: the position, required set and audit head are all in
// the tenant frame.
func tenantFrameRequest(t *testing.T, events []eventspec.Event, n int) signing.GatedDestroyRequest {
	t.Helper()
	prefix := events[:n]
	state, ordinal, found, err := FoldKeyTenantFrame(testTenant, testKey, prefix)
	if err != nil || !found {
		t.Fatalf("FoldKeyTenantFrame found=%v err=%v", found, err)
	}
	requiredSet, err := RequiredSetBytesTenant(state, ordinal)
	if err != nil {
		t.Fatal(err)
	}
	requiredDigest, err := RequiredSetDigestTenant(state, ordinal)
	if err != nil {
		t.Fatal(err)
	}
	segment, err := EncodeLedgerSegment(testEpoch, events)
	if err != nil {
		t.Fatal(err)
	}
	return signing.GatedDestroyRequest{
		TenantID: testTenant, Handle: testHandle, SubjectRef: testKey, AssertedFinalEpoch: testEpoch,
		TenantPosition: uint64(n), RequiredSet: requiredSet, RequiredSetDigest: requiredDigest, // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
		SatisfactionEvidence: segment, AuditChainHead: AuditChainHeadTenant(prefix),
	}
}

func tenantFrameEvents(t *testing.T, sequences [3]uint64) []eventspec.Event {
	t.Helper()
	a := depstate.Dependent{Class: depstate.DependentCiphertext, ID: "ciphertext:bucket-a/object-1"}
	b := depstate.Dependent{Class: depstate.DependentWrappedKey, ID: "wrapped-key:dek-7"}
	return []eventspec.Event{
		mustDepEvent(t, sequences[0], depstate.DependencyRegisteredV1{TenantID: testTenant, KeyID: testKey, Dependent: a}),
		mustDepEvent(t, sequences[1], depstate.DependencyRegisteredV1{TenantID: testTenant, KeyID: testKey, Dependent: b}),
		mustDepEvent(t, sequences[2], depstate.ReprotectionCompletedV1{TenantID: testTenant, KeyID: testKey, JobID: "job-a", Dependent: a, SuccessorKeyID: "key://tenant-a/successor"}),
	}
}

// A second tenant's activity moves the deployment stream positions of this
// tenant's events but never the position, required set or audit head the
// artifacts carry.
func TestTenantFrameIgnoresOtherTenantsActivity(t *testing.T) {
	quiet := tenantFrameEvents(t, [3]uint64{1, 2, 3})
	busy := tenantFrameEvents(t, [3]uint64{4001, 88002, 912003})
	reqQuiet := tenantFrameRequest(t, quiet, 3)
	reqBusy := tenantFrameRequest(t, busy, 3)
	if reqQuiet.TenantPosition != 3 || reqBusy.TenantPosition != 3 || reqQuiet.LedgerPosition != 0 {
		t.Fatalf("positions = %d / %d (ledger %d), want tenant ordinal 3 and no ledger position",
			reqQuiet.TenantPosition, reqBusy.TenantPosition, reqQuiet.LedgerPosition)
	}
	if !bytes.Equal(reqQuiet.RequiredSet, reqBusy.RequiredSet) || !bytes.Equal(reqQuiet.RequiredSetDigest, reqBusy.RequiredSetDigest) ||
		!bytes.Equal(reqQuiet.AuditChainHead, reqBusy.AuditChainHead) {
		t.Fatal("required set or audit head changed with another tenant's stream activity")
	}
	for _, raw := range []string{"4001", "88002", "912003", "ledger_position"} {
		if strings.Contains(string(reqBusy.RequiredSet), raw) {
			t.Fatalf("tenant-frame required set %s leaks %q", reqBusy.RequiredSet, raw)
		}
	}
	g := newTestGate(t, NewMemorySink())
	for name, req := range map[string]signing.GatedDestroyRequest{"quiet": reqQuiet, "busy": reqBusy} {
		decision, err := g.VerifyGatedDestroy(context.Background(), req)
		if err != nil || decision.Approved || len(decision.RefusalRecord) == 0 {
			t.Fatalf("%s: decision approved=%v refusal=%d err=%v", name, decision.Approved, len(decision.RefusalRecord), err)
		}
		artifact, err := DecodeRefusalArtifact(decision.RefusalRecord)
		if err != nil {
			t.Fatal(err)
		}
		if artifact.Body.TenantPosition != 3 || artifact.Body.LedgerPosition != 0 {
			t.Fatalf("%s: refusal body positions tenant=%d ledger=%d", name, artifact.Body.TenantPosition, artifact.Body.LedgerPosition)
		}
		// Verification needs only the signer's public key.
		trusted := map[string]crypto.PublicKey{artifact.KeyID: {Algorithm: artifact.Algorithm, DER: artifact.PublicKeyDER}}
		if err := artifact.Verify(trusted); err != nil {
			t.Fatalf("%s: tenant-frame refusal does not verify: %v", name, err)
		}
		if strings.Contains(string(decision.RefusalRecord), "ledger_position") ||
			strings.Contains(string(decision.RefusalRecord), "88002") || strings.Contains(string(decision.RefusalRecord), "912003") {
			t.Fatalf("%s: refusal artifact carries a deployment position: %s", name, decision.RefusalRecord)
		}
	}
}

func TestTenantFrameStreamMatchesUnaryAndBoundsByCount(t *testing.T) {
	events := tenantFrameEvents(t, [3]uint64{10, 20, 30})
	// A fourth event after the frozen prefix must not change the decision.
	events = append(events, eventspec.Event{ID: "later", Type: "qa.unrelated", TenantID: testTenant, Sequence: 40, SchemaVersion: 1, Data: []byte(`{}`)})
	req := tenantFrameRequest(t, events, 3)
	req.SatisfactionEvidenceDigest = crypto.SHA256Sum(req.SatisfactionEvidence)
	g := newTestGate(t, NewMemorySink())
	unary, err := g.VerifyGatedDestroy(context.Background(), req)
	if err != nil || unary.Approved {
		t.Fatalf("unary approved=%v err=%v", unary.Approved, err)
	}
	streamed, err := g.VerifyGatedDestroyStream(context.Background(), req, bytes.NewReader(req.SatisfactionEvidence))
	if err != nil || streamed.Approved {
		t.Fatalf("stream approved=%v err=%v", streamed.Approved, err)
	}
	if !bytes.Equal(unary.RefusalRecord, streamed.RefusalRecord) && !sameBody(t, unary.RefusalRecord, streamed.RefusalRecord) {
		t.Fatal("stream and unary refusal bodies differ")
	}
	// Fewer events than the asserted position fails closed on both paths.
	short := req
	short.TenantPosition = 5
	if _, err := g.VerifyGatedDestroy(context.Background(), short); err == nil {
		t.Fatal("unary accepted a tenant position beyond the segment")
	}
	if _, err := g.VerifyGatedDestroyStream(context.Background(), short, bytes.NewReader(short.SatisfactionEvidence)); err == nil {
		t.Fatal("stream accepted a tenant position beyond the segment")
	}
	// The head is bound: a different prefix length is a different head.
	wrong := req
	wrong.AuditChainHead = AuditChainHeadTenant(events[:2])
	if _, err := g.VerifyGatedDestroy(context.Background(), wrong); err == nil {
		t.Fatal("unary accepted a head for another prefix")
	}
}

func sameBody(t *testing.T, a, b []byte) bool {
	t.Helper()
	x, err := DecodeRefusalArtifact(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := DecodeRefusalArtifact(b)
	if err != nil {
		t.Fatal(err)
	}
	xb, _ := x.Body.CanonicalBytes()
	yb, _ := y.Body.CanonicalBytes()
	return bytes.Equal(xb, yb)
}

func TestExactlyOnePositionFrame(t *testing.T) {
	events := tenantFrameEvents(t, [3]uint64{1, 2, 3})
	g := newTestGate(t, NewMemorySink())
	both := tenantFrameRequest(t, events, 3)
	both.LedgerPosition = 3
	neither := tenantFrameRequest(t, events, 3)
	neither.TenantPosition = 0
	for name, req := range map[string]signing.GatedDestroyRequest{"both": both, "neither": neither} {
		req.SatisfactionEvidenceDigest = crypto.SHA256Sum(req.SatisfactionEvidence)
		if _, err := g.VerifyGatedDestroy(context.Background(), req); err == nil {
			t.Fatalf("%s: unary accepted", name)
		}
		if _, err := g.VerifyGatedDestroyStream(context.Background(), req, bytes.NewReader(req.SatisfactionEvidence)); err == nil {
			t.Fatalf("%s: stream accepted", name)
		}
	}
}

// Artifacts issued before the tenant frame keep their exact bytes: the
// deployment position stays in the signed body and the body re-encodes
// identically; a tenant-frame body never emits it.
func TestRefusalBodyLegacyBytesAreUnchanged(t *testing.T) {
	legacy := RefusalBody{TenantID: "t", SubjectRef: "k", RequestDigest: "d", LedgerPosition: 7, AssertedFinalEpoch: 2,
		RegisteredCount: 1, UnaccountedCount: 1, UnaccountedDigest: "u", ViolatedConstraint: "c", Reason: "r", RefusedAtUnix: 5}
	raw, err := legacy.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"tenant_id":"t","subject_ref":"k","request_digest":"d","ledger_position":7,"asserted_final_epoch":2,"registered_count":1,"accounted_count":0,"unaccounted_count":1,"unaccounted_digest":"u","violated_constraint":"c","reason":"r","refused_at_unix":5}`
	if string(raw) != want {
		t.Fatalf("legacy refusal bytes changed:\n got %s\nwant %s", raw, want)
	}
	var decoded RefusalBody
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	again, err := decoded.CanonicalBytes()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("legacy refusal does not re-encode identically: %v", err)
	}
	both := legacy
	both.TenantPosition = 3
	if _, err := both.CanonicalBytes(); err == nil {
		t.Fatal("a body naming both positions was accepted")
	}
}
