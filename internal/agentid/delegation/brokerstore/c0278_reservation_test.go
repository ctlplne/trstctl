// SPDX-License-Identifier: BUSL-1.1

package brokerstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/broker"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
)

// reservingRecorder is a recorder that also offers the reservation seam and
// notes the order of the steps it and the gate see.
type reservingRecorder struct {
	*countingRecorder
	steps   *[]string
	refuse  error
	digests [][]byte
}

func (r *reservingRecorder) ReserveIssuance(_ context.Context, _, issuanceID, _ string, digest []byte) error {
	*r.steps = append(*r.steps, "reserve:"+issuanceID)
	r.digests = append(r.digests, append([]byte(nil), digest...))
	return r.refuse
}

type orderedGate struct {
	signerResultGate
	steps *[]string
}

func (g *orderedGate) VerifyIssuancePreconditions(ctx context.Context, req signing.IssuancePreconditions) (signing.IssuanceDecision, error) {
	*g.steps = append(*g.steps, "signer")
	return g.signerResultGate.VerifyIssuancePreconditions(ctx, req)
}

// TestC0278ReservationIsWrittenBeforeTheSignerMints proves the order: the
// reservation is made before the signer is asked, and a reservation that
// cannot be written means the signer is never asked.
func TestC0278ReservationIsWrittenBeforeTheSignerMints(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	request := ChainBoundRequest{SubjectRepr: []byte("agent-stack"), RequestedTTL: 20 * time.Minute, TrustAnchorRef: "root-key"}
	view := broker.IssuanceView{TenantID: "t1", AgentID: "agent-1", IdempotencyKey: "k-reserve", AttestationMethod: "tpm"}
	build := func(refuse error) (*BrokerPrecondition, *[]string, *reservingRecorder) {
		steps := &[]string{}
		rec := &reservingRecorder{countingRecorder: newCountingRecorder(), steps: steps, refuse: refuse}
		return NewBrokerPrecondition(Config{
			Gate:     &orderedGate{steps: steps},
			Policy:   &fakePolicy{allow: true},
			Resolver: staticResolver{req: request, found: true},
			Recorder: rec,
			Clock:    func() time.Time { return now },
		}), steps, rec
	}

	pre, steps, rec := build(nil)
	if _, err := pre.CheckIssuancePreconditionResult(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*steps, ","); got != "reserve:k-reserve,signer" {
		t.Fatalf("steps = %s, want the reservation before the signer", got)
	}
	if rec.count() != 1 || len(rec.digests) != 1 || len(rec.digests[0]) != 32 {
		t.Fatalf("bindings=%d digests=%d", rec.count(), len(rec.digests))
	}

	// The digest names the request: another attestation is another digest, and
	// the same request is the same digest whatever the clock says.
	same, err := reservationDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	other := request
	other.Attestation = []byte("another attestation")
	different, err := reservationDigest(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(same) != string(rec.digests[0]) || string(same) == string(different) {
		t.Fatal("the reservation digest does not follow the request")
	}

	refusal := errors.New("the log is down")
	pre, steps, rec = build(refusal)
	if _, err := pre.CheckIssuancePreconditionResult(context.Background(), view); !errors.Is(err, refusal) {
		t.Fatalf("err = %v, want the reservation failure", err)
	}
	if got := strings.Join(*steps, ","); got != "reserve:k-reserve" || rec.count() != 0 {
		t.Fatalf("steps = %s bindings=%d: the signer was reached without a reservation", got, rec.count())
	}
}

// TestC0279ReservationIsOnePerIssuance proves the recorder's reservation: one
// event per issuance, a retry of the same request is accepted without a second
// event, and another request under the same issuance is refused.
func TestC0279ReservationIsOnePerIssuance(t *testing.T) {
	log := &capturingAppender{}
	rec := &Recorder{core: &corestore.Store{}, log: log, clock: func() time.Time { return time.Unix(1_760_000_000, 0) }}
	ctx := context.Background()
	const tenant = "0b279000-0000-4000-8000-000000000001"
	first := []byte("digest-of-the-first-request-0001")

	for range 2 {
		if err := rec.ReserveIssuance(ctx, tenant, "issuance-1", "agent-1", first); err != nil {
			t.Fatal(err)
		}
	}
	events := log.byType(delegation.TypeIssuanceReserved)
	if len(events) != 1 {
		t.Fatalf("reservation events = %d, want 1", len(events))
	}
	decoded, err := delegation.Decode(events[0])
	if err != nil {
		t.Fatal(err)
	}
	reserved, ok := decoded.(delegation.IssuanceReservedV1)
	if !ok || reserved.IssuanceID != "issuance-1" || reserved.SubjectID != "agent-1" || string(reserved.RequestDigest) != string(first) {
		t.Fatalf("reservation = %+v", decoded)
	}
	if err := rec.ReserveIssuance(ctx, tenant, "issuance-1", "agent-1", []byte("digest-of-another-request-000002")); err == nil {
		t.Fatal("another request was accepted under the same issuance")
	}
	if err := rec.ReserveIssuance(ctx, tenant, "issuance-1", "agent-2", first); err == nil {
		t.Fatal("another subject was accepted under the same issuance")
	}
	if err := rec.ReserveIssuance(ctx, tenant, "issuance-2", "agent-1", first); err != nil {
		t.Fatalf("a second issuance: %v", err)
	}
	if got := len(log.byType(delegation.TypeIssuanceReserved)); got != 2 {
		t.Fatalf("reservation events = %d, want 2", got)
	}
	if err := (&Recorder{}).ReserveIssuance(ctx, tenant, "issuance-3", "agent-1", first); !errors.Is(err, delegation.ErrNoBindingStore) {
		t.Fatalf("a recorder with no store = %v, want ErrNoBindingStore", err)
	}
}

// C0051: the delegate's head key proof reaches the signer unchanged, and it is
// part of what the reservation digest names.
func TestC0051HeadKeyProofReachesTheSigner(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	request := ChainBoundRequest{SubjectRepr: []byte("agent-stack"), RequestedTTL: 20 * time.Minute, TrustAnchorRef: "root-key", HeadKeyProof: []byte(`{"proof":1}`)}
	gate := &signerResultGate{}
	pre := NewBrokerPrecondition(Config{
		Gate: gate, Policy: &fakePolicy{allow: true}, Resolver: staticResolver{req: request, found: true},
		Recorder: newCountingRecorder(), Clock: func() time.Time { return now },
	})
	if _, err := pre.CheckIssuancePreconditionResult(context.Background(), broker.IssuanceView{
		TenantID: "t1", AgentID: "agent-1", IdempotencyKey: "k-head-proof", AttestationMethod: "tpm",
	}); err != nil {
		t.Fatal(err)
	}
	body, err := delegation.DecodePreconditionsBody(gate.req.Preconditions)
	if err != nil || string(body.HeadKeyProof) != `{"proof":1}` {
		t.Fatalf("the signer was given proof %q, err %v", body.HeadKeyProof, err)
	}
	with, err := reservationDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	request.HeadKeyProof = nil
	without, err := reservationDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	if string(with) == string(without) {
		t.Fatal("the reservation digest does not cover the head key proof")
	}
}
