// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"errors"
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

// TestPayload_RoundTrip verifies that every event type has a versioned schema
// with round-trip encode/decode (PCAS-01 acceptance criterion 1).
func TestPayload_RoundTrip(t *testing.T) {
	cases := []Payload{
		FindingV1{IdentityID: "id", TenantID: "t", Epoch: 0, Algorithm: "RSA2048", PublicKeyDER: []byte{1, 2, 3}, Reason: "quantum-vulnerable"},
		SuccessionV1{IdentityID: "id", TenantID: "t", PredecessorEpoch: 0, Epoch: 1, PredecessorAlgorithm: "RSA2048", SuccessorAlgorithm: "ML-DSA-65", SuccessorPublicKeyDER: []byte{4, 5}, PolicyRef: "sha256:abc", AlgorithmClass: ClassPurePQ, RecordDigest: []byte{9}},
		RetirementV1{IdentityID: "id", TenantID: "t", Epoch: 1, RetiredAlg: "RSA2048", SuccessionRef: []byte{7}},
		RPAckV1{IdentityID: "id", TenantID: "t", Epoch: 1, RelyingParty: "rp1", AckSignature: []byte{8}},
	}
	for _, want := range cases {
		e, err := Encode(want)
		if err != nil {
			t.Fatalf("Encode(%T): %v", want, err)
		}
		if e.TenantID == "" {
			t.Fatalf("Encode(%T) did not propagate tenant (AN-1)", want)
		}
		if e.SchemaVersion == 0 {
			t.Fatalf("Encode(%T) did not stamp a schema version", want)
		}
		got, err := Decode(e)
		if err != nil {
			t.Fatalf("Decode(%T): %v", want, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round-trip mismatch for %T:\n got %#v\nwant %#v", want, got, want)
		}
	}
}

// TestDecode_UnknownTypeSkipped confirms an unrelated event type decodes to
// Unknown without error (forward-compatible skip; criterion 4).
func TestDecode_UnknownTypeSkipped(t *testing.T) {
	e := events.Event{Type: "some.other.event", SchemaVersion: 1, Data: []byte(`{"x":1}`)}
	got, err := Decode(e)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	u, ok := got.(Unknown)
	if !ok {
		t.Fatalf("want Unknown, got %T", got)
	}
	if u.Type != "some.other.event" {
		t.Fatalf("Unknown.Type = %q", u.Type)
	}
}

// TestDecode_FutureVersionRejected confirms a newer-than-known schema version of
// a known type is refused with a typed error, never skipped: an older replica
// that read past a re-wrap, succession or retirement would decide differently
// from the replica that wrote it (C0543 decoder safety).
func TestDecode_FutureVersionRejected(t *testing.T) {
	e := events.Event{Type: TypeSuccession, SchemaVersion: SuccessionSchemaV1 + 7, Data: []byte(`{"identity_id":"id","epoch":5}`)}
	got, err := Decode(e)
	if !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("future version error = %v, want eventspec.ErrUnknownSchemaVersion", err)
	}
	if got != nil {
		t.Fatalf("future version decoded to %T, want nothing", got)
	}
	var typed *eventspec.UnknownSchemaVersionError
	if !errors.As(err, &typed) || typed.Type != TypeSuccession || typed.Version != SuccessionSchemaV1+7 || typed.Known != SuccessionSchemaV1 {
		t.Fatalf("typed error = %+v", typed)
	}
}

// TestDecode_EveryKnownTypeRejectsAFutureVersion walks every succession event
// type: the version after the newest known one is refused for each, the known
// one decodes, and a type this build has never heard of is still skipped.
func TestDecode_EveryKnownTypeRejectsAFutureVersion(t *testing.T) {
	known := map[string]int{
		TypeGenesis: GenesisSchemaV1, TypeFinding: FindingSchemaV1, TypeSuccession: SuccessionSchemaV1,
		TypeRetirement: RetirementSchemaV1, TypeRPAck: RPAckSchemaV1, TypeRefusal: RefusalSchemaV1,
		TypeRewrapStage: RewrapStageSchemaV1, TypeRewrapCompleted: RewrapCompletedSchemaV1,
		TypeMisissuance: MisissuanceSchemaV1, TypeDelegationApplied: DelegationAppliedSchemaV1,
		TypeRecoveryPolicyConfigured: RecoveryPolicyConfiguredSchemaV1, TypeRecoverySuccessorPrepared: RecoverySuccessorPreparedSchemaV1,
		TypeRecoveryRecorded: RecoveryRecordedSchemaV1, TypeRecoveryProofIssued: RecoveryProofIssuedSchemaV1,
		TypeKEMRewrapRecorded: KEMRewrapRecordedSchemaV1, TypeKEMRewrapRequested: KEMRewrapRequestedSchemaV2,
		TypeKEMDataKeyRegistered: KEMDataKeyRegisteredSchemaV1, TypeKEMDataKeyRewrapped: KEMDataKeyRewrappedSchemaV1,
		TypeKEMRewrapStageCompleted: KEMRewrapStageCompletedSchemaV1, TypeIssuerAuthorityRegistered: IssuerAuthorityRegisteredSchemaV1,
		TypeFederationBridgeImported: FederationBridgeImportedSchemaV1,
	}
	if len(known) != 21 {
		t.Fatalf("table covers %d types, want every succession type", len(known))
	}
	for typ, ver := range known {
		future := events.Event{Type: typ, SchemaVersion: ver + 1, Data: []byte(`{}`)}
		if p, err := Decode(future); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) || p != nil {
			t.Errorf("%s v%d: Decode = (%v, %v), want ErrUnknownSchemaVersion", typ, ver+1, p, err)
		}
		if _, err := Decode(events.Event{Type: typ, SchemaVersion: ver, Data: []byte(`{}`)}); err != nil {
			t.Errorf("%s v%d: the known version no longer decodes: %v", typ, ver, err)
		}
	}
}

// TestFoldAndDerivedEpochRefuseAFutureVersion shows the state-driving readers
// stop at a future-version event instead of folding past it.
func TestFoldAndDerivedEpochRefuseAFutureVersion(t *testing.T) {
	good, err := Encode(SuccessionV1{IdentityID: "id", TenantID: "t", Epoch: 1, SuccessorAlgorithm: "ML-DSA-65"})
	if err != nil {
		t.Fatal(err)
	}
	future := events.Event{Type: TypeRetirement, SchemaVersion: RetirementSchemaV1 + 1, Data: []byte(`{}`)}
	seq := []events.Event{good, future}
	if _, err := Fold(seq); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("Fold error = %v, want ErrUnknownSchemaVersion", err)
	}
	if _, err := DerivedEpoch(seq, "id"); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("DerivedEpoch error = %v, want ErrUnknownSchemaVersion", err)
	}
	// Without the future event both still work.
	if p, err := Fold([]events.Event{good}); err != nil || p["id"].CurrentEpoch != 1 {
		t.Fatalf("Fold(good) = %v, %v", p, err)
	}
}

// TestDecode_MalformedKnownVersionErrors confirms corruption of a known
// type+version is surfaced as an error (fail-closed), not silently skipped.
func TestDecode_MalformedKnownVersionErrors(t *testing.T) {
	e := events.Event{Type: TypeSuccession, SchemaVersion: SuccessionSchemaV1, Data: []byte("{not json")}
	if _, err := Decode(e); err == nil {
		t.Fatal("want error on malformed known payload, got nil")
	}
}

// FuzzDecode asserts the envelope parser never panics on untrusted input
// (PCAS-01 test-first plan: fuzz the envelope parser).
func FuzzDecode(f *testing.F) {
	f.Add(TypeSuccession, 1, []byte(`{"identity_id":"id","epoch":1}`))
	f.Add(TypeFinding, 1, []byte(`{"identity_id":"id","algorithm":"RSA2048"}`))
	f.Add("random.type", 3, []byte("garbage"))
	f.Add(TypeRetirement, 99, []byte(""))
	f.Fuzz(func(t *testing.T, typ string, ver int, data []byte) {
		// Must never panic; may return a payload, Unknown, or an error.
		_, _ = Decode(events.Event{Type: typ, SchemaVersion: ver, Data: data})
	})
}
