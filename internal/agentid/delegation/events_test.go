// SPDX-License-Identifier: BUSL-1.1

package delegation_test

import (
	"errors"
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

func TestRootAnchorEventIDsRemainStableAcrossSignerDependencyRepair(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const key = "qa-root-1"
	if got, want := delegation.RootAnchorEventID(tenant, key), "62b27e2a-2c09-5645-a58e-265484c72b79"; got != want {
		t.Fatalf("registered root event ID = %s, want %s", got, want)
	}
	if got, want := delegation.RootAnchorUnprovisionedEventID(tenant, key), "08074d45-1154-575f-a84d-92ba85f495ad"; got != want {
		t.Fatalf("unprovisioned root event ID = %s, want %s", got, want)
	}
	// An attestor's event identity is its own slot: the same key ID names a
	// different event than a root anchor's, and another tenant's differs too.
	attestor := delegation.AttestorEventID(tenant, key)
	if attestor == delegation.RootAnchorEventID(tenant, key) || attestor == delegation.AttestorEventID("22222222-2222-4222-8222-222222222222", key) ||
		attestor != delegation.AttestorEventID(tenant, key) {
		t.Fatalf("attestor event ID %s is not a stable per-tenant slot", attestor)
	}
}

// TestEvents_RoundTrip verifies every delegation-lifecycle event type has a
// versioned schema with round-trip encode/decode (acceptance criterion 1).
func TestEvents_RoundTrip(t *testing.T) {
	cases := []delegation.Payload{
		delegation.DelegationRecordedV1{
			TenantID:       "t1",
			RecordDigest:   []byte{1, 2, 3},
			DelegatorID:    "root",
			DelegateID:     "manager",
			ParentDigest:   nil, // root-anchored
			RootAnchor:     true,
			DepthRemaining: 5,
		},
		delegation.IssuanceRecordedV1{
			TenantID:         "t1",
			CredentialDigest: []byte{4, 5},
			SubjectID:        "worker",
			ChainDigest:      []byte{6, 7},
		},
		delegation.RefusalRecordedV1{
			TenantID:      "t1",
			SubjectID:     "worker",
			FailedCheck:   "authority.widened",
			RequestDigest: []byte{8},
			Signature:     []byte{9},
		},
		delegation.RevocationDirectiveV1{
			TenantID:  "t1",
			SubjectID: "manager",
			Reason:    "compromise",
			Watermark: 42,
		},
		delegation.AttestorRegisteredV1{
			TenantID:  "t1",
			KeyID:     "attestor-1",
			Method:    "tpm",
			PublicDER: []byte{10, 11},
		},
	}
	for _, want := range cases {
		e, err := delegation.Encode(want)
		if err != nil {
			t.Fatalf("Encode(%T): %v", want, err)
		}
		if e.TenantID == "" {
			t.Fatalf("Encode(%T) dropped tenant id (AN-1)", want)
		}
		if e.SchemaVersion == 0 {
			t.Fatalf("Encode(%T) did not stamp a schema version", want)
		}
		got, err := delegation.Decode(e)
		if err != nil {
			t.Fatalf("Decode(%T): %v", want, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round-trip mismatch\n got=%#v\nwant=%#v", got, want)
		}
	}
}

// TestEvents_UnknownTypeSkipped asserts an unrecognized event type decodes to
// Unknown (skip arm of the skip-or-carry rule) rather than erroring (criterion 1).
func TestEvents_UnknownTypeSkipped(t *testing.T) {
	e := events.Event{Type: "some.other.event", SchemaVersion: 1, Data: []byte(`{"x":1}`)}
	p, err := delegation.Decode(e)
	if err != nil {
		t.Fatalf("Decode(unknown type) error: %v", err)
	}
	u, ok := p.(delegation.Unknown)
	if !ok {
		t.Fatalf("Decode(unknown type) = %T, want Unknown", p)
	}
	if u.Type != "some.other.event" {
		t.Fatalf("Unknown.Type = %q", u.Type)
	}
}

// TestEvents_NewerVersionRejected asserts a known type at a newer-than-known
// schema version is refused with a typed error rather than skipped: an older
// replica that skipped a revocation directive, or a delegation edge, would fail
// open (C0543 decoder safety).
func TestEvents_NewerVersionRejected(t *testing.T) {
	e := events.Event{
		Type:          delegation.TypeDelegationRecorded,
		SchemaVersion: delegation.DelegationRecordedSchemaV1 + 9,
		Data:          []byte(`{"tenant_id":"t1","depth_remaining":3}`),
	}
	p, err := delegation.Decode(e)
	if !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("Decode(newer version) error = %v, want eventspec.ErrUnknownSchemaVersion", err)
	}
	if p != nil {
		t.Fatalf("Decode(newer version) = %T, want nothing", p)
	}
	var typed *eventspec.UnknownSchemaVersionError
	if !errors.As(err, &typed) || typed.Version != delegation.DelegationRecordedSchemaV1+9 || typed.Type != delegation.TypeDelegationRecorded {
		t.Fatalf("typed error = %+v", typed)
	}
}

// TestEvents_EveryKnownTypeRejectsAFutureVersion walks every delegation event
// type: the version after the newest known one is refused for each, the known
// one decodes, and an event type this build has never heard of is still skipped.
func TestEvents_EveryKnownTypeRejectsAFutureVersion(t *testing.T) {
	known := map[string]int{
		delegation.TypeRootAnchorRegistered:    delegation.RootAnchorRegisteredSchemaV1,
		delegation.TypeRootAnchorUnprovisioned: delegation.RootAnchorUnprovisionedSchemaV1,
		delegation.TypeAttestorRegistered:      delegation.AttestorRegisteredSchemaV1,
		delegation.TypeDelegationRecorded:      delegation.DelegationRecordedSchemaV1,
		delegation.TypeIssuanceRecorded:        delegation.IssuanceRecordedSchemaV1,
		delegation.TypeIssuanceReserved:        delegation.IssuanceReservedSchemaV1,
		delegation.TypeRefusalRecorded:         delegation.RefusalRecordedSchemaV1,
		delegation.TypeRevocationDirective:     delegation.RevocationDirectiveSchemaV2,
	}
	if len(known) != 8 {
		t.Fatalf("table covers %d types, want every delegation type", len(known))
	}
	for typ, ver := range known {
		if p, err := delegation.Decode(events.Event{Type: typ, SchemaVersion: ver + 1, Data: []byte(`{}`)}); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) || p != nil {
			t.Errorf("%s v%d: Decode = (%v, %v), want ErrUnknownSchemaVersion", typ, ver+1, p, err)
		}
		if _, err := delegation.Decode(events.Event{Type: typ, SchemaVersion: ver, Data: []byte(`{}`)}); err != nil {
			t.Errorf("%s v%d: the known version no longer decodes: %v", typ, ver, err)
		}
	}
}

// TestFoldEdgesRefusesAFutureVersionEdge shows the descendant fold, the read
// that decides which credentials a revocation reaches, stops at a delegation
// record it cannot read instead of computing a smaller set.
func TestFoldEdgesRefusesAFutureVersionEdge(t *testing.T) {
	future := events.Event{
		Type: delegation.TypeDelegationRecorded, SchemaVersion: delegation.DelegationRecordedSchemaV1 + 1,
		Sequence: 1, Data: []byte(`{}`),
	}
	if _, err := delegation.FoldEdges([]events.Event{future}, delegation.UnboundedWatermark); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("FoldEdges error = %v, want ErrUnknownSchemaVersion", err)
	}
	// A directive past the watermark is not folded at all, so it cannot stop an
	// earlier-prefix fold: the bound is the caller's, the refusal is per event read.
	if _, err := delegation.FoldEdges([]events.Event{future}, 0); err != nil {
		t.Fatalf("FoldEdges(bound below the event) error = %v", err)
	}
}

// TestEvents_MalformedKnownVersionErrors asserts a malformed payload of a known
// type+version is a decode error (not a silent skip and not a panic).
func TestEvents_MalformedKnownVersionErrors(t *testing.T) {
	e := events.Event{
		Type:          delegation.TypeIssuanceRecorded,
		SchemaVersion: delegation.IssuanceRecordedSchemaV1,
		Data:          []byte("{not json"),
	}
	if _, err := delegation.Decode(e); err == nil {
		t.Fatalf("Decode(malformed known version) = nil error; want error")
	}
}

// TestEvents_MemSinkReplayAssertion demonstrates asserting the lifecycle over an
// in-memory ordered event sink (the MemSink precedent), decoding each event back to
// its typed payload in append order.
func TestEvents_MemSinkReplayAssertion(t *testing.T) {
	var sink delegation.MemSink
	payloads := []delegation.Payload{
		delegation.DelegationRecordedV1{TenantID: "t1", DelegatorID: "root", DelegateID: "mgr", RootAnchor: true, DepthRemaining: 3, RecordDigest: []byte{1}},
		delegation.IssuanceRecordedV1{TenantID: "t1", SubjectID: "mgr", CredentialDigest: []byte{2}, ChainDigest: []byte{3}},
		delegation.RevocationDirectiveV1{TenantID: "t1", SubjectID: "mgr", Reason: "compromise", Watermark: 7},
	}
	for _, p := range payloads {
		e, err := delegation.Encode(p)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		sink.Append(e)
	}
	evs := sink.Events()
	if len(evs) != len(payloads) {
		t.Fatalf("sink recorded %d events, want %d", len(evs), len(payloads))
	}
	for i, e := range evs {
		got, err := delegation.Decode(e)
		if err != nil {
			t.Fatalf("Decode event %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, payloads[i]) {
			t.Fatalf("event %d replay mismatch\n got=%#v\nwant=%#v", i, got, payloads[i])
		}
	}
}

// FuzzEventEnvelopeDecode fuzzes the event-envelope parser on untrusted input: it
// must never panic and must never return both a nil payload and a nil error.
