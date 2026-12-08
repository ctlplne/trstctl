// SPDX-License-Identifier: BUSL-1.1

package depstate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
)

// referenceFixture is one managed-CA leaf with its mint, its local revocation
// and a two-custodian release ceremony, at given stream positions.
type referenceFixture struct {
	tenantID, caID, certID, digest string
	issued, revoked                eventspec.Event
}

func newReferenceFixture(certID, serial string, issuedAt, revokedAt uint64) referenceFixture {
	f := referenceFixture{tenantID: "11111111-1111-4111-8111-111111111111",
		caID: "22222222-2222-4222-8222-222222222222", certID: certID}
	der := []byte("public certificate DER fixture " + certID)
	f.digest = crypto.SHA256Hex(der)
	issuedData, _ := json.Marshal(map[string]any{"id": certID, "ca_id": f.caID, "serial": serial,
		"fingerprint": f.digest, "certificate_der": der})
	f.issued = eventspec.Event{ID: "mint-" + certID, Type: caevent.EventCAEndEntityIssued,
		SchemaVersion: caevent.CAEndEntityInventorySchemaVersion, TenantID: f.tenantID, Sequence: issuedAt, Data: issuedData}
	revokedData, _ := json.Marshal(map[string]any{"request_binding": crypto.SHA256Hex([]byte("request")),
		"reason": "cessationOfOperation", "items": []map[string]any{{"id": certID, "matched": true,
			"status": "revoked", "fingerprint": f.digest, "serial": serial, "ca_id": f.caID}}})
	f.revoked = eventspec.Event{ID: "revocation-" + certID, Type: "certificate.revocation.batch.applied",
		SchemaVersion: 1, TenantID: f.tenantID, Sequence: revokedAt, Data: revokedData}
	return f
}

func (f referenceFixture) release(serial, reason string, revoked bool) DependencyReleasedV4 {
	v := DependencyReleasedV4{TenantID: f.tenantID, KeyID: f.caID,
		Dependent:     Dependent{Class: DependentCredential, ID: f.certID},
		SourceEventID: f.issued.ID, Serial: serial, CertificateSHA256: f.digest,
		CeremonyID: "ceremony-" + f.certID, Actor: "operator",
		ApprovalEventIDs: []string{"approval-a-" + f.certID, "approval-b-" + f.certID},
		Reason:           reason, RiskAccepted: true}
	if revoked {
		v.RevocationEventID = f.revoked.ID
	}
	return v
}

// ceremony returns the start and two approval events, from sequence at.
func (f referenceFixture) ceremony(purpose string, at uint64) []eventspec.Event {
	id := "ceremony-" + f.certID
	started, _ := json.Marshal(map[string]any{"ceremony_id": id, "purpose": purpose, "threshold": 2, "opener": "operator"})
	return []eventspec.Event{
		{ID: "start-" + f.certID, Type: caCeremonyStarted, TenantID: f.tenantID, Sequence: at, Data: started},
		{ID: "approval-a-" + f.certID, Type: caCeremonyApproved, TenantID: f.tenantID, Sequence: at + 1,
			Data: []byte(`{"ceremony_id":"` + id + `","custodian":"custodian-one"}`)},
		{ID: "approval-b-" + f.certID, Type: caCeremonyApproved, TenantID: f.tenantID, Sequence: at + 2,
			Data: []byte(`{"ceremony_id":"` + id + `","custodian":"custodian-two"}`)},
	}
}

func foldBoth(t *testing.T, f referenceFixture, seq []eventspec.Event) (KeyState, error) {
	t.Helper()
	state, err := Fold(seq)
	folder := NewKeyFolder(f.tenantID, f.caID)
	var folderErr error
	for _, e := range seq {
		if folderErr = folder.Apply(e); folderErr != nil {
			break
		}
	}
	if (err == nil) != (folderErr == nil) {
		t.Fatalf("the two fold paths disagree: Fold=%v KeyFolder=%v", err, folderErr)
	}
	if err != nil {
		return KeyState{}, err
	}
	got, _ := state.Lookup(f.tenantID, f.caID)
	snap, _ := folder.Snapshot()
	if len(got.Released) != len(snap.Released) || len(got.Unaccounted()) != len(snap.Unaccounted()) {
		t.Fatalf("fold paths differ: %+v vs %+v", got, snap)
	}
	return got, nil
}

func TestReferenceReleaseCarriesNoStreamPositionAndFolds(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		name, reason := "expired requester", ReleaseReasonExpiredRequesterCustody
		if revoked {
			name, reason = "revoked host", ReleaseReasonRevokedUnservedHostCustody
		}
		t.Run(name, func(t *testing.T) {
			f := newReferenceFixture("33333333-3333-4333-8333-333333333333", "7a", 4503599627370517, 4503599627370518)
			release := f.release("7a", reason, revoked)
			purpose := ReleasePurposeV4(release)
			event, err := Encode(release)
			if err != nil || event.SchemaVersion != SchemaV4 {
				t.Fatalf("encode: %+v %v", event, err)
			}
			// Wire shape: neither the event nor the purpose names a position,
			// whatever the stream counter is.
			for _, text := range []string{string(event.Data), purpose} {
				if strings.Contains(text, "sequence") || strings.Contains(text, "4503599627370") {
					t.Fatalf("a stream position is named in %s", text)
				}
			}
			if strings.Contains(string(event.Data), "revocation_event_id") != revoked {
				t.Fatalf("revocation event ID presence is wrong for revoked=%v: %s", revoked, event.Data)
			}
			event.ID, event.Sequence = "release-"+f.certID, 4503599627370530
			seq := []eventspec.Event{f.issued}
			if revoked {
				seq = append(seq, f.revoked)
			}
			seq = append(append(seq, f.ceremony(purpose, 4503599627370520)...), event)
			state, err := foldBoth(t, f, seq)
			if err != nil {
				t.Fatal(err)
			}
			if len(state.Unaccounted()) != 0 || len(state.Released) != 1 {
				t.Fatalf("exact reference release not reflected: %+v", state)
			}
			// The ceremony and the released event must carry the same purpose.
			other := release
			other.Reason = ReleaseReasonExpiredRequesterCustody
			if revoked {
				other.Reason = ReleaseReasonExpiredRequesterCustody
			} else {
				other.Reason = ReleaseReasonRevokedUnservedHostCustody
				other.RevocationEventID = f.revoked.ID
			}
			if ReleasePurposeV4(other) == purpose {
				t.Fatal("the reason is not bound into the purpose")
			}
		})
	}
}

func TestReferenceReleaseRefusesWhatItDoesNotBind(t *testing.T) {
	f := newReferenceFixture("33333333-3333-4333-8333-333333333333", "7a", 17, 18)
	good := f.release("7a", ReleaseReasonRevokedUnservedHostCustody, true)
	build := func(release DependencyReleasedV4, purpose string, issuedFirst, revocation bool, at uint64) []eventspec.Event {
		event, err := Encode(release)
		if err != nil {
			t.Fatal(err)
		}
		event.ID, event.Sequence = "release", at
		seq := []eventspec.Event{f.issued}
		if revocation {
			seq = append(seq, f.revoked)
		}
		return append(append(seq, f.ceremony(purpose, 19)...), event)
	}
	if _, err := foldBoth(t, f, build(good, ReleasePurposeV4(good), true, true, 22)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, mutate := range map[string]func(*DependencyReleasedV4){
		"mint event":                     func(v *DependencyReleasedV4) { v.SourceEventID = "other" },
		"revocation event":               func(v *DependencyReleasedV4) { v.RevocationEventID = "other" },
		"mint digest":                    func(v *DependencyReleasedV4) { v.CertificateSHA256 = crypto.SHA256Hex([]byte("other")) },
		"single approval":                func(v *DependencyReleasedV4) { v.ApprovalEventIDs = v.ApprovalEventIDs[:1] },
		"no revocation":                  func(v *DependencyReleasedV4) { v.RevocationEventID = "" },
		"revocation on an expiry reason": func(v *DependencyReleasedV4) { v.Reason = ReleaseReasonExpiredRequesterCustody },
		"risk not accepted":              func(v *DependencyReleasedV4) { v.RiskAccepted = false },
	} {
		t.Run(name, func(t *testing.T) {
			changed := good
			changed.ApprovalEventIDs = append([]string(nil), good.ApprovalEventIDs...)
			mutate(&changed)
			// The ceremony still carries the unchanged purpose.
			if _, err := foldBoth(t, f, build(changed, ReleasePurposeV4(good), true, true, 22)); err == nil {
				t.Fatal("a release that differs from its reviewed ceremony was counted")
			}
		})
	}
	// A purpose that was not the one approved.
	other := good
	other.Serial = "7b"
	if _, err := foldBoth(t, f, build(good, ReleasePurposeV4(other), true, true, 22)); err == nil {
		t.Fatal("a release whose ceremony approved another purpose was counted")
	}
	// The release must follow the revocation and the mint (raw order, server side).
	if _, err := foldBoth(t, f, build(good, ReleasePurposeV4(good), true, true, 18)); err == nil {
		t.Fatal("a release that does not follow its revocation was counted")
	}
	// A revoked release needs the revocation event.
	if _, err := foldBoth(t, f, build(good, ReleasePurposeV4(good), true, false, 22)); err == nil {
		t.Fatal("a revoked release without a revocation in the history was counted")
	}
	// Revocation before the mint is refused outright.
	early := f
	early.revoked.Sequence = 16
	if _, err := foldBoth(t, early, []eventspec.Event{early.issued, early.revoked}); err == nil {
		t.Fatal("a revocation that precedes its mint was accepted")
	}
}

func TestReferenceReleaseStrictShapeAndNMinusOne(t *testing.T) {
	f := newReferenceFixture("33333333-3333-4333-8333-333333333333", "7a", 17, 18)
	release := f.release("7a", ReleaseReasonRevokedUnservedHostCustody, true)
	event, err := Encode(release)
	if err != nil {
		t.Fatal(err)
	}
	// Version 4 with a position is the wrong shape for its version.
	var fields map[string]any
	_ = json.Unmarshal(event.Data, &fields)
	for _, extra := range []string{"source_sequence", "revocation_sequence"} {
		withPosition := map[string]any{}
		for k, v := range fields {
			withPosition[k] = v
		}
		withPosition[extra] = 4503599627370517
		raw, _ := json.Marshal(withPosition)
		bad := event
		bad.Data = raw
		if _, err := Decode(bad); err == nil {
			t.Fatalf("a version 4 release carrying %s was decoded", extra)
		}
	}
	// A purpose with a position is refused the same way.
	forged := `release-managed-ca-leaf-v4:{"source_sequence":9}`
	if _, relevant, err := ParseReleasePurposeV4(forged); !relevant || err == nil {
		t.Fatalf("version 4 purpose with a position: relevant=%v err=%v", relevant, err)
	}
	if _, relevant, err := ParseReleasePurposeV4("release-managed-ca-leaf-v3:{}"); relevant || err != nil {
		t.Fatalf("version 3 purpose is not a version 4 purpose: %v %v", relevant, err)
	}
	if got, relevant, err := ParseReleasePurposeV4(ReleasePurposeV4(release)); err != nil || !relevant ||
		ReleasePurposeV4(got) != ReleasePurposeV4(release) {
		t.Fatalf("purpose round trip: %v %v %v", got, relevant, err)
	}
	// N-1: a reader that knows versions up to 3 refuses version 4 instead of
	// skipping it (no release is silently ignored), and this reader refuses the
	// next version after 4 in the same way.
	next := event
	next.SchemaVersion = SchemaV4 + 1
	if _, err := Decode(next); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("a version this reader does not know is not refused: %v", err)
	}
}

// Releases of the three versions can share one history: a ceremony opened
// before an upgrade completes with its own version, beside a new one.
func TestMixedVersionReleasesFoldInOneHistory(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	legacy := newReferenceFixture("44444444-4444-4444-8444-444444444444", "7c", 10, 11)
	fresh := newReferenceFixture("55555555-5555-4555-8555-555555555555", "7d", 12, 13)

	v3 := DependencyReleasedV3{DependencyReleasedV2: DependencyReleasedV2{
		TenantID: tenantID, KeyID: legacy.caID, Dependent: Dependent{Class: DependentCredential, ID: legacy.certID},
		SourceEventID: legacy.issued.ID, SourceSequence: legacy.issued.Sequence, Serial: "7c", CertificateSHA256: legacy.digest,
		CeremonyID: "ceremony-" + legacy.certID, Actor: "operator",
		ApprovalEventIDs: []string{"approval-a-" + legacy.certID, "approval-b-" + legacy.certID},
		Reason:           ReleaseReasonRevokedUnservedHostCustody, RiskAccepted: true},
		RevocationEventID: legacy.revoked.ID, RevocationSequence: legacy.revoked.Sequence}
	v3Event, _ := Encode(v3)
	v3Event.ID, v3Event.Sequence = "release-legacy", 40

	v4 := fresh.release("7d", ReleaseReasonRevokedUnservedHostCustody, true)
	v4Event, _ := Encode(v4)
	v4Event.ID, v4Event.Sequence = "release-fresh", 41

	seq := []eventspec.Event{legacy.issued, legacy.revoked, fresh.issued, fresh.revoked}
	seq = append(seq, legacy.ceremony(ReleasePurposeV3(v3), 20)...)
	seq = append(seq, fresh.ceremony(ReleasePurposeV4(v4), 30)...)
	seq = append(seq, v3Event, v4Event)

	state, err := Fold(seq)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := state.Lookup(tenantID, legacy.caID)
	if len(got.Unaccounted()) != 0 || len(got.Released) != 2 {
		t.Fatalf("mixed history: %+v", got)
	}
	// A legacy ceremony cannot be completed with the new event, nor the new one
	// with the old: the purpose is bound byte for byte.
	crossed := []eventspec.Event{legacy.issued, legacy.revoked}
	crossed = append(crossed, legacy.ceremony(ReleasePurposeV3(v3), 20)...)
	asV4 := legacy.release("7c", ReleaseReasonRevokedUnservedHostCustody, true)
	crossEvent, _ := Encode(asV4)
	crossEvent.ID, crossEvent.Sequence = "release-cross", 40
	if _, err := Fold(append(crossed, crossEvent)); err == nil {
		t.Fatal("a version 3 ceremony was completed by a version 4 release")
	}
}
