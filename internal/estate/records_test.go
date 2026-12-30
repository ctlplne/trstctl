// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
)

// The installation knows what was taken from it, and nothing goes out in the
// name of a person who could no longer agree.
func TestEstateRecordsFetchesAndTheStandingOfTheAgreement(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	m.doc = inventory("a", "active")
	w.export(m)
	w.export(m)
	m.doc = inventory("b", "active")
	w.export(m)
	shares, err := m.service.Shares(ctx, m.tenant)
	if err != nil || len(shares) != 1 || shares[0].Fetches != 3 || shares[0].LastFetch == nil {
		t.Fatalf("shares = %+v %v", shares, err)
	}
	records, err := m.service.Fetches(ctx, m.tenant, m.share.ID, 10)
	if err != nil || len(records) != 2 || records[1].Count != 2 || records[0].Count != 1 || records[0].Reader != "hq" ||
		records[0].Digest == records[1].Digest || records[0].Entries != 2 || records[0].Parts[DataCertificates] != 1 {
		t.Fatalf("records = %+v %v", records, err)
	}
	// A rebuild counts the same.
	if err := projections.New(w.center.Store, projections.WithEventProjection(NewProjection(w.center.Store))).Rebuild(ctx, w.center.Log); err != nil {
		t.Fatal(err)
	}
	if again, err := m.service.Fetches(ctx, m.tenant, m.share.ID, 10); err != nil || len(again) != 2 || again[1].Count != 2 {
		t.Fatalf("after the rebuild = %+v %v", again, err)
	}

	m.lost = authz.CertsRead
	if _, err := m.fetch(ctx); err == nil || !strings.Contains(err.Error(), "can no longer do so") {
		t.Fatalf("fetch for somebody who lost the right = %v", err)
	}
	sh := shares[0]
	if err := m.service.Standing(ctx, &sh, m.rights); err != nil || !sh.NeedsConfirmation {
		t.Fatalf("standing = %+v %v", sh, err)
	}
	if _, err := m.service.Confirm(ctx, m.tenant, m.share.ID, func(p authz.Permission) bool { return p != authz.CertsRead }); err == nil || !strings.Contains(err.Error(), "certs:read") {
		t.Fatalf("expected missing certificate permission on confirmation, got %v", err)
	}
	m.lost = ""
	if _, err := m.service.Confirm(ctx, m.tenant, m.share.ID, func(authz.Permission) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.fetch(ctx); err != nil {
		t.Fatal(err)
	}
}

// Registering takes the fingerprint that was compared, and a card is previewed
// with any earlier registration and its key.
func TestEstateCardFingerprint(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	card := *m.share.Card
	installations, err := (Register{w.center.Store}).Installations(ctx, center)
	if err != nil || installations[0].KeyFingerprint() != card.Fingerprint {
		t.Fatalf("registered fingerprint %v %v", installations, err)
	}
	other := w.join("usa", "americas", everyPart)
	swapped := card
	swapped.PublicJWKS = other.share.Card.PublicJWKS
	seen, err := w.center.Preview(ctx, center, swapped)
	if err != nil || seen.Fingerprint != other.share.Card.Fingerprint || len(seen.Earlier) != 2 {
		t.Fatalf("preview = %+v %v", seen, err)
	}
	_, err = w.center.Register(ctx, center, uuid.NewString(), RegisterRequest{Name: "swapped", BusinessUnit: "emea", Card: swapped, Fingerprint: card.Fingerprint}, false)
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("registered a swapped card: %v", err)
	}
}

// An export is kept when it arrives and read by the worker, which says how far it
// is and takes over one that a stopped worker left.
func TestEstateUploadIsReadInTheBackground(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	m.doc = inventory("a", "active")
	got, err := w.center.Receive(ctx, center, m.id, w.export(m), MethodFile)
	if err != nil || got.State != uploadQueued {
		t.Fatalf("receive = %+v %v", got, err)
	}
	if p := w.picture(all, ""); p.Total.Items != 0 {
		t.Fatalf("visible before it was read: %+v", p.Total)
	}
	// A worker claims it and stops.
	if id, _, _, err := w.center.claim(ctx, center); err != nil || id != m.id {
		t.Fatalf("claim = %q %v", id, err)
	}
	if id, _, _, err := w.center.claim(ctx, center); err != nil || id != "" {
		t.Fatalf("claimed twice: %q %v", id, err)
	}
	if _, err := w.center.Receive(ctx, center, m.id, w.export(m), MethodFile); err == nil || !strings.Contains(err.Error(), "still being read") {
		t.Fatalf("replaced an export that is being read: %v", err)
	}
	w.clock = w.clock.Add(uploadStale + time.Second)
	// The center organization is not a registered tenant here, so the worker's
	// pass over one organization is run for it.
	id, source, raw, err := w.center.claim(ctx, center)
	if err != nil || id != m.id {
		t.Fatalf("takeover = %q %v", id, err)
	}
	if err := w.center.readUpload(ctx, center, id, source, raw); err != nil {
		t.Fatal(err)
	}
	uploads, err := w.center.Uploads(ctx, center)
	if err != nil || uploads[m.id].State != uploadDone || uploads[m.id].Added != 1 {
		t.Fatalf("uploads = %+v %v", uploads, err)
	}
	if p := w.picture(all, ""); p.Total.Items != 1 {
		t.Fatalf("after reading: %+v", p.Total)
	}
}
