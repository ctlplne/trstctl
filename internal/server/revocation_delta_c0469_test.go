// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// C0469: a delta leads from its base to the full CRL it was published with. Once
// a newer full CRL exists, the older delta is not served: a relying party
// combining it with its cached base would miss later revocations.
func TestC0469StaleDeltaIsNotServed(t *testing.T) {
	ctx := context.Background()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	caDER, err := crypto.SelfSignedCACert(key, "C0469 CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 29, 9, 0, 0, 0, time.UTC)
	st := &multiCRLStore{issued: []store.IssuedCert{
		{TenantID: publicCRLTestTenant, CAID: IssuingCAID(), Serial: "10", IssuedAt: now.Add(-time.Hour)},
		{TenantID: publicCRLTestTenant, CAID: IssuingCAID(), Serial: "20", IssuedAt: now.Add(-time.Hour)},
		{TenantID: publicCRLTestTenant, CAID: IssuingCAID(), Serial: "30", IssuedAt: now.Add(-time.Hour)},
	}}
	svc := &revocationService{store: st, caID: IssuingCAID(), caSigner: key, caCertDER: caDER, now: func() time.Time { return now }}
	if _, err := svc.generateCRL(ctx, publicCRLTestTenant); err != nil { // full 1 (base)
		t.Fatal(err)
	}
	st.revoke("10", now.Add(time.Minute), 1)
	svc.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := svc.generateCRL(ctx, publicCRLTestTenant); err != nil { // full N+1 with a delta from base 1
		t.Fatal(err)
	}
	full, _, _ := st.LatestCRL(ctx, publicCRLTestTenant, IssuingCAID())
	if _, err := svc.servedDeltaCRL(ctx, publicCRLTestTenant, 1); err != nil {
		t.Fatalf("the delta from base 1 to the newest full CRL %d must be served: %v", full.Number, err)
	}
	st.revoke("20", now.Add(3*time.Minute), 1)
	svc.now = func() time.Time { return now.Add(4 * time.Minute) }
	if _, err := svc.generateCRL(ctx, publicCRLTestTenant); err != nil { // a newer full CRL
		t.Fatal(err)
	}
	if _, err := svc.servedDeltaCRL(ctx, publicCRLTestTenant, 1); !errors.Is(err, errCRLNotPublished) {
		t.Fatalf("the base-1 delta ends at an older full CRL, got %v, want errCRLNotPublished", err)
	}
}

// C0469: a revocation stamped before the previous full CRL's this_update but
// absent from it is still in the next delta.
func TestC0469DeltaCarriesALateCommittedRevocation(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	caDER, err := crypto.SelfSignedCACert(key, "C0469 timing CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 6, 29, 9, 0, 0, 0, time.UTC)
	prevDER, err := crypto.CreateCRLWithOptions(caDER, key,
		[]crypto.RevokedSerial{{Serial: "10", RevokedAt: at.Add(-time.Hour)}}, 1, at, at.Add(time.Hour), crypto.CRLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	entries := []crypto.RevokedSerial{
		{Serial: "10", RevokedAt: at.Add(-time.Hour)},
		{Serial: "20", RevokedAt: at.Add(-time.Minute)}, // stamped before this_update, committed after
	}
	got := crlDeltaEntries(entries, store.CRL{Number: 1, DER: prevDER, ThisUpdate: at}, caDER)
	if len(got) != 1 || got[0].Serial != "20" {
		t.Fatalf("delta = %+v, want only serial 20", got)
	}
}
