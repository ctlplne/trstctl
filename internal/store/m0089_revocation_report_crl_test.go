// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// M0089: the report names the first CRL that actually lists the serial, not the
// first one stamped after the revocation, and never a delta list.
func TestM0089RevocationReportNamesOnlyACRLThatListsTheSerial(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	const caID = "49200000-0000-4000-8000-0000000000a9"
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	caDER, err := crypto.SelfSignedCACert(key, "M0089 CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	revokedAt := at.Add(time.Minute)
	if err := s.RecordIssuedCert(ctx, tenantA, caID, "abcd", at); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeIssuedCert(ctx, tenantA, caID, "abcd", 1, revokedAt); err != nil {
		t.Fatal(err)
	}
	crl := func(number int64, kind string, serials []crypto.RevokedSerial) store.CRL {
		der, err := crypto.CreateCRL(caDER, key, serials, number, revokedAt.Add(time.Minute), revokedAt.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return store.CRL{TenantID: tenantA, CAID: caID, Number: number, DER: der, Kind: kind,
			ThisUpdate: revokedAt.Add(time.Duration(number) * time.Minute), NextUpdate: revokedAt.Add(24 * time.Hour)}
	}
	listing := []crypto.RevokedSerial{{Serial: "abcd", RevokedAt: revokedAt, Reason: 1}}
	for _, c := range []store.CRL{
		crl(1, store.CRLKindDelta, listing), // a delta never names the revocation
		crl(2, store.CRLKindFull, nil),      // stamped later but omits the serial
		crl(3, store.CRLKindFull, listing),  // the first list that includes it
	} {
		if err := s.InsertCRL(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	ev, err := s.CertificateRevocationEvidence(ctx, tenantA, "49200000-0000-4000-8000-0000000000aa", caID, "abcd", "fp", revokedAt)
	if err != nil {
		t.Fatal(err)
	}
	if ev.CA.CRLNumber != 3 || ev.CA.CRLThisUpdate == nil {
		t.Fatalf("report named CRL #%d, want #3 (the first full list that includes the serial)", ev.CA.CRLNumber)
	}
}

// The report finds the private CA that recorded a serial even when the caller
// names the platform CA, which is all a certificate row can say.
func TestRevocationEvidenceFindsAPrivateCAOfTheInstallation(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	const (
		platformCA = "49200000-0000-4000-8000-0000000000b0"
		privateCA  = "49200000-0000-4000-8000-0000000000b1"
	)
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	revokedAt := at.Add(time.Minute)
	if err := s.RecordIssuedCert(ctx, tenantA, privateCA, "cd4f43", at); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeIssuedCert(ctx, tenantA, privateCA, "cd4f43", 1, revokedAt); err != nil {
		t.Fatal(err)
	}
	for _, serial := range []string{"cd4f43", "0cd4f43"} {
		ev, err := s.CertificateRevocationEvidence(ctx, tenantA, "49200000-0000-4000-8000-0000000000ab", platformCA, serial, "fp", revokedAt)
		if err != nil {
			t.Fatal(err)
		}
		if !ev.CA.Recorded || ev.CA.RevokedAt == nil {
			t.Fatalf("serial %q: private CA record not found: %+v", serial, ev.CA)
		}
	}
	other, err := s.CertificateRevocationEvidence(ctx, tenantB, "49200000-0000-4000-8000-0000000000ab", platformCA, "cd4f43", "fp", revokedAt)
	if err != nil {
		t.Fatal(err)
	}
	if other.CA.Recorded {
		t.Fatal("another tenant's CA record was found")
	}
}
