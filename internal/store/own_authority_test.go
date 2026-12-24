// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The certificates of the tenant's CA hierarchy, a registered root, an issuing CA and a
// predecessor among them, are its own, and so is each certificate of a chain an authority holds.
func TestTheTenantsOwnAuthoritiesAreKnownByFingerprint(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	var ders [][]byte
	for _, name := range []string{"Trial Root CA", "Trial Issuing CA", "Trial Issuing CA (old)"} {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		der, err := crypto.SelfSignedCACert(key, name, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ders = append(ders, der)
	}
	n := 0
	insert := func(name, status string, pem []byte) {
		t.Helper()
		n++
		exec(t, s, `INSERT INTO ca_authorities (id, tenant_id, common_name, kind, status, certificate_pem) VALUES ($2, $1, $3, 'root', $4, $5)`,
			fmt.Sprintf("0a0a0a0a-0000-4000-8000-%012d", n), name, status, string(pem))
	}
	insert("Trial Root CA", "active", crypto.EncodeCertificatePEM(ders[0]))
	// An issuing CA holds its own certificate and the chain above it.
	insert("Trial Issuing CA", "active", append(crypto.EncodeCertificatePEM(ders[1]), crypto.EncodeCertificatePEM(ders[0])...))
	insert("Trial Issuing CA (old)", "superseded", crypto.EncodeCertificatePEM(ders[2]))
	insert("Unreadable", "active", []byte("not a certificate"))
	got, err := s.OwnAuthorityFingerprints(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	for i, der := range ders {
		if !got[crypto.SHA256Hex(der)] {
			t.Errorf("certificate %d of the hierarchy is not known as its own", i)
		}
	}
	if len(got) != len(ders) {
		t.Errorf("%d fingerprints, want %d", len(got), len(ders))
	}
	if other, err := s.OwnAuthorityFingerprints(ctx, tenantB); err != nil || len(other) != 0 {
		t.Errorf("another tenant sees %d authorities (%v)", len(other), err)
	}
	if _, err := certinfo.CertificateChainDER(crypto.EncodeCertificatePEM(ders[0])); err != nil {
		t.Fatal(err)
	}
}
