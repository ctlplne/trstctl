// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// A certificate that discovery saw once without its names or key size takes them the
// next time it is seen, and an observation never replaces names that are known.
func TestObservationFillsWhatTheFirstRecordLeftEmpty(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	first := store.Certificate{
		ID: "10000000-0000-4000-8000-000000000658", TenantID: tenantA, ObservationOnly: true,
		Subject: "CN=old.example.test", Issuer: "CN=Old CA", Serial: "658", Fingerprint: "fp-key-facts",
		KeyAlgorithm: "RSA", NotBefore: &now, NotAfter: &now, Source: "discovery:agent:filesystem", CreatedAt: now,
	}
	apply := func(c store.Certificate) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyCertificateRecordedTx(ctx, tx, c) }); err != nil {
			t.Fatal(err)
		}
	}
	apply(first)
	seen := first
	seen.ID = "10000000-0000-4000-8000-000000000659"
	seen.SANs, seen.KeyBits, seen.SignatureAlgorithm = []string{"old.example.test", "10.0.0.5"}, 1024, "SHA1-RSA"
	seen.Source = "discovery:network"
	apply(seen)
	got, err := s.GetCertificate(ctx, tenantA, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.SANs, seen.SANs) || got.KeyBits != 1024 || got.SignatureAlgorithm != "SHA1-RSA" {
		t.Fatalf("names %v, key %d, signature %q: the second sighting did not fill them", got.SANs, got.KeyBits, got.SignatureAlgorithm)
	}
	other := seen
	other.ID, other.SANs, other.KeyBits, other.SignatureAlgorithm = "10000000-0000-4000-8000-000000000660", []string{"other.example.test"}, 2048, "SHA256-RSA"
	apply(other)
	if got, err = s.GetCertificate(ctx, tenantA, first.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.SANs, seen.SANs) || got.KeyBits != 1024 {
		t.Fatalf("a later observation replaced known facts: names %v, key %d", got.SANs, got.KeyBits)
	}
}

// A row whose facts were never recorded answers from the leaf it retains.
func TestCertificateReadsTakeTheirFactsFromTheRetainedLeaf(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.SelfSignedTransportCert(key, "leaf.example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertCertificate(ctx, store.Certificate{
		TenantID: tenantA, Subject: info.Subject, Issuer: info.Issuer, Serial: info.SerialNumber,
		Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm, Source: "import", CertificateDER: der,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertificateByFingerprint(ctx, tenantA, info.SHA256Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyBits != 256 || got.SignatureAlgorithm != info.SignatureAlgorithm {
		t.Fatalf("key %d, signature %q: the leaf was not read", got.KeyBits, got.SignatureAlgorithm)
	}
}
