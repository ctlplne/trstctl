// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// trstctl does not hold the key of a CA certificate that it signed for another product, so
// no renewal scan may take it, even when an identity carries the same name.
func TestCASignedCertificateIsNeverARenewalCandidate(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "mesh owner"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate,
		Name: "mesh-ca.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := s.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	start, end := now.Add(-24*time.Hour), now.Add(10*time.Minute)
	fixture := func(source, fingerprint string) {
		t.Helper()
		if _, err := s.UpsertCertificate(ctx, store.Certificate{
			TenantID: tenantA, OwnerID: &owner.ID, Subject: "CN=mesh-ca.example.test", SANs: []string{identity.Name},
			Issuer: "CN=root", Serial: "ca-" + source, Fingerprint: fingerprint, Source: source,
			Status: "active", NotBefore: &start, NotAfter: &end,
		}); err != nil {
			t.Fatal(err)
		}
	}
	fixture(store.CertificateSourceCASigned, strings.Repeat("c", 64))
	cutoff := now.Add(time.Hour)
	legacy, err := s.ListExpiringActiveCertificates(ctx, tenantA, cutoff)
	if err != nil || len(legacy) != 0 {
		t.Fatalf("a CA certificate entered the legacy renewal scan: %+v, %v", legacy, err)
	}
	candidates, err := s.ListRenewalIdentityCandidates(ctx, tenantA, cutoff, now)
	if err != nil || len(candidates) != 0 {
		t.Fatalf("a CA certificate entered the renewal candidates: %+v, %v", candidates, err)
	}
	plan, err := s.ListLifecycleAutomationInventory(ctx, tenantA, 100)
	if err != nil || len(plan) != 0 {
		t.Fatalf("a CA certificate entered the automation plan: %+v, %v", plan, err)
	}
	// The scan itself does take an issued certificate of the same name and end: the guard is the source.
	fixture("issued", strings.Repeat("d", 64))
	legacy, err = s.ListExpiringActiveCertificates(ctx, tenantA, cutoff)
	if err != nil || len(legacy) != 1 || legacy[0].Source != "issued" {
		t.Fatalf("the legacy scan lost an ordinary issued certificate: %+v, %v", legacy, err)
	}
}
