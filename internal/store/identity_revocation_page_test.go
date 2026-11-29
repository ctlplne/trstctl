// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestIdentityRevocationKeysetPagesReachLiveCertificate(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "21800000-0000-4000-8000-000000000101"
	const identityID = "21800000-0000-4000-8000-000000000102"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "revocation pages"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "page owner"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID,
		Name: "page.example.test", Kind: store.KindX509Certificate, Status: "issued", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{
			IdentityID: identityID, Seq: 1, FromState: "requested", ToState: "issued",
			EventType: "identity.issued", IdempotencyKey: "page", OccurredAt: time.Now(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	var live store.Certificate
	for n := 0; n < 102; n++ {
		status := "superseded"
		if n == 101 {
			status = "active"
		}
		cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &[]string{ownerID}[0],
			Subject: "CN=page.example.test", Fingerprint: fmt.Sprintf("page-cert-%03d", n),
			IssuanceIdempotencyKey: "issue:transition:page", Status: status, Source: "issued"})
		if err != nil {
			t.Fatal(err)
		}
		if n == 101 {
			live = cert
		}
	}
	first, err := s.IdentityRevocationCertificatesPage(ctx, tenantA, identityID, nil, 101)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 101 {
		t.Fatalf("first bounded page size=%d, want 101", len(first))
	}
	if first[0].ID != live.ID {
		t.Fatalf("first bounded page did not prioritize the live certificate: first=%s live=%s", first[0].ID, live.ID)
	}
	second, err := s.IdentityRevocationCertificatesPage(ctx, tenantA, identityID, &first[len(first)-1], 101)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 || second[0].ID == live.ID || second[0].ID == first[len(first)-1].ID {
		t.Fatalf("keyset page did not advance once: %+v", second)
	}
}
