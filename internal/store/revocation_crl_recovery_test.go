// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestCRLFreshnessSkipsUnrevokedLedgerRows(t *testing.T) {
	s, tracer := tracedStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	const caID = "49200000-0000-4000-8000-000000000004"
	at := time.Now().UTC()
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO ca_issued_certs (tenant_id,ca_id,serial)
			SELECT $1,$2,n::text FROM generate_series(1,16384) n`, tenantA, caID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE ca_issued_certs"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: 1,
		DER: []byte{1}, ThisUpdate: at, NextUpdate: at.Add(24 * time.Hour), CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	tracer.takeBatched()
	due, err := s.CRLDueForRegeneration(ctx, tenantA, caID, at, time.Hour)
	if err != nil || due {
		t.Fatalf("fresh CRL with no revoked serials: due=%v err=%v", due, err)
	}
	for _, sql := range tracer.takeBatched() {
		if strings.Contains(sql, "FROM ca_issued_certs") {
			pages := genericTenantPlanBuffers(t, s, capturedQuery{sql: sql, args: []any{tenantA, caID, at.Add(time.Hour)}})
			t.Logf("CRL freshness with 16,384 unrevoked serials touched %d buffers", pages)
			if pages > 32 {
				t.Fatalf("freshness check touched %d buffers, want at most 32", pages)
			}
			return
		}
	}
	t.Fatal("freshness check did not read the issuance ledger")
}

func TestCRLDueForRegenerationRepairsRevocationAfterPublicationCrash(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	const caID = "49200000-0000-4000-8000-000000000001"
	at := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	if err := s.RecordIssuedCert(ctx, tenantA, caID, "1234", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: 1,
		DER: []byte{1}, ThisUpdate: at, NextUpdate: at.Add(7 * 24 * time.Hour), CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		got, err := s.CRLDueForRegeneration(ctx, tenantA, caID, at.Add(time.Hour), 24*time.Hour)
		if err != nil || got != want {
			t.Fatalf("CRL due=%v error=%v, want %v", got, err, want)
		}
	}
	check(false)
	if err := s.RevokeIssuedCert(ctx, tenantA, caID, "1234", 1, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	check(true)
	// A publication followed by a cold restart leaves no overdue work.
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: 2,
		DER: []byte{2}, ThisUpdate: at.Add(2 * time.Minute), NextUpdate: at.Add(7 * 24 * time.Hour), CreatedAt: at.Add(2 * time.Minute),
		RevokedCount: 1}); err != nil {
		t.Fatal(err)
	}
	check(false)
	// The same CA ID in another tenant must not inherit this tenant's revocation.
	if err := s.RecordIssuedCert(ctx, tenantB, caID, "5678", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantB, CAID: caID, Number: 1,
		DER: []byte{3}, ThisUpdate: at, NextUpdate: at.Add(7 * 24 * time.Hour), CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	otherDue, err := s.CRLDueForRegeneration(ctx, tenantB, caID, at.Add(time.Hour), 24*time.Hour)
	if err != nil || otherDue {
		t.Fatalf("other tenant CRL due=%v error=%v", otherDue, err)
	}
}

// C0529: a newest full CRL that omits a committed revocation but was stamped
// after it is still due, because its count differs from the revoked rows.
func TestC0529CRLDueWhenCountDiffersDespiteLaterThisUpdate(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := context.Background()
	const caID = "49200000-0000-4000-8000-000000000002"
	at := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	if err := s.RecordIssuedCert(ctx, tenantA, caID, "9999", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeIssuedCert(ctx, tenantA, caID, "9999", 1, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Stamped after the revocation, but read the revoked set before it.
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: 1,
		DER: []byte{1}, ThisUpdate: at.Add(2 * time.Minute), NextUpdate: at.Add(7 * 24 * time.Hour), CreatedAt: at.Add(2 * time.Minute),
		RevokedCount: 0}); err != nil {
		t.Fatal(err)
	}
	due, err := s.CRLDueForRegeneration(ctx, tenantA, caID, at.Add(time.Hour), 24*time.Hour)
	if err != nil || !due {
		t.Fatalf("CRL due=%v error=%v, want true for a list that omits a committed revocation", due, err)
	}
}
