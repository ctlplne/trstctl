// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Measure actual tuple writes in this tenant transaction. A fresh record has
// every metadata field at INSERT. A later observation of the same fingerprint
// still has to refresh the existing row.
func TestCertificateRecordingWritesFreshMetadataOnce(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	c := store.Certificate{ID: uuid(tenantA, 74), TenantID: tenantA, Subject: "service.example",
		Fingerprint: "projection-first-write", Source: "inventory", CreatedAt: time.Now().UTC()}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyCertificateRecordedTx(ctx, tx, c); err != nil {
			return err
		}
		var inserted, updated int
		if err := tx.QueryRow(ctx, `SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
			WHERE relid='certificates'::regclass AND current_setting('trstctl.tenant_id')=$1`, tenantA).Scan(&inserted, &updated); err != nil {
			return err
		}
		if inserted != 1 || updated != 0 {
			t.Errorf("new certificate metadata wrote %d inserted and %d updated tuples, want one insert", inserted, updated)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	observed := c
	observed.ID = uuid(tenantA, 75)
	observed.DeploymentLocation = "renewed-listener"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyCertificateRecordedTx(ctx, tx, observed)
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertificate(ctx, tenantA, c.ID)
	if err != nil || got.ID != c.ID || got.DeploymentLocation != observed.DeploymentLocation {
		t.Fatalf("re-recorded certificate lost its original ID or refreshed location: id=%q location=%q err=%v", got.ID, got.DeploymentLocation, err)
	}
}
