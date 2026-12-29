// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A restore ends every list because the next one is published at once. A CA whose key is
// destroyed or revoked gets no next one, so its list has to stay.
func TestRestoreKeepsTheListOfACAThatSignsNoMore(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	const (
		inUse     = "5e000000-0000-4000-8000-000000000001"
		destroyed = "5e000000-0000-4000-8000-000000000002"
		revoked   = "5e000000-0000-4000-8000-000000000003"
	)
	for id, status := range map[string]string{inUse: "active", destroyed: "superseded", revoked: "revoked"} {
		exec(t, s, `INSERT INTO ca_authorities (id, tenant_id, common_name, kind, status, certificate_pem) VALUES ($2, $1, $3, 'root', $4, $5)`,
			id, "restore "+status, status, "none")
		exec(t, s, `INSERT INTO ca_crls (tenant_id, ca_id, crl_number, crl_der, this_update, next_update)
			VALUES ($1, $2, 1, '\x00', now(), now() + interval '30 days')`, id)
	}
	tx, err := s.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The retirement view belongs to an installation that can destroy CA keys; this one lasts
	// as long as the transaction.
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE decommission_retirements (tenant_id uuid, key_id text, status text) ON COMMIT DROP`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO decommission_retirements VALUES ($1, $2, 'destroyed')`, tenantA, destroyed); err != nil {
		t.Fatal(err)
	}
	if err := store.ExpireRestoredCRLsTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for id, stays := range map[string]bool{inUse: false, destroyed: true, revoked: true} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT next_update > now() FROM ca_crls WHERE tenant_id = $1 AND ca_id = $2`, tenantA, id).Scan(&valid); err != nil {
			t.Fatal(err)
		}
		if valid != stays {
			t.Errorf("after the restore the list of %s is still valid: %v, want %v", id, valid, stays)
		}
	}
}
