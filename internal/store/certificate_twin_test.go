// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A certificate that a restore lost and that is taken back can have a twin: the
// same order, signed again. The newer one is offered beside it, a renewal is not.
func TestRestoreTakeBackFindsTheNewerTwin(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	base := time.Now().UTC().Add(-time.Hour)
	const lost, twin, renewed, successor, other = "b1000000-0000-4000-8000-000000000001", "b1000000-0000-4000-8000-000000000002",
		"b1000000-0000-4000-8000-000000000003", "b1000000-0000-4000-8000-000000000004", "b1000000-0000-4000-8000-000000000005"
	seed := func(id, name, serial string, age int, replaces any) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,sans,issuer,serial,fingerprint,not_before,status,replaces_id)
				VALUES($1,$2,'CN='||$3::text,ARRAY[$3::text],'CN=ca',$4,$7,$5,'active',$6)`,
				id, tenantA, name, serial, base.Add(time.Duration(age)*time.Minute), replaces, "fingerprint-"+id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed(lost, "shop.example.test", "01", 0, nil)
	seed(twin, "shop.example.test", "02", 5, nil)
	seed(renewed, "api.example.test", "03", 0, nil)
	seed(successor, "api.example.test", "04", 5, renewed)
	seed(other, "other.example.test", "05", 9, nil)

	if id, serial, ok, err := s.NewerTwin(ctx, tenantA, lost); err != nil || !ok || id != twin || serial != "02" {
		t.Fatalf("twin of the lost certificate = %s %s %v %v", id, serial, ok, err)
	}
	for _, id := range []string{twin, renewed, other} {
		if got, _, ok, err := s.NewerTwin(ctx, tenantA, id); err != nil || ok {
			t.Fatalf("certificate %s was offered the twin %s (%v)", id, got, err)
		}
	}
	if _, _, ok, err := s.NewerTwin(ctx, tenantB, lost); err != nil || ok {
		t.Fatalf("another organization saw a twin: %v %v", ok, err)
	}
}
