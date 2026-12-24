// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Certificates that a device got over EST, SCEP or CMP are renewed by the device, not
// by trstctl. The estate counts them apart.
func TestEstateCountsClientRenewedCertificatesApart(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	for i, tc := range []struct {
		name, key string
		days      int
	}{
		{"device-a.example.test", "protocol-issue:est:a", 10},
		{"device-b.example.test", "protocol-issue:scep:b", 10},
		{"device-b.example.test", "protocol-issue:scep:b2", 200},
		{"device-c.example.test", "protocol-issue:cmp:c", 200},
		{"manual.example.test", "", 10}, // nobody renews it
	} {
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, issuance_idempotency_key, status, not_before, not_after)
				VALUES ($1, $2, $3, ARRAY[$3], $4, 'issued', $5, 'active', $6, $7)`,
				tenantA, fmt.Sprintf("0c0c0c0c-0000-4000-8000-%012d", i), tc.name, fmt.Sprintf("estate-%d", i), tc.key,
				now.Add(-time.Hour), now.Add(time.Duration(tc.days)*24*time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	estate, err := st.CertificateEstate(ctx, tenantA, now)
	if err != nil {
		t.Fatal(err)
	}
	got := estate.Renewal
	if got.Automatic != 0 || got.ClientRenewed != 4 || got.Manual != 1 {
		t.Fatalf("renewal counts %+v; want 0 renewed by trstctl, 4 by their client, 1 manual", got)
	}
}

// A certificate that a person imported and that nothing renews needs a look 30 days before its
// end, whatever its lifetime. One that trstctl issued for a short life keeps the last third.
func TestEstateWarnsAboutImportedCertificateThirtyDaysBeforeItsEnd(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	for i, tc := range []struct{ name, key string }{
		{"imported.example.test", ""},
		{"issued.example.test", "issue:api:short"},
	} {
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, issuance_idempotency_key, status, not_before, not_after)
				VALUES ($1, $2, $3, ARRAY[$3], $4, 'import', $5, 'active', $6, $7)`,
				tenantA, fmt.Sprintf("0d0d0d0d-0000-4000-8000-%012d", i), tc.name, fmt.Sprintf("short-%d", i), tc.key,
				now.Add(-10*24*time.Hour), now.Add(25*24*time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	estate, err := st.CertificateEstate(ctx, tenantA, now)
	if err != nil {
		t.Fatal(err)
	}
	if estate.Renewal.NeedsAction != 1 {
		t.Fatalf("%d certificates need action; want only the imported one, 25 days before its end", estate.Renewal.NeedsAction)
	}
}
