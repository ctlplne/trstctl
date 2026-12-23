// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The certificates that renew without anyone acting: no expiry warning is raised for them.
// One that was just issued and is being installed belongs to them. One without a destination,
// or whose installation has not come to an end for ten minutes, does not.
func TestCertificatesThatRenewByThemselves(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	const owner = "0a0a0a0a-0000-4000-8000-000000000001"
	bound := `{"deployment_target_id":"0a0a0a0a-0000-4000-8000-000000000002"}`
	for i, tc := range []struct {
		name, status, attributes string
		age                      time.Duration
		renews                   bool
	}{
		{"in service", "deployed", bound, 24 * time.Hour, true},
		{"renewing", "renewing", bound, 24 * time.Hour, true},
		{"being installed", "issued", bound, time.Minute, true},
		{"never installed", "issued", bound, 11 * time.Minute, false},
		{"no destination", "issued", `{}`, time.Minute, false},
		{"revoked", "revoked", bound, time.Minute, false},
	} {
		identity, certificate := fmt.Sprintf("0b0b0b0b-0000-4000-8000-%012d", i), fmt.Sprintf("0c0c0c0c-0000-4000-8000-%012d", i)
		dns := fmt.Sprintf("site%d.example.test", i)
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for _, insert := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO owners (tenant_id, id, kind, name) VALUES ($1, $2, 'team', 'web') ON CONFLICT DO NOTHING`, []any{tenantA, owner}},
				{`INSERT INTO identities (tenant_id, id, kind, name, owner_id, status, attributes) VALUES ($1, $2, 'x509_certificate', $3, $4, $5, $6::jsonb)`,
					[]any{tenantA, identity, dns, owner, tc.status, tc.attributes}},
				{`INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, owner_id, source, issuance_idempotency_key, created_at)
				  VALUES ($1, $2, $3, ARRAY[$3], $4, $5, 'issued', $4, now() - $6::interval)`,
					[]any{tenantA, certificate, dns, "renews-" + dns, owner, tc.age.String()}},
			} {
				if _, err := tx.Exec(ctx, insert.sql, insert.args...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		got, err := st.IdentitiesRenewingCertificate(ctx, tenantA, certificate)
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) == 1) != tc.renews {
			t.Errorf("%s: renews by itself = %t, want %t", tc.name, len(got) == 1, tc.renews)
		}
	}
}
