// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// A revoked successor settles nothing new about an original that is in service
// nowhere, and does while the original is still the current certificate.
func TestRevokedSuccessorOfARetiredCertificate(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	const original, successor = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"
	exec := func(query string, args ...any) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO certificates (id, tenant_id, subject, fingerprint, status, created_at)
		VALUES ($1, $3, 'CN=a', 'aa', 'superseded', now()), ($2, $3, 'CN=a', 'bb', 'active', now())`, original, successor, tenantA)
	settled := func(want bool, why string) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			got, err := st.RevokedSuccessorOfRetiredTx(ctx, tx, tenantA, original, []string{successor})
			if err == nil && got != want {
				t.Errorf("%s: %v, want %v", why, got, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	settled(false, "the successor is in service")
	exec(`UPDATE certificates SET status = 'revoked' WHERE tenant_id = $1 AND id = $2`, tenantA, successor)
	settled(true, "the successor is revoked and the original retired")
	exec(`UPDATE certificates SET status = 'active' WHERE tenant_id = $1 AND id = $2`, tenantA, original)
	settled(false, "the original is current again")
}
