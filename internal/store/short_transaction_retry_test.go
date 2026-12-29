// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A short transaction that PostgreSQL rolls back, because another one changed a row that it
// read, runs again on the new state. Any other error ends it at once, and so do writers that do
// not stop.
func TestAShortTransactionRunsAgainAfterAConcurrentWrite(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: "11111111-0000-4000-8000-000000000001", TenantID: tenantA, Name: "before", Type: "nginx", Config: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	run := func(conflicts int, own error) (int, string, error) {
		runs, read := 0, ""
		err := s.WithPrivacyTenantProjectionRepeatableRead(ctx, tenantA, "test", func(tx pgx.Tx) error {
			runs++
			// The first statement fixes what the transaction sees.
			if _, err := tx.Exec(ctx, `SELECT 1 FROM deployment_targets WHERE tenant_id = $1`, tenantA); err != nil {
				return err
			}
			if runs <= conflicts {
				if _, err := s.SystemPool().Exec(ctx, `UPDATE deployment_targets SET name = name || '+' WHERE tenant_id = $1`, tenantA); err != nil {
					return err
				}
			}
			if own != nil {
				return own
			}
			return tx.QueryRow(ctx, `SELECT name FROM deployment_targets WHERE tenant_id = $1 FOR UPDATE`, tenantA).Scan(&read)
		})
		return runs, read, err
	}
	if runs, read, err := run(2, nil); err != nil || runs != 3 || read != "before++" {
		t.Errorf("two concurrent writes: %d runs, read %q, %v; want 3 runs that read before++", runs, read, err)
	}
	own := errors.New("refused")
	if runs, _, err := run(1, own); !errors.Is(err, own) || runs != 1 {
		t.Errorf("an error of its own: %d runs, %v; want one run", runs, err)
	}
	if runs, _, err := run(100, nil); !store.IsTransactionRollback(err) || runs != 5 {
		t.Errorf("writers that do not stop: %d runs, %v; want 5 runs and the rollback", runs, err)
	}
}
