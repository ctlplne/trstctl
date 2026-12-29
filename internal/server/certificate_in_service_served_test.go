// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"maps"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// certificateStates is the status of every certificate of the tenant, by fingerprint.
func certificateStates(t *testing.T, s *store.Store, tenant string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(t.Context(), `SELECT fingerprint, status FROM certificates WHERE tenant_id = $1`, tenant)
		if err != nil {
			return err
		}
		var fingerprint, status string
		_, err = pgx.ForEachRow(rows, []any{&fingerprint, &status}, func() error {
			out[fingerprint] = status
			return nil
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// sameAfterRebuild rebuilds the read model from the log and holds the certificates to what
// the live path wrote.
func sameAfterRebuild(t *testing.T, srv *Server, s *store.Store, log *events.Log, tenant string) {
	t.Helper()
	live := certificateStates(t, s, tenant)
	if err := srv.proj.Rebuild(t.Context(), log); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	if rebuilt := certificateStates(t, s, tenant); !maps.Equal(live, rebuilt) {
		t.Fatalf("after a rebuild the certificates are %v, live they were %v", rebuilt, live)
	}
}
