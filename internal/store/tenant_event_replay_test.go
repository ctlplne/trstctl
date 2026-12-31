// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A marker issued at BEGIN cannot vouch for a lost grant at COMMIT.
func TestTenantEventReplayLostAdmissionRollsBack(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	const name = "replay-lost"
	entered := false
	err := s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(admitted context.Context) error {
		err := s.WithTenantEventReplay(admitted, tenantA, store.KeyStateShared, func(owned context.Context, tx pgx.Tx) error {
			if err := s.RequireKeyStateOwnerTx(owned, tx, tenantA, store.KeyStateShared); err != nil {
				return err
			}
			if err := s.RequireKeyStateOwnerTx(owned, tx, tenantB, store.KeyStateShared); !errors.Is(err, store.ErrKeyStateOwnerUnavailable) {
				t.Fatalf("foreign tenant used this transaction's marker: %v", err)
			}
			if _, err := tx.Exec(owned, insertOwner, tenantA, name); err != nil {
				return err
			}
			entered = true
			endAdmissionSession(t, s)
			return nil
		})
		if !errors.Is(err, store.ErrKeyStateAdmissionUnavailable) {
			t.Fatalf("commit under lost admission returned %v", err)
		}
		return err
	})
	if !entered || err == nil || ownerNamed(t, s, name) != 0 {
		t.Fatalf("replay with lost admission entered=%v err=%v", entered, err)
	}
}
