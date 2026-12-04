// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The restore and key-state admission checks run several times for every
// appended event, so each one is a single round trip. The statements keep their
// order, and the tenant partition is restored before the caller's own statement.
func TestAdmissionChecksAreOneRoundTripEach(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()

	const eventID = "33333333-3333-3333-3333-333333333333"
	var tenantAfter string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		tracer.take()
		tracer.takeBatched()
		if err := s.RequireRestoreProjectionTx(ctx, tx, tenantA); err != nil {
			return err
		}
		if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
			t.Fatalf("RequireRestoreProjectionTx sent %q; want one batch", sent)
		}
		batched := tracer.takeBatched()
		want := []string{"pg_advisory_xact_lock_shared", "set_config", "restore_markers", "set_config"}
		if len(batched) != len(want) {
			t.Fatalf("batched %q; want %d statements", batched, len(want))
		}
		for i, w := range want {
			if !strings.Contains(batched[i], w) {
				t.Fatalf("statement %d is %q; want it to contain %q", i, batched[i], w)
			}
		}
		if err := tx.QueryRow(ctx, `SELECT current_setting('trstctl.tenant_id')`).Scan(&tenantAfter); err != nil {
			return err
		}
		tracer.take()
		tracer.takeBatched()
		pending, err := s.NeedsCanonicalCommandProjectionTx(ctx, tx, tenantA, eventID)
		if err != nil {
			return err
		}
		if pending {
			t.Fatal("no command projection token exists, yet one is pending")
		}
		if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
			t.Fatalf("NeedsCanonicalCommandProjectionTx sent %q; want one batch", sent)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if tenantAfter != tenantA {
		t.Fatalf("after the restore check the transaction is scoped to %q, want %q", tenantAfter, tenantA)
	}

	err = s.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		return s.WithTenant(admitted, tenantA, func(tx pgx.Tx) error {
			tracer.take()
			owned, err := s.BindKeyStateOwnerTx(admitted, tx, tenantA, store.KeyStateShared)
			if err != nil {
				return err
			}
			// One batch for the lock and the owner marker, then one liveness probe.
			if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]", "SELECT 1"}) {
				t.Fatalf("BindKeyStateOwnerTx sent %q; want one batch and one liveness probe", sent)
			}
			return s.RequireKeyStateOwnerTx(owned, tx, tenantA, store.KeyStateShared)
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}
