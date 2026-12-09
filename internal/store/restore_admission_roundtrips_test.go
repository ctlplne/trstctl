// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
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
		pending, err := s.LockAndCheckCommandProjectionTx(ctx, tx, tenantA, eventID)
		if err != nil {
			return err
		}
		if pending {
			t.Fatal("no command projection token exists, yet one is pending")
		}
		if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
			t.Fatalf("LockAndCheckCommandProjectionTx sent %q; want one batch", sent)
		}
		batched = tracer.takeBatched()
		want = []string{"pg_advisory_xact_lock(", "set_config", "restore_activity_tokens"}
		if len(batched) != len(want) {
			t.Fatalf("projection admission sent %q; want %v", batched, want)
		}
		for i, part := range want {
			if !strings.Contains(batched[i], part) {
				t.Fatalf("projection admission statement %d is %q; want %q", i, batched[i], part)
			}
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

// Nested projection scopes must restore their predecessor even when the inner
// event returns an error. Opening a scope needs one request to PostgreSQL.
func TestCertificateProjectionOrderScopeRoundTrips(t *testing.T) {
	s, tracer := tracedStore(t)
	ctx := t.Context()
	fault := errors.New("stop inner projection")
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		scope := func(wantTenant, wantSequence string) {
			t.Helper()
			var tenant, sequence string
			err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('trstctl.certificate_projection_tenant',true),''),
				coalesce(current_setting('trstctl.certificate_projection_sequence',true),'')`).Scan(&tenant, &sequence)
			if err != nil || tenant != wantTenant || sequence != wantSequence {
				t.Fatalf("projection scope = (%q, %q), want (%q, %q): %v", tenant, sequence, wantTenant, wantSequence, err)
			}
		}
		scope("", "")
		tracer.take()
		err := s.WithCertificateProjectionOrderTx(ctx, tx, tenantA, 43, func() error {
			if calls := tracer.take(); len(calls) != 1 {
				t.Errorf("opening a projection scope used %d PostgreSQL requests, want one", len(calls))
			}
			scope(tenantA, "43")
			err := s.WithCertificateProjectionOrderTx(ctx, tx, tenantB, 44, func() error {
				t.Error("projection entered another tenant's scope")
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), "tenant differs from transaction scope") {
				t.Fatalf("different tenant projection scope: %v", err)
			}
			scope(tenantA, "43")
			err = s.WithCertificateProjectionOrderTx(ctx, tx, tenantA, 44, func() error {
				scope(tenantA, "44")
				return fault
			})
			if !errors.Is(err, fault) {
				t.Fatalf("inner projection error: %v", err)
			}
			scope(tenantA, "43")
			return nil
		})
		scope("", "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
