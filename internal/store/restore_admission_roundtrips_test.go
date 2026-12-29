// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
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
			tracer.takeBatched()
			owned, err := s.BindKeyStateOwnerTx(admitted, tx, tenantA, store.KeyStateShared)
			if err != nil {
				return err
			}
			// The commit lock, the proof that the admission still stands now that the
			// lock is held, and the owner's marker, in that order.
			want := []string{"pg_advisory_xact_lock_shared", "pg_try_advisory_xact_lock_shared", "trstctl.key_state_owner"}
			if sent, batched := tracer.take(), tracer.takeBatched(); !reflect.DeepEqual(sent, []string{"[batch]"}) || !slices.EqualFunc(batched, want, strings.Contains) {
				t.Fatalf("BindKeyStateOwnerTx sent %q with %q; want one batch of %q", sent, batched, want)
			}
			if err := s.RequireKeyStateOwnerTx(owned, tx, tenantA, store.KeyStateShared); err != nil {
				return err
			}
			want = []string{"current_setting('trstctl.key_state_owner', true), current_role, pg_try_advisory_xact_lock_shared"}
			if sent, batched := tracer.take(), tracer.takeBatched(); !reflect.DeepEqual(sent, []string{"[batch]"}) || !slices.EqualFunc(batched, want, strings.Contains) {
				t.Fatalf("RequireKeyStateOwnerTx sent %q with %q; want the marker and the admission's proof in one statement", sent, batched)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A projector asks four things before it applies an event. AdmitProjectionTx asks
// them in one round trip, and must answer what they answer one by one in every
// state: no restore marker or one, an unsettled command projection or none, a
// rewrap gate or none, and no staged projection, the event's own, or another
// position's.
func TestProjectionAdmissionMatchesItsChecksOneByOne(t *testing.T) {
	s, tracer := tracedStore(t)
	ctx := t.Context()
	const eventID, sequence = "admission-event", uint64(7)
	digest := []byte(strings.Repeat("d", 32))
	clean := func() {
		for _, table := range []string{"restore_markers", "restore_activity_tokens"} {
			_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.`+table)
		}
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM application_secret_rewrap_gates`)
	}
	t.Cleanup(clean)
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "admission fixture"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ApplicationSecretTenantEpoch(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	gate := func(tenant string, generation int) string {
		return fmt.Sprintf(`INSERT INTO application_secret_rewrap_gates
			(tenant_id,tenant_epoch,operation_id,operation_kind,rewrap_in_progress,v2_required,generation)
			SELECT tenant_id,epoch_id,gen_random_uuid(),'rotate',false,true,%d FROM application_secret_tenant_epochs WHERE tenant_id='%s'`, generation, tenant)
	}
	for _, state := range []struct {
		name  string
		setup []string // as the table owner, committed
		stage uint64   // position a staged projection of the event was recorded at
		want  error
	}{
		{name: "nothing pending"},
		{name: "restore marker", want: store.ErrRestoreInProgress, setup: []string{`INSERT INTO trstctl_recovery.restore_markers
			(tenant_id,operation_id,artifact_sha256,event_cut,deployment_id,phase) VALUES
			('` + store.RestoreControlTenantID + `','49900000-0000-4000-8000-0000000000a1','` + strings.Repeat("a", 64) + `',9,'admission','prepared')`}},
		{name: "another command's unsettled projection", setup: []string{`INSERT INTO trstctl_recovery.restore_activity_tokens
			(tenant_id,operation_id,activity_kind,lane,event_id) VALUES
			('` + tenantA + `','49900000-0000-4000-8000-0000000000a2','projection','command-apply','` + eventID + `')`}},
		{name: "settled projection of the event", setup: []string{`INSERT INTO trstctl_recovery.restore_activity_tokens
			(tenant_id,operation_id,activity_kind,lane,event_id,phase,terminal_at) VALUES
			('` + tenantA + `','49900000-0000-4000-8000-0000000000a3','projection','command-apply','` + eventID + `','terminal',now())`}},
		{name: "rewrap gate", setup: []string{gate(tenantA, 3)}},
		{name: "another tenant's gate and projection", setup: []string{gate(tenantB, 4),
			`INSERT INTO trstctl_recovery.restore_activity_tokens (tenant_id,operation_id,activity_kind,lane,event_id) VALUES
			('` + tenantB + `','49900000-0000-4000-8000-0000000000a8','projection','command-apply','` + eventID + `')`}},
		{name: "projection staged for this event", stage: sequence},
		{name: "projection staged at another position", stage: sequence + 1, want: store.ErrProjectionStagedEventMismatch},
	} {
		t.Run(state.name, func(t *testing.T) {
			clean()
			for _, sql := range state.setup {
				if _, err := s.SystemPool().Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			ask := func(together bool) (admission store.ProjectionAdmission, scope string, err error) {
				rollback := errors.New("roll back")
				if txErr := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
					if state.stage != 0 {
						if err := s.RecordStagedProjectionEventReceiptTx(ctx, tx, tenantA, eventID, state.stage, digest); err != nil {
							return err
						}
					}
					tracer.take()
					if together {
						var batched bool
						if admission, batched, err = s.AdmitProjectionTx(ctx, tx, tenantA, eventID, sequence); !batched {
							return errors.New("an ordinary tenant event was not checked together")
						}
						if sent := tracer.take(); len(sent) != 1 {
							return fmt.Errorf("the combined check sent %q, want one round trip", sent)
						}
					} else if err = s.RequireRestoreProjectionTx(ctx, tx, tenantA); err == nil {
						if admission.CommandPending, err = s.LockAndCheckCommandProjectionTx(ctx, tx, tenantA, eventID); err == nil {
							if admission.Gate, admission.GateFound, err = s.GetTenantApplicationSecretRewrapGateTx(ctx, tx, tenantA); err == nil {
								admission.StagedDigest, _, err = s.StagedProjectionEventReceiptTx(ctx, tx, tenantA, eventID, sequence)
							}
						}
					}
					var locks int
					if scanErr := tx.QueryRow(ctx, `SELECT current_setting('trstctl.tenant_id'), (SELECT count(*) FROM pg_locks
						WHERE pid = pg_backend_pid() AND locktype = 'advisory')`).Scan(&scope, &locks); scanErr != nil {
						return scanErr
					}
					scope += fmt.Sprintf(" with %d advisory locks", locks)
					return rollback
				}); !errors.Is(txErr, rollback) {
					t.Fatal(txErr)
				}
				return admission, scope, err
			}
			one, oneScope, oneErr := ask(false)
			all, allScope, allErr := ask(true)
			if !errors.Is(oneErr, state.want) || !errors.Is(allErr, state.want) || state.want == nil && (oneErr != nil || allErr != nil) {
				t.Fatalf("one by one: %v, together: %v, want %v", oneErr, allErr, state.want)
			}
			if state.want != nil {
				return
			}
			if !reflect.DeepEqual(one, all) || oneScope != allScope {
				t.Fatalf("one by one: %+v, %s\ntogether:   %+v, %s", one, oneScope, all, allScope)
			}
			if want := state.name == "another command's unsettled projection"; all.CommandPending != want {
				t.Errorf("pending = %t, want %t", all.CommandPending, want)
			}
			if want := state.name == "rewrap gate"; all.GateFound != want || all.GateFound && all.Gate.Generation != 3 {
				t.Errorf("gate = %+v, found %t", all.Gate, all.GateFound)
			}
			if (all.StagedDigest != nil) != (state.stage != 0) {
				t.Errorf("staged digest = %x", all.StagedDigest)
			}
		})
	}
}

// Events the combined form does not cover are left to the separate checks, with
// nothing sent.
func TestProjectionAdmissionLeavesUnusualEventsToTheSeparateChecks(t *testing.T) {
	s, tracer := tracedStore(t)
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		tracer.take()
		for _, event := range []struct {
			tenant, id string
			sequence   uint64
		}{{"provider:global", "e", 1}, {tenantA, "", 1}, {tenantA, "e", 0}, {tenantA, "e", 1 << 63}} {
			if _, batched, err := s.AdmitProjectionTx(t.Context(), tx, event.tenant, event.id, event.sequence); batched || err != nil {
				t.Errorf("%+v: batched=%t err=%v, want neither", event, batched, err)
			}
		}
		if sent := tracer.take(); len(sent) != 0 {
			t.Errorf("sent %q for events it does not cover", sent)
		}
		return nil
	}); err != nil {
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
