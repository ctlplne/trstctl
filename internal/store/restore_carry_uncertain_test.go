// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A disaster-recovery restore of a backup taken while a delivery's outcome was
// unknown refused to finish, and the restored control plane could not start to
// release it. With the carry option the restore finishes and the delivery stays
// held, exactly as after a crash; without it the refusal stands.
func TestFullRestoreCarriesUncertainDeliveriesOnlyWhenAsked(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	marker := store.RestoreMarker{
		OperationID:    "a7770000-0000-4000-8000-000000009851",
		ArtifactSHA256: strings.Repeat("f", 64), EventCut: 12,
		DeploymentID: "restore-carry-target",
	}
	if err := s.BeginFullRestore(ctx, marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1`, store.RestoreControlTenantID)
	})
	for _, phase := range []string{"artifacts_restored", "event_partial", "postgres_imported", "pair_verified", "final_rebuild"} {
		if err := s.AdvanceFullRestore(ctx, marker, phase); err != nil {
			t.Fatal(err)
		}
	}
	var held int64
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,effect_lane,payload,idempotency_key,required_agent_role,status,attempts,receiver_pending_ids)
			VALUES($1,'ca.issue','ca.issue','{}','restore-carry-1','control_plane','delivered',2,ARRAY['00000000-0000-0000-0000-000000000226']::uuid[]) RETURNING id`, tenantA).Scan(&held)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishFullRestore(ctx, marker); !errors.Is(err, store.ErrRestoreActivityUnresolved) {
		t.Fatalf("restore with an uncertain delivery = %v, want it refused without the carry option", err)
	}
	if err := s.FinishFullRestoreCarrying(ctx, marker, true); err != nil {
		t.Fatalf("restore carrying the uncertain delivery: %v", err)
	}
	var pending int
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT cardinality(receiver_pending_ids) FROM outbox WHERE id=$1`, held).Scan(&pending)
	}); err != nil || pending != 1 {
		t.Fatalf("carried delivery pending=%d err=%v; it must stay held for review", pending, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.RequireTenantAgentWorkQuiescentTx(ctx, tx, tenantA)
	}); !errors.Is(err, store.ErrTenantOutcomeUncertain) {
		t.Fatalf("after the restore the delivery = %v, want it still uncertain", err)
	}
}
