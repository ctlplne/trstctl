// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestLatestInventoryRemediationsCrossesOldPageBoundaries(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const actor = "system:nhi-posture"
	const item = "identity/selected"
	const second = "identity/after-page"
	const right = "right-size"
	const revoke = "revoke"
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := func(i int) string { return fmt.Sprintf("67ad3267-0000-4000-8000-%012d", i) }
	delivery := id(777)
	for _, tenant := range []string{tenantA, tenantB} {
		err := s.WithTenantProjection(ctx, tenant, func(tx pgx.Tx) error {
			write := func(n, at int, key, playbook, by, rule string) error {
				refs := []string{"nhi_posture_rule:" + rule, "policy:module:trial"}
				ts := now.Add(time.Duration(at) * time.Second)
				r := store.RemediationPlaybookRun{ID: id(n), TenantID: tenant, InventoryID: key, PlaybookID: playbook, CreatedBy: by, CreatedAt: ts, UpdatedAt: ts, Status: "queued", Phase: "plan", Action: "right_size", EvidenceRefs: refs, IdempotencyKey: "trial-" + id(n)}
				if n == 1 {
					r.ConnectorDeliveryID = &delivery
				}
				return s.ApplyRemediationPlaybookRunRecordedTx(ctx, tx, r)
			}
			if tenant == tenantB {
				return write(2000, 2000, item, right, actor, "case-a")
			}
			for i := 10; i < 520; i++ {
				if err := write(i, i, item, right, actor, "case-a"); err != nil {
					return err
				}
			}
			if err := write(1, 530, item, right, "operator", "case-a"); err != nil {
				return err
			}
			if err := write(600, 521, second, right, actor, "case-b"); err != nil {
				return err
			}
			if err := write(601, 521, second, right, actor, "case-b"); err != nil {
				return err
			}
			if err := write(602, 520, item, revoke, actor, "case-c"); err != nil {
				return err
			}
			if err := write(603, 540, item, "unrelated", actor, "case-a"); err != nil {
				return err
			}
			return write(604, 550, "identity/other", right, actor, "case-a")
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	targets := []string{item, second}
	runs, err := s.LatestInventoryRemediations(ctx, tenantA, targets, []string{right}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].InventoryID != second || runs[0].ID != id(601) || runs[1].InventoryID != item || runs[1].ID != id(1) || runs[1].ConnectorDeliveryID == nil || *runs[1].ConnectorDeliveryID != delivery {
		t.Fatalf("latest operator actions: %+v", runs)
	}
	auto, err := s.LatestInventoryRemediations(ctx, tenantA, targets, []string{right, revoke}, actor)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"case-a": id(519), "case-b": id(601), "case-c": id(602)}
	for _, run := range auto {
		if want[run.Rule] != run.ID || run.Status != "queued" || run.Phase != "plan" {
			t.Fatalf("unexpected automation evidence: %+v", run)
		}
		delete(want, run.Rule)
	}
	if len(want) != 0 {
		t.Fatalf("missing newest run: %v", want)
	}
	foreign, err := s.LatestInventoryRemediations(ctx, tenantB, targets, []string{right}, actor)
	if err != nil || len(foreign) != 1 || foreign[0].ID != id(2000) {
		t.Fatalf("other tenant: %+v %v", foreign, err)
	}
	empty, err := s.LatestInventoryRemediations(ctx, tenantA, nil, []string{right}, actor)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty selection: %+v %v", empty, err)
	}
}
