// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	gouuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A failure that a later receipt or run for the same key repaired is history;
// only what is current and failed or under way is listed and counted.
func TestAttentionListsKeepOnlyWhatIsCurrent(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	receipt := func(tenant, identity, target, status, reason string, age int) store.ConnectorDeliveryReceipt {
		id := identity
		return store.ConnectorDeliveryReceipt{
			ID: gouuid.NewString(), TenantID: tenant, IdentityID: &id, Destination: "connector.deploy", Connector: "kubernetes",
			Target: target, Status: status, Reason: reason, CreatedAt: base.Add(time.Duration(age) * time.Minute), UpdatedAt: base.Add(time.Duration(age) * time.Minute),
		}
	}
	ids := []string{gouuid.NewString(), gouuid.NewString(), gouuid.NewString(), gouuid.NewString(), gouuid.NewString()}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, r := range []store.ConnectorDeliveryReceipt{
			receipt(tenantA, ids[0], "repaired", "failed", "", 1),
			receipt(tenantA, ids[0], "repaired", "delivered", "", 2),
			receipt(tenantA, ids[1], "broken", "failed", "", 3),
			receipt(tenantA, ids[2], "waiting", "queued", "", 4),
			receipt(tenantA, ids[3], "fine", "delivered", "", 5),
			receipt(tenantA, ids[4], "unverified", "delivered", "agent_delivered_verification_failed", 6),
		} {
			if err := st.ApplyConnectorDeliveryRecordedTx(ctx, tx, r); err != nil {
				return err
			}
		}
		for i, spec := range []struct {
			identity, status string
		}{{ids[0], "failed"}, {ids[0], "succeeded"}, {ids[1], "running"}, {ids[2], "failed"}} {
			at := base.Add(time.Duration(i) * time.Minute)
			if err := st.ApplyRotationRunRecordedTx(ctx, tx, store.RotationRun{
				ID: gouuid.NewString(), TenantID: tenantA, IdentityID: spec.identity, Status: spec.status, Trigger: "test",
				CreatedAt: at, UpdatedAt: at, LatestEventSequence: uint64(i + 1),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		if err := st.ApplyConnectorDeliveryRecordedTx(ctx, tx, receipt(tenantB, ids[0], "other", "failed", "", 1)); err != nil {
			return err
		}
		return st.ApplyRotationRunRecordedTx(ctx, tx, store.RotationRun{
			ID: gouuid.NewString(), TenantID: tenantB, IdentityID: ids[0], Status: "failed", Trigger: "test", CreatedAt: base, UpdatedAt: base, LatestEventSequence: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}

	got, err := st.CountConnectorDeliveryAttention(ctx, tenantA)
	if err != nil || got != (store.AttentionCounts{Total: 3, Failed: 2}) {
		t.Fatalf("delivery counts = %+v (%v), want 3 current, 2 failed", got, err)
	}
	rows, err := st.ListConnectorDeliveryAttentionPage(ctx, tenantA, store.ZeroUUID, nil, 100)
	if err != nil || len(rows) != 3 {
		t.Fatalf("delivery rows = %d (%v), want 3", len(rows), err)
	}
	for _, r := range rows {
		if r.Target == "repaired" || r.Target == "fine" {
			t.Fatalf("listed %s, which needs nobody", r.Target)
		}
	}
	first, err := st.ListConnectorDeliveryAttentionPage(ctx, tenantA, store.ZeroUUID, nil, 2)
	if err != nil || len(first) != 2 {
		t.Fatalf("first page = %d (%v)", len(first), err)
	}
	rest, err := st.ListConnectorDeliveryAttentionPage(ctx, tenantA, first[1].ID, &first[1].UpdatedAt, 2)
	if err != nil || len(rest) != 1 {
		t.Fatalf("second page = %d (%v), want the one remaining", len(rest), err)
	}

	runs, err := st.CountRotationRunAttention(ctx, tenantA)
	if err != nil || runs != (store.AttentionCounts{Total: 2, Failed: 1}) {
		t.Fatalf("rotation counts = %+v (%v), want 2 current, 1 failed", runs, err)
	}
	list, err := st.ListRotationRunAttentionPage(ctx, tenantA, store.ZeroUUID, 100)
	if err != nil || len(list) != 2 {
		t.Fatalf("rotation rows = %d (%v)", len(list), err)
	}
	if other, err := st.CountRotationRunAttention(ctx, tenantB); err != nil || other.Total != 1 {
		t.Fatalf("tenant B counts = %+v (%v)", other, err)
	}

	// What failed for an identity that has been retired since needs nobody any more.
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1, $2, 'team', 'attention')`, ids[3], tenantA); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{ids[1], ids[2]} {
		if _, err := st.SystemPool().Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
			VALUES ($1, $2, 'x509_certificate', $3, $4, $5, '{}')`, id, tenantA, fmt.Sprintf("ended-%d.example.test", i), ids[3], []string{"retired", "revoked"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := st.CountConnectorDeliveryAttention(ctx, tenantA); err != nil || got != (store.AttentionCounts{Total: 1, Failed: 1}) {
		t.Fatalf("delivery counts without ended identities = %+v (%v), want the unverified one", got, err)
	}
	if runs, err := st.CountRotationRunAttention(ctx, tenantA); err != nil || runs.Total != 0 {
		t.Fatalf("rotation counts without ended identities = %+v (%v), want none", runs, err)
	}
}
