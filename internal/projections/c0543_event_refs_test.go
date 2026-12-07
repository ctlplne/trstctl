// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: a tenant reads its own events verbatim, so the outbox field of
// a new event must not be the deployment-wide row ID. Each payload family that
// carries one writes the tenant's keyed reference instead, in the same JSON
// field, and a reader resolves either shape to the same row.
func TestC0543OutboxFieldOfEveryFamilyIsATenantReference(t *testing.T) {
	const near, far = int64(100), int64(4101) // another tenant queued 4000 rows between
	families := map[string]func(tenant string, row int64) any{
		"connector.delivery.recorded": func(tn string, r int64) any {
			return projections.ConnectorDeliveryRecorded{ID: "d", OutboxRef: projections.EventOutboxRefPtr(tn, r)}
		},
		"lifecycle.rotation.recorded": func(tn string, r int64) any {
			return projections.LifecycleRotationRecorded{ID: "r", OutboxRef: projections.EventOutboxRefPtr(tn, r)}
		},
		"notification.delivery.recorded": func(tn string, r int64) any {
			return projections.NotificationDeliveryRecorded{ID: "n", OutboxRef: projections.EventOutboxRefPtr(tn, r)}
		},
		"notification.read": func(tn string, r int64) any {
			return projections.NotificationRead{OutboxRef: projections.EventOutboxRef(tn, r)}
		},
		"remediation.playbook_run.recorded": func(tn string, r int64) any {
			return projections.RemediationPlaybookRunRecorded{ID: "p", OutboxRef: projections.EventOutboxRefPtr(tn, r)}
		},
		"pqc.pilot.wave_dispatched": func(tn string, r int64) any {
			return projections.PQCPilotWaveDispatched{PilotID: "p", OutboxRef: projections.EventOutboxRef(tn, r)}
		},
		"identity.key_compromise_ca_effect_completed": func(tn string, r int64) any {
			return projections.KeyCompromiseCAEffectCompleted{OutboxRef: projections.EventOutboxRef(tn, r)}
		},
		"identity.key_compromise_effect_retried": func(tn string, r int64) any {
			return projections.KeyCompromiseEffectRetried{OutboxRef: projections.EventOutboxRef(tn, r)}
		},
		"outbox.reconciliation_conflict.recorded": func(tn string, r int64) any {
			return projections.OutboxReconciliationConflictRecorded{ExistingOutboxRef: projections.EventOutboxRef(tn, r)}
		},
		"secret.sync.receiver_settled": func(tn string, r int64) any {
			return projections.SecretSyncReceiverSettled{ID: "s", OutboxRef: projections.EventOutboxRef(tn, r)}
		},
	}
	field := func(t *testing.T, payload any, name string) int64 {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var generic map[string]json.RawMessage
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatal(err)
		}
		var v int64
		if err := json.Unmarshal(generic[name], &v); err != nil {
			t.Fatalf("%s: %v in %s", name, err, raw)
		}
		return v
	}
	for name, build := range families {
		name, build := name, build
		t.Run(name, func(t *testing.T) {
			jsonName := "outbox_id"
			if name == "outbox.reconciliation_conflict.recorded" {
				jsonName = "existing_outbox_id"
			}
			a1, a2 := field(t, build(tenantA, near), jsonName), field(t, build(tenantA, far), jsonName)
			if a1 < tenantview.RefBase || a1 >= 1<<53 || a2 < tenantview.RefBase || a2 >= 1<<53 {
				t.Fatalf("event carries %d, %d: not references", a1, a2)
			}
			if d := a2 - a1; d == far-near || d == near-far {
				t.Fatalf("distance between rows is visible: %d", d)
			}
			if b := field(t, build(tenantB, near), jsonName); b == a1 {
				t.Fatalf("another tenant sees the same value %d", b)
			}
			// Another tenant's activity cannot change this tenant's bytes: the
			// same row gives the same value however often it is encoded.
			if again := field(t, build(tenantA, near), jsonName); again != a1 {
				t.Fatalf("same row encoded as %d then %d", a1, again)
			}
			for want, got := range map[int64]int64{near: a1, far: a2} {
				if row, ok := projections.OutboxRowID(tenantA, got); !ok || row != want {
					t.Fatalf("reference %d resolves to %d (%v), want %d", got, row, ok, want)
				}
				// An event written before the change holds the raw row ID.
				if row, ok := projections.OutboxRowID(tenantA, want); !ok || row != want {
					t.Fatalf("raw ID %d resolves to %d (%v)", want, row, ok)
				}
			}
		})
	}
	for _, bad := range []int64{0, -1, 1 << 53, 1<<62 + 5} {
		if row, ok := projections.OutboxRowID(tenantA, bad); ok {
			t.Fatalf("value %d resolved to row %d", bad, row)
		}
	}
	if projections.EventOutboxRef(tenantA, 0) != 0 || projections.EventOutboxRefOf(tenantA, nil) != nil {
		t.Fatal("unset row did not stay unset")
	}
}

// A connector receipt written in the new shape and one retained in the old
// shape for the same outbox row converge to one receipt on that row; a value
// that names no row of this tenant is refused instead of reaching SQL.
func TestC0543ConnectorReceiptReplaysBothShapesOnOneRow(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	proj := projections.New(s)
	const row = int64(42)
	rawRow, ref := row, projections.EventOutboxRef(tenantA, row)
	for _, candidate := range []projections.ConnectorDeliveryRecorded{
		{ID: "10000000-0000-4000-8000-0000000c0541", OutboxRef: &rawRow, Destination: "connector.deploy", Connector: "nginx", Target: "edge", Status: "failed", Attempts: 1},
		{ID: "10000000-0000-4000-8000-0000000c0542", OutboxRef: &ref, Destination: "connector.deploy", Connector: "nginx", Target: "edge", Status: "delivered", Attempts: 2},
	} {
		ev := projectorEvent(t, projections.EventConnectorDeliveryRecorded, candidate)
		if candidate.OutboxRef == &ref {
			ev.SchemaVersion = projections.ConnectorDeliveryRefSchemaVersion
		}
		if err := proj.Apply(ctx, ev); err != nil {
			t.Fatalf("apply %s: %v", candidate.Status, err)
		}
	}
	receipts, err := s.ListConnectorDeliveryReceiptsPage(ctx, tenantA, "", store.ZeroUUID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 1 || receipts[0].Status != "delivered" || receipts[0].OutboxID == nil || *receipts[0].OutboxID != row {
		t.Fatalf("receipts = %+v, want one delivered receipt on row %d", receipts, row)
	}
	for _, bad := range []int64{0, 1 << 53} {
		bad := bad
		err := proj.Apply(ctx, projectorEvent(t, projections.EventConnectorDeliveryRecorded, projections.ConnectorDeliveryRecorded{
			ID: "10000000-0000-4000-8000-0000000c0543", OutboxRef: &bad, Destination: "connector.deploy", Connector: "nginx", Target: "edge", Status: "delivered", Attempts: 3,
		}))
		if err == nil {
			t.Fatalf("outbox value %d was projected", bad)
		}
	}
}
