// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/lifecycle"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// A five-day certificate inside a seven-day alert window warns at once when a
// person has to renew it. When a healthy deployed identity serves it and the
// scheduler renews it, the warning waits until renewal is overdue. A failed
// renewal or an operator's rollback hold means a person acts, so those warn.
func TestExpiryWarningForAnAutomaticallyRenewedShortCertificateWaitsForAnOverdueRenewal(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	m, svc, log := newLifecycleManagerWithLog(t, s, lifecycle.Config{RenewBefore: time.Hour, AlertBefore: 7 * 24 * time.Hour, TTL: 90 * 24 * time.Hour})
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: "team", Name: "Payments", Email: "payments@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const targetID = "a7e00000-0000-4000-8000-000000000001"
	if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "payments-nginx", Type: "nginx", Config: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	serve := func(n int, name, status string, attributes json.RawMessage) store.Certificate {
		t.Helper()
		cert := seedInventoryCertEventSourced(t, s, svc, log, tenantA, name, 5*24*time.Hour)
		identityID := "a7e00000-0000-4000-8000-00000000001" + string(rune('0'+n))
		receiptID := "a7e00000-0000-4000-8000-00000000002" + string(rune('0'+n))
		now := time.Now().UTC()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyIdentityCreatedTx(ctx, tx, store.Identity{ID: identityID, TenantID: tenantA, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID, Status: status, Attributes: attributes, CreatedAt: now}); err != nil {
				return err
			}
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: receiptID, TenantID: tenantA, IdentityID: &identityID, Destination: "connector.deploy", Connector: "nginx",
				Target: "payments-nginx", BoundTargetID: targetID, Fingerprint: cert.Fingerprint, Status: "verified", Attempts: 1,
				CreatedAt: now, UpdatedAt: now,
			})
		}); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	automatic := serve(1, "automatic.example.test", "deployed", nil)
	failed := serve(2, "failed.example.test", "renewal_failed", nil)
	held := serve(3, "held.example.test", "deployed", json.RawMessage(`{"deployment_target_id":"`+targetID+`","renewal_paused":{"`+targetID+`":{"reason":"operator rollback"}}}`))
	manual := seedInventoryCertEventSourced(t, s, svc, log, tenantA, "manual.example.test", 5*24*time.Hour)

	n, err := m.AlertExpiring(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("alerted %d certificates, want 3 (failed renewal, held renewal, manual)", n)
	}
	for name, id := range map[string]string{"failed renewal": failed.ID, "held renewal": held.ID, "manual": manual.ID} {
		got, err := s.GetCertificate(ctx, tenantA, id)
		if err != nil || got.AlertedAt == nil {
			t.Errorf("%s certificate was not warned: %v", name, err)
		}
	}
	got, err := s.GetCertificate(ctx, tenantA, automatic.ID)
	if err != nil || got.AlertedAt != nil {
		t.Fatalf("an automatically renewed five-day certificate warned at issuance: %v", err)
	}
	if c := countOutbox(t, s, tenantA, notify.DestinationExpiry); c != 3 {
		t.Fatalf("%s outbox entries = %d, want 3", notify.DestinationExpiry, c)
	}
}
