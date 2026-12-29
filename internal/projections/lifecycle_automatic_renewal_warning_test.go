// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/lifecycle"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A five-day certificate inside a seven-day alert window warns at once when a
// person has to renew it. When the scheduler renews it for a deployed identity,
// matched by owner and name as host renewals record it or by a verified
// deployment, the warning waits until renewal is overdue. A failed renewal or
// an operator's rollback hold means a person acts, so those warn.
func TestExpiryWarningForAnAutomaticallyRenewedShortCertificateWaitsForAnOverdueRenewal(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	// Both windows cover the five-day lifetime, so the scheduler renews in the
	// last third and an at-issuance warning would be noise.
	m, svc, log := newLifecycleManagerWithLog(t, s, lifecycle.Config{RenewBefore: 30 * 24 * time.Hour, AlertBefore: 7 * 24 * time.Hour, TTL: 90 * 24 * time.Hour})
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: "team", Name: "Payments", Email: "payments@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const targetID = "a7e00000-0000-4000-8000-000000000001"
	if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "payments-nginx", Type: "nginx", Config: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	issue := func(name string) store.Certificate {
		t.Helper()
		key := "issue:" + name
		issued, err := svc.Issue(ctx, ca.IssueRequest{TenantID: tenantA, CSR: lifecycleCSR(t, name), DNSNames: []string{name}, TTL: 5 * 24 * time.Hour}, key)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		nb, na := info.NotBefore, info.NotAfter
		c, err := orch.RecordCertificate(ctx, tenantA, store.Certificate{
			OwnerID: &owner.ID, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
			Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			NotBefore: &nb, NotAfter: &na, Source: "issued", IssuanceIdempotencyKey: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	serve := func(n int, name, identityName, status string, attributes json.RawMessage, receipt bool) store.Certificate {
		t.Helper()
		cert := issue(name)
		identityID := fmt.Sprintf("a7e00000-0000-4000-8000-0000000001%02d", n)
		receiptID := fmt.Sprintf("a7e00000-0000-4000-8000-0000000002%02d", n)
		now := time.Now().UTC()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyIdentityCreatedTx(ctx, tx, store.Identity{ID: identityID, TenantID: tenantA, Kind: store.KindX509Certificate, Name: identityName, OwnerID: owner.ID, Status: status, Attributes: attributes, CreatedAt: now}); err != nil {
				return err
			}
			if !receipt {
				return nil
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
	hostRenewed := serve(1, "host.example.test", "host.example.test", "deployed", nil, false)
	deployed := serve(2, "deployed.example.test", "deployed-listener", "deployed", nil, true)
	failed := serve(3, "failed.example.test", "failed.example.test", "renewal_failed", nil, false)
	held := serve(4, "held.example.test", "held.example.test", "deployed", json.RawMessage(`{"deployment_target_id":"`+targetID+`","renewal_paused":{"`+targetID+`":{"reason":"operator rollback"}}}`), false)
	manual := issue("manual.example.test")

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
	for name, id := range map[string]string{"host renewal": hostRenewed.ID, "verified deployment": deployed.ID} {
		got, err := s.GetCertificate(ctx, tenantA, id)
		if err != nil || got.AlertedAt != nil {
			t.Errorf("an automatically renewed five-day certificate (%s) warned at issuance: %v", name, err)
		}
	}
	if c := countOutbox(t, s, tenantA, notify.DestinationExpiry); c != 3 {
		t.Fatalf("%s outbox entries = %d, want 3", notify.DestinationExpiry, c)
	}
}

// A device that renews its own certificate is warned about only when it has not asked for a
// new one; the warning says so. An attested workload is never warned about, and a certificate
// that nobody renews keeps its warning.
func TestExpiryWarningForAClientThatStoppedRenewingSaysSo(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	m, svc, log := newLifecycleManagerWithLog(t, s, lifecycle.Config{RenewBefore: 30 * 24 * time.Hour, AlertBefore: 14 * 24 * time.Hour, TTL: 90 * 24 * time.Hour})
	orch := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	issue := func(name, source, key string) store.Certificate {
		t.Helper()
		issued, err := svc.Issue(ctx, ca.IssueRequest{TenantID: tenantA, CSR: lifecycleCSR(t, name), DNSNames: []string{name}, TTL: 72 * time.Hour}, "issue:"+name)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		nb, na := info.NotBefore, info.NotAfter
		c, err := orch.RecordCertificate(ctx, tenantA, store.Certificate{
			Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
			Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			NotBefore: &nb, NotAfter: &na, Source: source, IssuanceIdempotencyKey: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	device := issue("pump.example.test", "protocol:est", "protocol-issue:est:pump")
	workload := issue("pod.example.test", "attested:spiffe", "attested-issue:pod")
	manual := issue("manual.example.test", "issued", "manual-key")

	// Just issued: only the certificate that nobody renews is inside its alert window.
	issuedAt := time.Now().UTC()
	if n, err := m.AlertExpiringAt(ctx, tenantA, issuedAt); err != nil || n != 1 {
		t.Fatalf("alerted %d certificates at issuance, %v; want only the manual one", n, err)
	}
	// In the last quarter of its lifetime the device has not asked again.
	late := device.NotAfter.Add(-10 * time.Hour)
	if n, err := m.AlertExpiringAt(ctx, tenantA, late); err != nil || n != 1 {
		t.Fatalf("alerted %d certificates when the device was late, %v; want the device", n, err)
	}
	for name, want := range map[string]bool{"device": true, "workload": false, "manual": true} {
		id := map[string]string{"device": device.ID, "workload": workload.ID, "manual": manual.ID}[name]
		got, err := s.GetCertificate(ctx, tenantA, id)
		if err != nil || (got.AlertedAt != nil) != want {
			t.Errorf("%s certificate warned = %v, %v; want %v", name, got.AlertedAt != nil, err, want)
		}
	}
	pending, err := orchestrator.NewOutbox(s).Pending(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range pending {
		var alert notify.Alert
		if e.Destination == notify.DestinationExpiry && json.Unmarshal(e.Payload, &alert) == nil && alert.CertificateID == device.ID {
			found = true
			for _, part := range []string{"has not asked for a new certificate", "pump.example.test", "EST enrollment"} {
				if !strings.Contains(alert.Detail, part) {
					t.Errorf("the warning says %q; want it to contain %q", alert.Detail, part)
				}
			}
		}
	}
	if !found {
		t.Error("no warning names the device")
	}
}
