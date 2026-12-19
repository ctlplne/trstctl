// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestHostCertificateObservationJoinsExpiryInventory(t *testing.T) {
	ctx := t.Context()
	s, log, projector := recordingSpine(t)
	o := orchestrator.NewOrchestrator(log, s, nil)
	const host = "host-with-certs"
	const agent = "47474747-4444-4444-8444-444444444471"
	beat, err := json.Marshal(projections.AgentHeartbeat{ID: agent, Agent: host, Version: "test", Status: "active", Roles: []string{"host"}})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := log.Append(ctx, events.Event{TenantID: tenantA, Type: projections.EventAgentHeartbeat, Data: beat})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, registered); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	before, after := now.Add(-time.Hour), now.Add(48*time.Hour)
	finding := func(fp string, ref string) store.DiscoveryFinding {
		meta, err := json.Marshal(map[string]string{
			"subject": "CN=orders.example.test", "issuer": "CN=local issuer", "serial": "7fa1",
			"not_before": before.Format(time.RFC3339), "not_after": after.Format(time.RFC3339),
			"key_algorithm": "ECDSA", "source": "issued", "enrollment_protocol": "agent",
			"owner_id": "43434343-3333-4333-8333-333333333333", "key_origin": "host_agent",
		})
		if err != nil {
			t.Fatal(err)
		}
		return store.DiscoveryFinding{Kind: "x509_certificate", Ref: ref, Fingerprint: fp, Metadata: meta}
	}
	report := func(ctx context.Context, source string, rows ...store.DiscoveryFinding) {
		t.Helper()
		_, n, rejected, err := o.RecordAgentInventory(ctx, tenantA, host, agent, source, rows)
		if err != nil || n != len(rows) || rejected != 0 {
			t.Fatalf("source %s recorded=%d rejected=%d err=%v", source, n, rejected, err)
		}
	}
	leaf := finding(strings.Repeat("b", 64), "/private/location/orders.pem")
	copyOfLeaf := leaf
	copyOfLeaf.Ref = "/other/service.pem"
	report(ctx, "filesystem", leaf, copyOfLeaf)
	c, err := s.GetCertificateByFingerprint(ctx, tenantA, leaf.Fingerprint)
	if err != nil {
		t.Fatalf("host certificate missing from inventory: %v", err)
	}
	if c.Source != "discovery:agent:filesystem" || c.OwnerID != nil || c.KeyOrigin != "" || c.EnrollmentProtocol != "" || c.IssuanceEventID != "" || c.IssuanceIdempotencyKey != "" || c.DeploymentLocation != "" || len(c.CertificateDER) != 0 || len(c.CertificatePEM) != 0 {
		t.Fatal("observation acquired ownership, location, issuance, public bytes or key custody")
	}
	if c.Subject != "CN=orders.example.test" || c.Serial != "7fa1" || c.KeyAlgorithm != "ECDSA" || c.Issuer != "CN=local issuer" || c.NotBefore == nil || !c.NotBefore.Equal(before) || c.NotAfter == nil || !c.NotAfter.Equal(after) {
		t.Fatal("public certificate metadata mismatch")
	}
	if _, err = s.GetCertificateByFingerprint(ctx, tenantB, leaf.Fingerprint); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("foreign lookup: %v", err)
	}
	rows, err := s.ListAlertableCertificates(ctx, tenantA, now, now.Add(7*24*time.Hour))
	if err != nil || len(rows) != 1 || rows[0].ID != c.ID {
		t.Fatalf("wanted one alert candidate, got %d, err %v", len(rows), err)
	}
	owner, err := o.CreateOwner(ctx, tenantA, "user", "owner", "owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = o.AssignOwnership(ctx, tenantA, owner.ID, []string{"certificate/" + c.ID}, "owner accepted", "qa-operator"); err != nil {
		t.Fatal(err)
	}
	if err = o.RevokeCertificate(ctx, tenantA, c.Fingerprint, c.Serial, "keyCompromise", now); err != nil {
		t.Fatal(err)
	}
	changed := leaf
	changed.Metadata = json.RawMessage(strings.ReplaceAll(string(leaf.Metadata), "orders.example.test", "other.example.test"))
	report(ctx, "filesystem", changed)
	again, err := s.GetCertificateByFingerprint(ctx, tenantA, c.Fingerprint)
	if err != nil || again.ID != c.ID || again.Subject != c.Subject || again.OwnerID == nil || *again.OwnerID != owner.ID || again.Status != "revoked" {
		t.Fatalf("new observation changed the existing certificate: %v", err)
	}
	if err := projector.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	restored, err := s.GetCertificateByFingerprint(ctx, tenantA, c.Fingerprint)
	if err != nil || restored.ID != c.ID || restored.Subject != c.Subject || restored.OwnerID == nil || *restored.OwnerID != owner.ID || restored.Status != "revoked" {
		t.Fatalf("ordered replay lost ownership or revocation: %v", err)
	}
	alerts, err := s.ListAlertableCertificates(ctx, tenantA, now, now.Add(7*24*time.Hour))
	if err != nil || len(alerts) != 0 {
		t.Fatalf("revoked certificate still eligible for alerts: %d, err %v", len(alerts), err)
	}
}
