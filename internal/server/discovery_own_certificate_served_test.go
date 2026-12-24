// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/store"
)

// A scan that meets a certificate where trstctl installed it reports it as managed, with the
// identity that has it. A copy of the same certificate on another address stays a finding that
// nobody manages, because no renewal reaches it.
func TestServedScanRecognizesTheCertificateThatTrstctlInstalled(t *testing.T) {
	installed := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(installed.Close)
	copied := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(copied.Close)
	info, err := certinfo.Inspect(installed.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	h := newDiscoveryRelayHarness(t, "own-certificates")
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "web team", "web@example.test")
	if err != nil {
		t.Fatal(err)
	}
	const targetID, receiptID = "0e0e0e0e-0000-4000-8000-0000000000a1", "0f0f0f0f-0000-4000-8000-0000000000a1"
	address := installed.Listener.Addr().String()
	config, err := json.Marshal(map[string]string{"verify_address": address})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: "web-1", Type: "nginx", Config: config, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "example.com", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"deployment_target_id":"` + targetID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{OwnerID: &owner.ID, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm, Source: "issued", NotBefore: &info.NotBefore, NotAfter: &info.NotAfter}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: receiptID, TenantID: h.tenant, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "web-1", Fingerprint: info.SHA256Fingerprint, Status: "verified", IdempotencyKey: receiptID,
			CreatedAt: time.Now(), UpdatedAt: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}

	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	var source, run struct {
		ID string `json:"id"`
	}
	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{"name": "own certificates", "kind": "network",
		"config": map[string]any{"targets": []string{address, copied.Listener.Addr().String()}, "allow_loopback": true, "segment": "own-certificates", "relay_agent_id": agentRowID(h.tenant, h.agent)}})
	if status != http.StatusCreated || json.Unmarshal(body, &source) != nil {
		t.Fatalf("create source: %d %s", status, body)
	}
	if status, body = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID}); status != http.StatusCreated || json.Unmarshal(body, &run) != nil {
		t.Fatalf("queue run: %d %s", status, body)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	executeNextDiscoveryRelayJob(t, h)

	rows, err := h.store.ListDiscoveryFindingsPage(ctx, h.tenant, run.ID, store.ZeroUUID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]store.DiscoveryFinding{}
	for _, row := range rows {
		found[row.Ref] = row
	}
	if len(found) != 2 {
		t.Fatalf("the scan found %d places, want 2", len(found))
	}
	own := found[address]
	if own.TriageStatus != "managed" || own.ManagedIdentityID == nil || *own.ManagedIdentityID != identity.ID || own.TriageReason != discovery.InstalledHereReason {
		t.Fatalf("the installed certificate reads %q (identity %v, reason %q), want managed by its identity", own.TriageStatus, own.ManagedIdentityID, own.TriageReason)
	}
	if other := found[copied.Listener.Addr().String()]; other.TriageStatus != "unmanaged" || other.ManagedIdentityID != nil {
		t.Fatalf("the copy reads %q (identity %v), want unmanaged", other.TriageStatus, other.ManagedIdentityID)
	}
}
