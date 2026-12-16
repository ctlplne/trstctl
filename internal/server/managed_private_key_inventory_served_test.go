// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// A discovered key is managed only when the signed reporting host, exact key
// path, delivered certificate and public key all agree. Reconnects must keep
// that decision; a different key at the same path remains an urgent finding.
func TestServedManagedHostKeyInventoryReconcilesExactDelivery(t *testing.T) {
	ctx := context.Background()
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	host := enrollKRLAgent(t, h, ln.Addr().String(), "managed-key-host", []string{mtls.AgentRoleHost})
	other := enrollKRLAgent(t, h, ln.Addr().String(), "other-key-host", []string{mtls.AgentRoleHost})
	registerInventoryAgent(t, host.client)
	registerInventoryAgent(t, other.client)

	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "Key inventory test"})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "site.key")
	const targetID = "c7550000-0000-4000-8000-000000000001"
	configJSON, _ := json.Marshal(map[string]string{
		"executor": "agent", "required_agent_id": agentRowID(h.tenant, host.name), "key_path": path,
	})
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: "managed-key-target", Type: "nginx", Config: configJSON}); err != nil {
		t.Fatal(err)
	}
	attrs, _ := json.Marshal(map[string]string{"deployment_target_id": targetID})
	identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "managed.example.test", OwnerID: owner.ID, Attributes: attrs})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Key inventory test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "managed.example.test"}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csr, time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := key.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, keyPEM, 0o600); err != nil {
		secret.Wipe(keyPEM)
		t.Fatal(err)
	}
	secret.Wipe(keyPEM)
	scan, err := agentdiscovery.NewPrivateKeySource(root).Discover(ctx)
	if err != nil || len(scan) != 1 || scan[0].Fingerprint != info.SPKISHA256 || !scan[0].Restricted {
		t.Fatalf("managed key scan = %+v, %v; want the delivered certificate's public key at the restricted path", scan, err)
	}
	if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{TenantID: h.tenant, Subject: info.Subject, Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, CertificateDER: der, Source: "issuance", KeyOrigin: "host_agent"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
			ID: "c7550000-0000-4000-8000-000000000002", TenantID: h.tenant, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "managed-key-target", BoundTargetID: targetID,
			Fingerprint: info.SHA256Fingerprint, Status: "delivered", Attempts: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}

	report := func(client *transport.AgentClient, fingerprint, ref string) store.DiscoveryFinding {
		t.Helper()
		resp, err := client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "private-key", Findings: []transport.InventoryFinding{{
			Kind: "private_key", Ref: ref, Provenance: "private-key:" + ref, Fingerprint: fingerprint, RiskScore: 85,
			Metadata: map[string]string{"material_class": "private-key", "fingerprint_basis": "public-spki-sha256", "key_bytes_present": "false", "file_mode_restricted": "true"},
		}}})
		if err != nil || resp.Recorded != 1 {
			t.Fatalf("inventory report = %+v, %v", resp, err)
		}
		findings, err := h.store.ListDiscoveryFindingsPage(ctx, h.tenant, resp.RunID, store.ZeroUUID, 10)
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings = %+v, %v", findings, err)
		}
		return findings[0]
	}
	first := report(host.client, info.SPKISHA256, path)
	second := report(host.client, info.SPKISHA256, path)
	if first.ID != second.ID || second.TriageStatus != "managed" || second.ManagedIdentityID == nil || *second.ManagedIdentityID != identity.ID || second.RiskScore >= 80 || second.SeenCount != 2 {
		t.Fatalf("same host/key reconnect = first %+v, second %+v; want one managed finding with two sightings", first, second)
	}
	riskAlerts := func(findingID string) int {
		t.Helper()
		var count int
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2`,
				h.tenant, "urgent-risk:"+findingID).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if count := riskAlerts(first.ID); count != 0 {
		t.Fatalf("managed key reconnect queued %d urgent alerts", count)
	}
	if err := h.srv.orch.SupersedeCertificate(ctx, h.tenant, info.SHA256Fingerprint, info.SerialNumber, "replacement", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
			ID: "c7550000-0000-4000-8000-000000000003", TenantID: h.tenant, IdentityID: &identity.ID,
			Destination: "connector.rollback", Connector: "nginx", Target: "managed-key-target", BoundTargetID: targetID,
			Fingerprint: info.SHA256Fingerprint, Status: "rolled_back", Attempts: 1, UpdatedAt: time.Now().UTC(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	restored := report(host.client, info.SPKISHA256, path)
	if restored.ID != first.ID || restored.TriageStatus != "managed" || restored.RiskScore >= 80 || riskAlerts(first.ID) != 0 {
		t.Fatalf("restored key after recorded rollback was flagged as foreign: %+v", restored)
	}
	// The agent scanner's file-mode behavior has its own tests. A report that
	// says the mode is unsafe must retain its high risk even for this key.
	unsafe, err := host.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "private-key", Findings: []transport.InventoryFinding{{
		Kind: "private_key", Ref: path, Provenance: "private-key:" + path, Fingerprint: info.SPKISHA256, RiskScore: 85,
		Metadata: map[string]string{"material_class": "private-key", "fingerprint_basis": "public-spki-sha256", "key_bytes_present": "false", "file_mode_restricted": "false"},
	}}})
	if err != nil || unsafe.Recorded != 1 {
		t.Fatalf("unsafe key inventory = %+v, %v", unsafe, err)
	}
	unsafeRows, err := h.store.ListDiscoveryFindingsPage(ctx, h.tenant, unsafe.RunID, store.ZeroUUID, 10)
	if err != nil || len(unsafeRows) != 1 || unsafeRows[0].ID != first.ID || unsafeRows[0].RiskScore != 85 || unsafeRows[0].TriageStatus != "managed" {
		t.Fatalf("managed key with unsafe permissions must keep its high risk: %+v, %v", unsafeRows, err)
	}
	wrongHost := report(other.client, info.SPKISHA256, path)
	if wrongHost.TriageStatus != "unmanaged" || wrongHost.RiskScore != 85 {
		t.Fatalf("matching public key on another host was hidden: %+v", wrongHost)
	}
	wrongPath := report(host.client, info.SPKISHA256, filepath.Join(root, "unassigned.key"))
	if wrongPath.TriageStatus != "unmanaged" || wrongPath.RiskScore != 85 {
		t.Fatalf("key at unassigned path was hidden: %+v", wrongPath)
	}
	foreignKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(foreignKey.Destroy)
	foreignPEM, err := foreignKey.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, foreignPEM, 0o600); err != nil {
		secret.Wipe(foreignPEM)
		t.Fatal(err)
	}
	secret.Wipe(foreignPEM)
	foreignScan, err := agentdiscovery.NewPrivateKeySource(root).Discover(ctx)
	if err != nil || len(foreignScan) != 1 || foreignScan[0].Fingerprint == info.SPKISHA256 {
		t.Fatalf("replacement key scan = %+v, %v; want a different public key at the same path", foreignScan, err)
	}
	foreign := report(host.client, foreignScan[0].Fingerprint, path)
	if foreign.TriageStatus != "unmanaged" || foreign.RiskScore != 85 {
		t.Fatalf("foreign key at managed path was hidden: %+v", foreign)
	}
	if count := riskAlerts(foreign.ID); count != 1 {
		t.Fatalf("foreign key queued %d urgent alerts, want one", count)
	}
}
