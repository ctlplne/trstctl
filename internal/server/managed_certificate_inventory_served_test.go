// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// A certificate file found by the host agent is managed only when the signed
// reporting host, the destination's exact certificate path and the certificate
// trstctl delivered or verified there all agree. The tenant's own CA in the same
// file belongs to that deployment too. Copies elsewhere, foreign certificates
// at the managed path and outside CAs stay unmanaged.
func TestServedManagedCertificateFileInventoryClaimsTheDeliveredLeafAndOwnChain(t *testing.T) {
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
	host := enrollKRLAgent(t, h, ln.Addr().String(), "managed-cert-host", []string{mtls.AgentRoleHost})
	other := enrollKRLAgent(t, h, ln.Addr().String(), "other-cert-host", []string{mtls.AgentRoleHost})
	registerInventoryAgent(t, host.client)
	registerInventoryAgent(t, other.client)

	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "Certificate inventory test"})
	if err != nil {
		t.Fatal(err)
	}
	newCA := func(name string) (*crypto.LockedSigner, []byte) {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		der, err := crypto.SelfSignedCACert(key, name, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return key, der
	}
	caKey, caDER := newCA("Own inventory test CA")
	_, outsideDER := newCA("Outside inventory test CA")
	if _, err := h.store.InsertCAAuthority(ctx, store.CAAuthority{
		TenantID: h.tenant, CommonName: "Own inventory test CA", Kind: "root", Status: "active",
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), Serial: "01",
	}); err != nil {
		t.Fatal(err)
	}
	leaf := func(name string) certinfo.Info {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name}, key)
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
		if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{TenantID: h.tenant, Subject: info.Subject, Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, CertificateDER: der, Source: "issuance", KeyOrigin: "host_agent"}); err != nil {
			t.Fatal(err)
		}
		return info
	}
	root := t.TempDir()
	bind := func(targetID, name, certPath string) store.Identity {
		t.Helper()
		configJSON, _ := json.Marshal(map[string]string{
			"executor": "agent", "required_agent_id": agentRowID(h.tenant, host.name), "cert_path": certPath, "key_path": certPath + ".key",
		})
		if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: name + "-target", Type: "nginx", Config: configJSON}); err != nil {
			t.Fatal(err)
		}
		attrs, _ := json.Marshal(map[string]string{"deployment_target_id": targetID})
		identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID, Attributes: attrs})
		if err != nil {
			t.Fatal(err)
		}
		identity.Status = "deployed"
		if err := h.store.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
		return identity
	}

	// A leaf delivered by the connector.
	deliveredPath := filepath.Join(root, "delivered.crt")
	const deliveredTarget = "c7560000-0000-4000-8000-000000000001"
	delivered := bind(deliveredTarget, "delivered.example.test", deliveredPath)
	deliveredLeaf := leaf("delivered.example.test")
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
			ID: "c7560000-0000-4000-8000-000000000002", TenantID: h.tenant, IdentityID: &delivered.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "delivered.example.test-target", BoundTargetID: deliveredTarget,
			Fingerprint: deliveredLeaf.SHA256Fingerprint, Status: "delivered", Attempts: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}
	// A leaf the operator installed by hand and the host agent verified there.
	installedPath := filepath.Join(root, "installed.crt")
	const installedTarget = "c7560000-0000-4000-8000-000000000003"
	installed := bind(installedTarget, "installed.example.test", installedPath)
	installedLeaf := leaf("installed.example.test")
	installedCert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, installedLeaf.SHA256Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	check := store.InstallationCheck{
		TenantID: h.tenant, IdentityID: installed.ID, CheckID: "c7560000-0000-4000-8000-000000000004", CertificateID: installedCert.ID,
		Fingerprint: installedLeaf.SHA256Fingerprint, TargetID: installedTarget, TargetRevision: "1", AgentID: agentRowID(h.tenant, host.name),
		Connector: "nginx", VerifyAddress: "127.0.0.1:443", ServerName: "installed.example.test", RenewalKey: store.InstallationRenewalKeyHostGenerated,
		RequestedBy: "test", ReviewSHA256: "review", RequestSHA256: "request", RequestedAt: observed, EventSequence: 1,
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := h.store.ApplyInstallationRequestTx(ctx, tx, check); err != nil {
			return err
		}
		check.Status, check.ObservedAt, check.EvidenceDigest, check.EventSequence = store.InstallationCheckVerified, &observed, "evidence", 2
		return h.store.ApplyInstallationAnswerTx(ctx, tx, check)
	}); err != nil {
		t.Fatal(err)
	}
	caInfo, err := certinfo.Inspect(caDER)
	if err != nil {
		t.Fatal(err)
	}
	outsideInfo, err := certinfo.Inspect(outsideDER)
	if err != nil {
		t.Fatal(err)
	}

	type sighting struct{ path, fingerprint string }
	report := func(client *transport.AgentClient, sightings ...sighting) map[sighting]store.DiscoveryFinding {
		t.Helper()
		req := &transport.InventoryRequest{SourceKind: "filesystem"}
		for _, s := range sightings {
			req.Findings = append(req.Findings, transport.InventoryFinding{
				Kind: "x509_certificate", Ref: s.path, Provenance: "filesystem:" + s.path, Fingerprint: s.fingerprint, RiskScore: 10,
			})
		}
		resp, err := client.ReportInventory(ctx, req)
		if err != nil || int(resp.Recorded) != len(sightings) {
			t.Fatalf("inventory report = %+v, %v", resp, err)
		}
		rows, err := h.store.ListDiscoveryFindingsPage(ctx, h.tenant, resp.RunID, store.ZeroUUID, 20)
		if err != nil {
			t.Fatal(err)
		}
		out := map[sighting]store.DiscoveryFinding{}
		for _, row := range rows {
			out[sighting{row.Ref, row.Fingerprint}] = row
		}
		return out
	}
	managedBy := func(row store.DiscoveryFinding, identityID string) bool {
		return row.TriageStatus == "managed" && row.ManagedIdentityID != nil && *row.ManagedIdentityID == identityID
	}

	foreign := leaf("foreign.example.test")
	deliveredFile := sighting{deliveredPath, deliveredLeaf.SHA256Fingerprint}
	ownChain := sighting{deliveredPath, caInfo.SHA256Fingerprint}
	outsideChain := sighting{deliveredPath, outsideInfo.SHA256Fingerprint}
	installedFile := sighting{installedPath, installedLeaf.SHA256Fingerprint}
	copied := sighting{filepath.Join(root, "copy.crt"), deliveredLeaf.SHA256Fingerprint}
	foreignAtManaged := sighting{installedPath, foreign.SHA256Fingerprint}
	got := report(host.client, deliveredFile, ownChain, outsideChain, installedFile, copied, foreignAtManaged)
	if !managedBy(got[deliveredFile], delivered.ID) || !managedBy(got[ownChain], delivered.ID) || !managedBy(got[installedFile], installed.ID) {
		t.Fatalf("delivered leaf, own chain CA and verified installation = %+v / %+v / %+v; want each managed by its identity",
			got[deliveredFile], got[ownChain], got[installedFile])
	}
	for name, s := range map[string]sighting{"outside CA in the managed file": outsideChain, "copy at another path": copied, "foreign certificate at the managed path": foreignAtManaged} {
		if got[s].TriageStatus != "unmanaged" || got[s].ManagedIdentityID != nil {
			t.Fatalf("%s was claimed: %+v", name, got[s])
		}
	}
	if again := report(host.client, deliveredFile); again[deliveredFile].ID != got[deliveredFile].ID || !managedBy(again[deliveredFile], delivered.ID) || again[deliveredFile].SeenCount != 2 {
		t.Fatalf("repeat sighting = %+v; want the same managed finding seen twice", again[deliveredFile])
	}
	if elsewhere := report(other.client, deliveredFile); elsewhere[deliveredFile].TriageStatus != "unmanaged" {
		t.Fatalf("the same file on another host was claimed: %+v", elsewhere[deliveredFile])
	}
}
