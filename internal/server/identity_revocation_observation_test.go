// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestIdentityRevocationContinuesPastObservedRollbackCertificate(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "rollback revocation owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "rollback-revocation.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "issue"); err != nil {
		t.Fatal(err)
	}
	dispatchOutbox(t, h, 1)
	issued := dispatcherCertificates(t, h)
	if len(issued) != 1 {
		t.Fatalf("issued certificates=%d, want one", len(issued))
	}
	leaf, err := h.handler.issue(ctx, serverTestCSR(t, identity.Name, nil), time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf.DER)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := h.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
		Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
		KeyAlgorithm: info.KeyAlgorithm, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		Source: "host-adopted:nginx", ObservationOnly: true, CertificateDER: leaf.DER,
		CertificatePEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
		IssuanceIdempotencyKey: "host-adopted:rollback-target:" + info.SHA256Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		IdentityID: &identity.ID, Destination: "connector.rollback", Connector: "nginx",
		Target: "rollback-target", Fingerprint: observed.Fingerprint, Status: "rolled_back",
		IdempotencyKey: "rollback-observation:" + observed.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRevoked, "keyCompromise"); err != nil {
		t.Fatal(err)
	}
	row := pendingOutboxByDestination(t, h, "revocation.publish")
	if err := h.handler.Deliver(ctx, orchestrator.Message{
		ID: row.ID, TenantID: h.tenant, Destination: row.Destination,
		Payload: row.Payload, IdempotencyKey: row.IdempotencyKey,
	}); err != nil {
		t.Fatal(err)
	}
	confirmed, err := h.store.GetCertificate(ctx, h.tenant, issued[0].ID)
	if err != nil || confirmed.Status != "revoked" || confirmed.RevocationReason != "keyCompromise" {
		t.Fatalf("issued certificate revocation: status=%s reason=%s error=%v", confirmed.Status, confirmed.RevocationReason, err)
	}
	retained, err := h.store.GetCertificate(ctx, h.tenant, observed.ID)
	if err != nil || retained.Status == "revoked" {
		t.Fatalf("observed certificate status=%s error=%v", retained.Status, err)
	}
}

func TestAdoptedPredecessorKeepsIdentityCertificateBinding(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "predecessor binding owner", "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "first-binding.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "second-binding.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := h.handler.issue(ctx, serverTestCSR(t, first.Name, nil), time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf.DER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
		Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
		KeyAlgorithm: info.KeyAlgorithm, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		Source: "issued", CertificateDER: leaf.DER,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		IdentityID: &first.ID, Destination: "connector.deploy", Connector: "nginx",
		Target: "first-target", Fingerprint: info.SHA256Fingerprint, Status: "verified",
		IdempotencyKey: "first-binding-delivery",
	}); err != nil {
		t.Fatal(err)
	}
	agent := &agentService{orch: h.orch, store: h.store}
	adopted, err := agent.recordAdoptedHostPredecessor(ctx, mtls.PeerCertInfo{TenantID: h.tenant},
		relay.DeployIntent{IdentityID: second.ID, TargetID: "second-target", Connector: "nginx"}, info.SHA256Fingerprint,
		&transport.ReportJobResultRequest{
			AdoptedPredecessorFingerprint: info.SHA256Fingerprint,
			AdoptedPredecessorPEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
		})
	// The delivery stands, and the certificate stays the first identity's: the second may
	// neither restore nor revoke it.
	if err != nil || adopted != "" {
		t.Fatalf("a certificate of another identity was adopted as %q (%v), want none and the delivery recorded", adopted, err)
	}
}

func TestIdentityRevocationReportsUnknownIssuerPerCertificate(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "issuer review owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "issuer-review.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "issue"); err != nil {
		t.Fatal(err)
	}
	dispatchOutbox(t, h, 1)
	issued := dispatcherCertificates(t, h)
	if len(issued) != 1 {
		t.Fatalf("issued certificates=%d, want one", len(issued))
	}
	leaf, err := h.handler.issue(ctx, serverTestCSR(t, identity.Name, nil), time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf.DER)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := h.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
		Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
		KeyAlgorithm: info.KeyAlgorithm, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		Source: "import", ObservationOnly: true, CertificateDER: leaf.DER,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		IdentityID: &identity.ID, Destination: "connector.deploy", Connector: "nginx",
		Target: "imported-target", Fingerprint: imported.Fingerprint, Status: "verified",
		IdempotencyKey: "issuer-review-delivery:" + imported.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRevoked, "keyCompromise"); err != nil {
		t.Fatal(err)
	}
	row := pendingOutboxByDestination(t, h, "revocation.publish")
	err = h.handler.Deliver(ctx, orchestrator.Message{
		ID: row.ID, TenantID: h.tenant, Destination: row.Destination,
		Payload: row.Payload, IdempotencyKey: row.IdempotencyKey,
	})
	if err == nil || !strings.Contains(err.Error(), "no verified supported issuing authority") {
		t.Fatalf("unresolved certificate did not keep the work retryable: %v", err)
	}
	confirmed, err := h.store.GetCertificate(ctx, h.tenant, issued[0].ID)
	if err != nil || confirmed.Status != "revoked" || confirmed.RevocationReason != "keyCompromise" {
		t.Fatalf("issued certificate revocation: status=%s reason=%s error=%v", confirmed.Status, confirmed.RevocationReason, err)
	}
	retained, err := h.store.GetCertificate(ctx, h.tenant, imported.ID)
	if err != nil || retained.Status == "revoked" {
		t.Fatalf("unresolved certificate status=%s error=%v", retained.Status, err)
	}
}
