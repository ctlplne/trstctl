// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/pem"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestIdentityRevocationPageAdvancesPastRetiredPredecessors(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "revocation page owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "revocation-page.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "fixture issuance"); err != nil {
		t.Fatal(err)
	}
	dispatchOutbox(t, h, 1)
	issued := dispatcherCertificates(t, h)
	if len(issued) != 1 {
		t.Fatalf("platform certificates=%d, want one", len(issued))
	}
	live := issued[0]
	managed, err := h.store.InsertCAAuthority(ctx, store.CAAuthority{
		TenantID: h.tenant, CommonName: "retired page issuer", Kind: "root", Status: "active",
		CertificatePEM: string(h.handler.chainPEM), SignerHandle: "revocation-page-fixture-key", Serial: "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	record := func(name, replaces string, bind bool) store.Certificate {
		t.Helper()
		leaf, err := h.handler.issue(ctx, serverTestCSR(t, identity.Name, nil), time.Hour, crypto.LeafProfile{})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(leaf.DER)
		if err != nil {
			t.Fatal(err)
		}
		candidate := store.Certificate{
			TenantID: h.tenant, OwnerID: &owner.ID, CAID: managed.ID,
			Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer, Serial: info.SerialNumber,
			Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
			CertificateDER: leaf.DER, CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
			Source: "issued", IssuanceIdempotencyKey: "managed-page:" + name,
		}
		var stored store.Certificate
		if replaces == "" {
			stored, err = h.orch.RecordCertificate(ctx, h.tenant, candidate)
		} else {
			stored, err = h.orch.RecordSuccessorCertificate(ctx, h.tenant, candidate, replaces)
		}
		if err != nil {
			t.Fatal(err)
		}
		if bind {
			if _, err := h.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
				IdentityID: &identity.ID, Destination: "connector.deploy", Connector: "apache",
				Target: "page-target", Fingerprint: stored.Fingerprint, Status: "verified",
				IdempotencyKey: "page-delivery:" + name,
			}); err != nil {
				t.Fatal(err)
			}
		}
		return stored
	}
	first := record("first", "", true)
	second := record("second", first.ID, true)
	record("unbound-successor", second.ID, false)
	h.handler.caKeyRetirementState = func(_ context.Context, tenantID, keyID string) (string, bool, error) {
		if tenantID == h.tenant && keyID == managed.ID {
			return "destroyed", true, nil
		}
		return "", false, nil
	}
	if _, err := h.handler.identityRevocationPageWithin(ctx, h.tenant, identity.ID, 1, 2); err == nil || orchestrator.IsDeliveryDeferred(err) {
		t.Fatalf("bounded scan did not consume retry budget: %v", err)
	}
	page, err := h.handler.identityRevocationPage(ctx, h.tenant, identity.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.members) != 1 || page.members[0].certificate.ID != live.ID || page.more {
		t.Fatalf("bounded page failed to reach the live certificate: members=%v more=%v", page.members, page.more)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRevoked, "keyCompromise"); err != nil {
		t.Fatal(err)
	}
	row := pendingOutboxByDestination(t, h, "revocation.publish")
	message := orchestrator.Message{ID: row.ID, TenantID: h.tenant, Destination: row.Destination, Payload: row.Payload, IdempotencyKey: row.IdempotencyKey}
	if err := h.handler.Deliver(ctx, message); err != nil {
		t.Fatal(err)
	}
	confirmed, err := h.store.GetCertificate(ctx, h.tenant, live.ID)
	if err != nil || confirmed.Status != "revoked" || confirmed.RevocationReason != "keyCompromise" {
		t.Fatalf("live certificate not revoked: status=%s reason=%s error=%v", confirmed.Status, confirmed.RevocationReason, err)
	}
	for _, predecessor := range []store.Certificate{first, second} {
		current, err := h.store.GetCertificate(ctx, h.tenant, predecessor.ID)
		if err != nil || current.Status != "superseded" {
			t.Fatalf("retired predecessor status=%s error=%v", current.Status, err)
		}
	}
	issuedRow, found, err := h.store.LookupIssuedCert(ctx, h.tenant, IssuingCAID(), live.Serial)
	if err != nil || !found || !issuedRow.Revoked() {
		t.Fatalf("platform issuer did not record revocation: found=%t error=%v", found, err)
	}
	if page.members[0].origin != (certificateRevocationOrigin{CAID: IssuingCAID()}) {
		t.Fatalf("live certificate authority=%v", page.members[0].origin)
	}
}
