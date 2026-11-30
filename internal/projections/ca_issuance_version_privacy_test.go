// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestCAIssuancePublicEvidenceRequiresVersionedPrivacyPayload(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	for _, tc := range []struct {
		name, kind, payload string
	}{
		{"responder", EventCAIssuedCertificate, `{"ca_id":"issuer","serial":"12","issued_at":"2026-09-27T00:00:00Z","source":"pkisecret","certificate_der":"AQID","fingerprint":"public-fingerprint"}`},
		{"hierarchy", EventCAEndEntityIssued, `{"ca_id":"issuer","serial":"12","subject":"CN=leaf","certificate_der":"AQID","fingerprint":"public-fingerprint"}`},
		{"exact-migration", EventCAEndEntityIssued, `{"ca_id":"issuer","serial":"12","subject":"CN=leaf","certificate_der":"AQID","fingerprint":"public-fingerprint","migration_exact_authority":true}`},
		{"rotation-route", EventCAEndEntityIssued, `{"ca_id":"successor","serial":"12","subject":"CN=leaf","certificate_der":"AQID","fingerprint":"public-fingerprint","requested_ca_id":"issuer","rotation_routed":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := events.Event{ID: "public-proof-v1-" + tc.name, TenantID: "11111111-1111-4111-8111-111111111111", Type: tc.kind, SchemaVersion: 1, Data: []byte(tc.payload)}
			if _, err := log.Append(t.Context(), event); err == nil {
				t.Error("new public-certificate fields silently widened the historical v1 contract")
			}
			event.ID, event.SchemaVersion = "public-proof-v2-"+tc.name, 2
			if _, err := log.Append(t.Context(), event); err != nil {
				t.Errorf("declared v2 public-certificate payload rejected: %v", err)
			}
			event.ID, event.Data = "undeclared-proof-v2-"+tc.name, []byte(tc.payload[:len(tc.payload)-1]+`,"private_key":"undeclared"}`)
			if _, err := log.Append(t.Context(), event); err == nil {
				t.Error("v2 accepted an undeclared field")
			}
			event.ID, event.Data = "missing-proof-v2-"+tc.name, []byte(`{"ca_id":"issuer","serial":"12"}`)
			if _, err := log.Append(t.Context(), event); err == nil {
				t.Error("v2 accepted a serial without public certificate evidence")
			}
		})
	}
}

func TestManagedCAInventoryEventHasClosedPublicEvidenceSchema(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	before, after := time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour)
	payload, err := json.Marshal(CAEndEntityInventoried{
		ID: "c58ae608-c544-426a-8a7a-8ec42c895a63", CAID: "b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2",
		Subject: "CN=managed.example.test", SANs: []string{"managed.example.test"},
		Issuer: "CN=managed CA", Serial: "12", Fingerprint: "public-fingerprint",
		KeyAlgorithm: "ECDSA", NotBefore: &before, NotAfter: &after,
		CertificateDER: []byte{1, 2, 3}, CertificatePEM: []byte("public certificate"),
		KeyOrigin: "requester",
	})
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{ID: "inventory-v3", TenantID: "11111111-1111-4111-8111-111111111111",
		Type: EventCAEndEntityIssued, SchemaVersion: CAEndEntityInventorySchemaVersion, Data: payload}
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Fatalf("closed managed CA inventory evidence rejected: %v", err)
	}
	var expanded map[string]any
	if err := json.Unmarshal(payload, &expanded); err != nil {
		t.Fatal(err)
	}
	expanded["private_key"] = "must never enter the log"
	event.ID = "inventory-v3-undeclared"
	event.Data, err = json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Fatal("managed CA inventory event accepted an undeclared private key field")
	}
}

func TestApprovedManagedCAInventoryEventHasClosedApprovalEvidence(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	before, after := time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour)
	leaf := CAEndEntityInventoried{
		ID: "c58ae608-c544-426a-8a7a-8ec42c895a63", CAID: "b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2",
		Subject: "CN=managed.example.test", SANs: []string{"managed.example.test"},
		Issuer: "CN=managed CA", Serial: "12", Fingerprint: "public-fingerprint",
		KeyAlgorithm: "ECDSA", NotBefore: &before, NotAfter: &after,
		CertificateDER: []byte{1, 2, 3}, CertificatePEM: []byte("public certificate"),
		KeyOrigin: "requester", CSRSHA256: "csr-digest", RequestedTTLSeconds: 3600,
		ProfileName: "server", Approval: &store.OperationApprovalUse{
			RequestID: "approval-id", IntentDigest: "intent-digest", Requester: "issuer",
			ResourceKind: "ca_authority", ResourceID: "b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2",
			Action: "issue", FromState: "active", ToState: "issued", TargetVersion: 1,
			RequiredApprovals: 2, Reason: "managed CA leaf issuance",
			EvidenceRefs: []string{"public-digest"},
		},
	}
	payload, err := json.Marshal(leaf)
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{ID: "inventory-v4", TenantID: "11111111-1111-4111-8111-111111111111",
		Type: EventCAEndEntityIssued, SchemaVersion: CAEndEntityApprovedInventorySchemaVersion, Data: payload}
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Fatalf("closed approved inventory evidence rejected: %v", err)
	}
	event.ID, event.SchemaVersion = "inventory-v3-approval", CAEndEntityInventorySchemaVersion
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Fatal("historical inventory version accepted approval evidence")
	}
	var expanded map[string]any
	if err := json.Unmarshal(payload, &expanded); err != nil {
		t.Fatal(err)
	}
	expanded["undeclared"] = "extra"
	event.ID, event.SchemaVersion = "inventory-v4-extra", CAEndEntityApprovedInventorySchemaVersion
	event.Data, err = json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Fatal("approved inventory event accepted an undeclared field")
	}
}

func TestPKISecretInventoryEventHasClosedPublicEvidenceSchema(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	payload, err := json.Marshal(CASecretCertificateInventoried{
		CAIssuedCertificate: CAIssuedCertificate{
			CAID: "issuer", Serial: "12", IssuedAt: time.Now().UTC(), Source: "pkisecret",
			CertificateDER: []byte{1, 2, 3}, Fingerprint: "public-fingerprint",
		},
		IssuerCertificateDER: []byte{4, 5, 6}, KeyOrigin: "requester",
	})
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{ID: "secret-pki-v3", TenantID: "11111111-1111-4111-8111-111111111111",
		Type: EventCAIssuedCertificate, SchemaVersion: CASecretInventorySchemaVersion, Data: payload}
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Fatalf("public PKI secret inventory event rejected: %v", err)
	}
	event.ID, event.SchemaVersion = "secret-pki-old-version", CAIssuedCertificateEvidenceSchemaVersion
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Fatal("historical responder schema accepted inventory custody fields")
	}
	var expanded map[string]any
	if err := json.Unmarshal(payload, &expanded); err != nil {
		t.Fatal(err)
	}
	expanded["private_key"] = "must never enter the event log"
	event.ID, event.SchemaVersion = "secret-pki-private-key", CASecretInventorySchemaVersion
	event.Data, err = json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Fatal("PKI secret inventory event accepted undeclared key material")
	}
}
