// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

const signedCATestTenant = "11111111-1111-4111-8111-111111111111"

// signedCAFixture signs a CA certificate over a key that the caller holds, as the
// ceremony path does, and returns the event payload that keeps it.
func signedCAFixture(t *testing.T) CAIntermediateSigned {
	t.Helper()
	rootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rootKey.Destroy)
	root, err := crypto.SelfSignedHierarchyCA(rootKey, crypto.HierarchyCAProfile{CommonName: "root", MaxPathLen: 1, TTL: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	outsideKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(outsideKey.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "outside ca"}, outsideKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := crypto.SignIntermediateHierarchyCAFromCSR(root.CertificateDER, rootKey, csr, crypto.HierarchyCAProfile{
		CommonName: "outside ca", MaxPathLen: 0, TTL: 24 * time.Hour, PermittedDNSDomains: []string{"mesh.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(signed.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	return CAIntermediateSigned{
		ID: "c58ae608-c544-426a-8a7a-8ec42c895a63", CAID: "b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2",
		Serial: info.SerialNumber, Subject: info.Subject, CeremonyID: "0a1b2c3d-0000-4000-8000-000000000001",
		CSRSHA256: crypto.SHA256Hex(csr), Fingerprint: info.SHA256Fingerprint, CertificateDER: signed.CertificateDER,
	}
}

func TestSignedCAEventIsCheckedAgainstItsCertificate(t *testing.T) {
	good := signedCAFixture(t)
	info, err := ValidateCAIntermediateSigned(good)
	if err != nil || !info.IsCA || info.MaxPathLen != 0 || len(info.PermittedDNSDomains) != 1 {
		t.Fatalf("the exact event was refused or misread: %+v %v", info, err)
	}
	for name, change := range map[string]func(*CAIntermediateSigned){
		"another serial":      func(p *CAIntermediateSigned) { p.Serial = "01" },
		"another fingerprint": func(p *CAIntermediateSigned) { p.Fingerprint = strings.Repeat("0", 64) },
		"no ceremony":         func(p *CAIntermediateSigned) { p.CeremonyID = "" },
		"no inventory id":     func(p *CAIntermediateSigned) { p.ID = "" },
		"no certificate":      func(p *CAIntermediateSigned) { p.CertificateDER = nil },
	} {
		bad := good
		change(&bad)
		if _, err := ValidateCAIntermediateSigned(bad); err == nil {
			t.Errorf("an event with %s was accepted", name)
		}
	}
}

func TestSignedCAEventWritesInventoryOnlyInVersionTwo(t *testing.T) {
	payload, err := json.Marshal(signedCAFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	v2 := events.Event{Type: EventCAIntermediateCSRIssued, TenantID: signedCATestTenant, SchemaVersion: CAIntermediateSignedSchemaVersion, Data: payload}
	material, recording, err := CertificateRecordingMaterial(v2)
	if err != nil || !recording || material.Source != "ca-signed" || len(material.CertificateDER) == 0 {
		t.Fatalf("version 2 recording material = %+v %v %v", material, recording, err)
	}
	if ordered, err := CertificateMetadataEvent(v2); err != nil || !ordered {
		t.Fatalf("version 2 is not ordered with the certificate metadata: %v %v", ordered, err)
	}
	v1 := events.Event{Type: EventCAIntermediateCSRIssued, TenantID: signedCATestTenant, SchemaVersion: 1,
		Data: []byte(`{"ca_id":"b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2","serial":"12","subject":"CN=old","ceremony_id":"c","csr_sha256":"d"}`)}
	if _, recording, err := CertificateRecordingMaterial(v1); err != nil || recording {
		t.Fatalf("version 1 recorded a certificate it never kept: %v %v", recording, err)
	}
	if ordered, err := CertificateMetadataEvent(v1); err != nil || ordered {
		t.Fatalf("version 1 is ordered with the certificate metadata: %v %v", ordered, err)
	}
}

func TestSignedCAEventHasAClosedPublicSchema(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	good := signedCAFixture(t)
	payload, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{ID: "signed-ca-v2", TenantID: signedCATestTenant, Type: EventCAIntermediateCSRIssued,
		SchemaVersion: CAIntermediateSignedSchemaVersion, Data: payload}
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Fatalf("the declared version 2 payload was refused: %v", err)
	}
	var wider map[string]any
	if err := json.Unmarshal(payload, &wider); err != nil {
		t.Fatal(err)
	}
	wider["private_key"] = "must never enter the log"
	event.ID = "signed-ca-v2-wider"
	if event.Data, err = json.Marshal(wider); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Error("version 2 accepted an undeclared field")
	}
	// Version 1 stays what it was: the certificate is not a field of it.
	event.ID, event.SchemaVersion, event.Data = "signed-ca-v1-wider", 1, payload
	if _, err := log.Append(t.Context(), event); err == nil {
		t.Error("version 1 accepted the certificate")
	}
	event.ID, event.Data = "signed-ca-v1", []byte(`{"ca_id":"b2ad98c3-cb5f-4b7f-a86b-b747c9fb16b2","serial":"12","subject":"CN=old","ceremony_id":"c","csr_sha256":"d"}`)
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Errorf("version 1 was refused: %v", err)
	}
}
