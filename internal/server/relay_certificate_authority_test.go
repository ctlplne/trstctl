// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/store"
)

func TestRelayCertificateInventoryRequiresMatchingPublicBytes(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "Relay Inventory CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	finding := segmentscan.Finding{Fingerprint: want.SHA256Fingerprint, CertificateDER: der}
	if got, err := relayCertificateInfo(finding); err != nil || got.Subject != want.Subject || got.SerialNumber != want.SerialNumber {
		t.Fatalf("verified inventory metadata = %+v, %v", got, err)
	}
	finding.CertificateDER = nil
	if _, err := relayCertificateInfo(finding); err == nil {
		t.Fatal("certificate inventory accepted an observation without public bytes")
	}
	finding.CertificateDER = []byte("not a certificate")
	if _, err := relayCertificateInfo(finding); err == nil {
		t.Fatal("certificate inventory accepted invalid public bytes")
	}
	finding.CertificateDER = der
	finding.Fingerprint = crypto.SHA256Hex([]byte("other certificate"))
	if _, err := relayCertificateInfo(finding); err == nil {
		t.Fatal("certificate inventory accepted bytes for another fingerprint")
	}
}

func TestControlPlaneRenewalUsesRetainedCertificateNames(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Renewal CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(leafKey.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "retained.example.test", DNSNames: []string{"retained.example.test"},
	}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csr, time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.DNSNames) != 1 {
		t.Fatalf("retained leaf DNS names = %v", info.DNSNames)
	}
	predecessor := store.Certificate{
		CertificateDER: der, Fingerprint: info.SHA256Fingerprint,
		Subject: "CN=mutable.example.test", SANs: []string{"mutable.example.test"},
	}
	name, dns, err := verifiedControlPlaneRenewalNames(predecessor)
	if err != nil || name != info.CommonName || len(dns) != 1 || dns[0] != info.DNSNames[0] {
		t.Fatalf("renewal names = %q, %v, %v", name, dns, err)
	}
	predecessor.Fingerprint = crypto.SHA256Hex([]byte("other certificate"))
	if _, _, err := verifiedControlPlaneRenewalNames(predecessor); err == nil {
		t.Fatal("renewal accepted a predecessor with a different fingerprint")
	}
}
