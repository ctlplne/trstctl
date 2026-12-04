// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// N0119: an external CA's answer to an unprofiled request must still be a
// non-CA leaf binding the request's public key.
func TestN0119UnprofiledExternalResultBindsTheRequestKey(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Upstream CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafFor := func(cn string) (Certificate, crypto.CSRInfo) {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: cn, DNSNames: []string{cn}}, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := crypto.SignLeafFromCSR(caDER, caKey, csr, 30*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		info, err := crypto.InspectCSR(csr)
		if err != nil {
			t.Fatal(err)
		}
		return Certificate{CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})}, info
	}
	mine, mineInfo := leafFor("mine.example")
	other, _ := leafFor("other.example")
	if err := checkUnprofiledExternalLeaf(mine, mineInfo.SPKISHA256); err != nil {
		t.Fatalf("the certificate for the request's key was refused: %v", err)
	}
	if err := checkUnprofiledExternalLeaf(other, mineInfo.SPKISHA256); !errors.Is(err, ErrExternalProfileRefused) {
		t.Fatalf("another requester's certificate was accepted: %v", err)
	}
	caCert := Certificate{CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	if err := checkUnprofiledExternalLeaf(caCert, ""); !errors.Is(err, ErrExternalProfileRefused) {
		t.Fatalf("a CA certificate was accepted as a leaf: %v", err)
	}
}

func TestN0122RequestedDNSNamesAreValidated(t *testing.T) {
	for _, bad := range []string{"evil.example,host.allowed.example", "a b.example", "a.example\n", "a;b.example", ""} {
		if err := ValidateRequestedDNSNames([]string{"ok.example", bad}); !errors.Is(err, ErrExternalProfileRefused) {
			t.Fatalf("%q accepted: %v", bad, err)
		}
	}
	if err := ValidateRequestedDNSNames([]string{"ok.example", "*.wild.example", "xn--bcher-kva.example"}); err != nil {
		t.Fatalf("valid names refused: %v", err)
	}
}

// N0119: an unprofiled external result may name only what was requested.
func TestN0119UnprofiledExternalResultSANsWithinRequest(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Upstream CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "a.example", DNSNames: []string{"a.example", "extra.example"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := crypto.SignLeafFromCSR(caDER, caKey, csr, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cert := Certificate{CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})}
	if err := checkUnprofiledExternalResult(cert, "", []string{"a.example", "EXTRA.example."}, nil, nil, nil); err != nil {
		t.Fatalf("exactly the requested names refused: %v", err)
	}
	if err := checkUnprofiledExternalResult(cert, "", []string{"a.example"}, nil, nil, nil); !errors.Is(err, ErrExternalProfileRefused) {
		t.Fatalf("an unrequested SAN was accepted: %v", err)
	}
}
