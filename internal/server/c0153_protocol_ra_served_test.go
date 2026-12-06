// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// C0153/C0156, served: SCEP and CMP answer with CA-issued certificates whose
// reply-signing keys the real signer holds; the certificates are in the
// tenant's inventory; revoking one gives the running server a new identity,
// which GetCACert serves and an enrollment then uses.
func TestC0153ServedProtocolRAIsCAIssuedRecordedAndReplacedOnRevocation(t *testing.T) {
	clientCert, clientKey, csrDER := newSCEPClient(t, "c0153-cmp-device")
	h := newServedHarness(t, config.Protocols{
		SCEP:                     config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, clientCert),
	})
	registerServedTenant(t, h, "C0153 RA tenant")
	ctx := context.Background()
	ca := caCertDER(t, h.caPEM)

	// The tenant did not exist when the server started, so the first check
	// after it does puts the certificates in the inventory.
	first, err := h.srv.protoRA.ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending, recordErr := h.srv.protoRA.RecordPending(); pending {
		t.Fatalf("the RA certificates are not in the inventory: %v", recordErr)
	}
	var fingerprints []string
	for _, der := range first.certificates() {
		if err := crypto.VerifyLeafSignedByCA(der, ca); err != nil {
			t.Fatalf("an RA certificate is not issued by the served CA: %v", err)
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			t.Fatal(err)
		}
		fingerprints = append(fingerprints, info.SHA256Fingerprint)
	}
	recorded, err := h.store.CertificatesByFingerprints(ctx, h.tenant, fingerprints)
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 3 {
		t.Fatalf("the inventory holds %d of the 3 RA certificates", len(recorded))
	}
	for _, cert := range recorded {
		if cert.Source != protocolRASource {
			t.Fatalf("RA certificate source = %q, want %q", cert.Source, protocolRASource)
		}
	}

	getCACert := func() [][]byte {
		t.Helper()
		resp, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		certs, err := crypto.CertsFromPKCS7(body)
		if err != nil || len(certs) != 3 {
			t.Fatalf("GetCACert returned %d certificates (%v), want encryption, signing and CA", len(certs), err)
		}
		return certs
	}
	contains := func(certs [][]byte, want []byte) bool {
		for _, der := range certs {
			if bytes.Equal(der, want) {
				return true
			}
		}
		return false
	}
	served := getCACert()
	if !contains(served, first.EncCertDER) || !contains(served, first.SCEPSignCertDER) || !contains(served, ca) {
		t.Fatal("GetCACert does not serve the encryption certificate, the signing certificate and the CA")
	}

	// A CMP response is protected by the CA-issued certificate; a pinned
	// self-signed RA certificate is no longer what a client needs.
	enrollCMP := func(txn string) {
		t.Helper()
		reqDER, err := crypto.BuildCMPRequest(csrDER, clientCert, clientKey, []byte(txn), []byte("nonce-1234567890"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.ts.Client().Post(h.ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(reqDER))
		if err != nil {
			t.Fatal(err)
		}
		reply, _ := readAllClose(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CMP status %d: %s", resp.StatusCode, reply)
		}
		if _, err := crypto.ParseCMPResponse(reply); err != nil {
			t.Fatalf("CMP response: %v", err)
		}
	}
	enrollCMP("c0153-cmp-txn-0001")

	// Revoke the SCEP reply-signing certificate in the inventory.
	var signing string
	for fingerprint, cert := range recorded {
		if info, _ := certinfo.Inspect(first.SCEPSignCertDER); info.SHA256Fingerprint == fingerprint {
			signing = cert.Serial
			if err := h.srv.orch.RevokeCertificate(ctx, h.tenant, fingerprint, cert.Serial, "keyCompromise", time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if signing == "" {
		t.Fatal("the SCEP reply-signing certificate was not found in the inventory")
	}
	replaced, err := h.srv.protoRA.ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(replaced.EncCertDER, first.EncCertDER) || replaced.SCEPHandle == first.SCEPHandle || replaced.CMPHandle == first.CMPHandle {
		t.Fatal("revoking an RA certificate did not bring a new identity with new keys")
	}
	served = getCACert()
	if contains(served, first.SCEPSignCertDER) || !contains(served, replaced.SCEPSignCertDER) || !contains(served, replaced.EncCertDER) {
		t.Fatal("GetCACert still serves the revoked identity")
	}
	if pending, recordErr := h.srv.protoRA.RecordPending(); pending {
		t.Fatalf("the replacement RA certificates are not in the inventory: %v", recordErr)
	}
	enrollCMP("c0153-cmp-txn-0002")
}
