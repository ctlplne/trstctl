// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/cmp"
)

// C0127: a certificate the platform CA issued protects a CMP request only when
// it came from an enrollment path the operator allows to renew through CMP,
// CMP alone by default. A certificate another path issued (here EST, standing
// for any short-lived or single-purpose leaf) cannot be exchanged for a CMP
// certificate that then renews itself; naming its path in
// protocols.cmp_renewal_enrollment_protocols admits it.
func TestServedCMPRefusesALeafAnotherPathIssuedC0127(t *testing.T) {
	ctx := context.Background()
	bootCertDER, deviceKeyPKCS8, csrDER := newSCEPClient(t, "device-c0127")
	h := newServedHarness(t, config.Protocols{
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, bootCertDER),
	})
	registerServedTenant(t, h, "C0127 CMP renewal path tenant")
	issuer := h.srv.newProtocolIssuer()
	// The device's key holds a leaf the EST path issued from the same CA.
	estLeaf, err := issuer.IssueProtocolLeaf(ctx, servedTestTenant, "est", "c0127-est-leaf", csrDER, time.Hour)
	if err != nil {
		t.Fatalf("issue the EST leaf: %v", err)
	}
	caDER := caCertDER(t, h.caPEM)
	mount := func(renewal []string) http.Handler {
		t.Helper()
		sp := &servedProtocols{}
		cfg := config.Protocols{
			CMP:                           config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			CMPClientTrustAnchorFile:      writeCMPAnchorPEM(t, caDER),
			CMPRenewalEnrollmentProtocols: renewal,
		}
		if err := h.srv.buildServedCMP(cfg, servedTestTenant, issuer, nil, sp); err != nil {
			t.Fatal(err)
		}
		return tenantCtxHandler(sp.cmp, func(ctx context.Context) context.Context { return cmp.WithTenant(ctx, sp.cmpTenant) })
	}
	exchange := func(handler http.Handler, txn string, leaf []byte) (int, []byte) {
		t.Helper()
		newKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(newKey.Destroy)
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "device-c0127"}, newKey)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := crypto.BuildCMPRequest(csr, leaf, deviceKeyPKCS8, []byte(txn), []byte("c0127-nonce-"+txn))
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/cmp", bytes.NewReader(msg)))
		return rec.Code, rec.Body.Bytes()
	}
	code, body := exchange(mount(nil), "c0127-txn-1", estLeaf)
	if _, err := crypto.ParseCMPResponse(body); err == nil {
		t.Fatal("CMP issued a certificate for a request protected by a leaf the EST path issued")
	}
	if code != http.StatusOK || !bytes.Contains(body, []byte("cmp: protection certificate not authorized")) {
		t.Fatalf("want a generic protection refusal in a CMP error message, got HTTP %d", code)
	}
	reader := seedScopedToken(t, h.store, servedTestTenant, "certs:read")
	cmpDiagnostic(t, h, reader, "cmp_renewal_path_denied", "cmp_renewal_enrollment_protocols")
	if code, body := exchange(mount([]string{"cmp", "est"}), "c0127-txn-2", estLeaf); code != http.StatusOK {
		t.Fatalf("with est allowed, the exchange was refused: %d %s", code, body)
	} else if _, err := crypto.ParseCMPResponse(body); err != nil {
		t.Fatalf("with est allowed, no certificate came back: %v", err)
	}
	// The setting adds paths to CMP's own: a certificate CMP issued renews
	// over CMP when only est is listed.
	cmpLeaf, err := issuer.IssueProtocolLeaf(ctx, servedTestTenant, "cmp", "c0127-cmp-leaf", csrDER, time.Hour)
	if err != nil {
		t.Fatalf("issue the CMP leaf: %v", err)
	}
	if code, body := exchange(mount([]string{"est"}), "c0127-txn-3", cmpLeaf); code != http.StatusOK {
		t.Fatalf("with only est listed, a CMP-issued certificate was refused: %d %s", code, body)
	} else if _, err := crypto.ParseCMPResponse(body); err != nil {
		t.Fatalf("with only est listed, no certificate came back for a CMP-issued leaf: %v", err)
	}
}
