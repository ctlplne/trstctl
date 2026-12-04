// SPDX-License-Identifier: BUSL-1.1

package scep_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/protocols/scep"
)

// M0085: SCEP fails closed on an audit outage, as EST does: the certificate
// reply is withheld when the allow decision cannot be recorded.
func TestM0085SCEPWithholdsReplyWhenAuditAppendFails(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		Log: &events.Log{}, // zero value: every append fails
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	clientCert, clientKey, csrDER := newClient(t)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-m0085")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when the audit append fails", resp.StatusCode)
	}
}
