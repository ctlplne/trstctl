// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
)

// A device that speaks SCEP only over http (sscep, many network devices) enrolls
// on the plain-HTTP publication listener once the operator turns that on. The
// listener serves nothing else of the API, and without the setting it serves no
// SCEP at all.
func TestServedSCEPOverPlainHTTPIsOptInAndServesNothingElse(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		intuneCfg, challenge := servedSCEPIntuneChallenge(t, "device-plain-1")
		addr := privateSocketRuntimeAddress(t)
		h := newOperatingServedHarness(t, config.Protocols{
			SCEP:                config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			SCEPIntuneChallenge: intuneCfg,
			SCEPPlainHTTP:       enabled,
		}, func(d *Deps) {
			d.PublicationBaseURL = "http://" + addr
			d.PublicationHTTPAddr = addr
		})
		stop, _, err := startBackgroundRuntime(t.Context(), config.Default(), h.srv, h.store, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		client := netsec.InsecureLoopbackClient(20 * time.Second)
		do := func(method, path, contentType string, body []byte) (int, []byte) {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr+path, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if contentType != "" {
				req.Header.Set("Content-Type", contentType)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			out, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, out
		}

		status, caBody := do(http.MethodGet, "/scep?operation=GetCACert", "", nil)
		if !enabled {
			if status != http.StatusNotFound {
				t.Errorf("SCEP setting off: GetCACert over plain HTTP = %d, want 404", status)
			}
			stop()
			continue
		}
		if status != http.StatusOK || len(caBody) == 0 {
			t.Fatalf("GetCACert over plain HTTP = %d", status)
		}
		raCertDER := scepRARecipient(t, caBody)
		clientCertDER, clientKeyPKCS8, csrDER := newSCEPClientWithChallenge(t, "device-plain-1", challenge)
		reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, "plain-http-txn-1")
		if err != nil {
			t.Fatal(err)
		}
		status, reply := do(http.MethodPost, "/scep?operation=PKIOperation", "application/x-pki-message", reqDER)
		if status != http.StatusOK {
			t.Fatalf("PKIOperation over plain HTTP = %d %s", status, reply)
		}
		issued, err := crypto.ParseSCEPResponse(reply, clientCertDER, clientKeyPKCS8)
		if err != nil {
			t.Fatalf("parse CertRep: %v", err)
		}
		if err := crypto.VerifyLeafSignedByCA(issued, caCertDER(t, h.caPEM)); err != nil {
			t.Fatalf("issued certificate does not verify against the served CA: %v", err)
		}
		// The same tenant diagnostics and limits apply: an unknown challenge is refused.
		badCert, badKey, badCSR := newSCEPClientWithChallenge(t, "device-plain-1", "not-a-challenge")
		badReq, err := crypto.BuildSCEPRequest(badCSR, badCert, badKey, raCertDER, "plain-http-txn-2")
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := do(http.MethodPost, "/scep?operation=PKIOperation", "application/x-pki-message", badReq); status != http.StatusForbidden {
			t.Errorf("unknown challenge over plain HTTP = %d, want 403", status)
		}
		// Nothing else of the API is on this listener, and the challenge page,
		// which takes a password, is not either.
		for _, path := range []string{"/api/v1/certificates", "/scep/mscep_admin/anything", "/.well-known/est/cacerts", "/cmp", "/healthz"} {
			if status, _ := do(http.MethodGet, path, "", nil); status != http.StatusNotFound {
				t.Errorf("GET %s on the plain-HTTP listener = %d, want 404", path, status)
			}
		}
		stop()
	}
}
