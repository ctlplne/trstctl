// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// Every way in issues a certificate in a tenant that already has thousands, and
// none of them may read more than a handful of events to do it.
func TestEveryEnrollmentProtocolReadsAHandfulOfEventsInALargeTenant(t *testing.T) {
	const recorded, handful = 5000, 60
	var challengeAddr string
	validators := acmesrv.Validators{
		HTTP01: acmesrv.HTTP01Validator{Client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, challengeAddr)
			},
		}}},
		DNS01: acmesrv.DNS01Validator{},
	}
	// The challenge is signed after the history is there: it lives a minute.
	intuneSigner, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(intuneSigner.Destroy)
	intuneTrust, err := crypto.SelfSignedCACert(intuneSigner, "Served Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cmpCert, cmpKey, cmpCSR := newSCEPClient(t, "device-cmp-cost")
	attested := servedAttestedIssuanceFixtures(t)
	h := newOperatingServedHarness(t, config.Protocols{
		ACME:                     config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		EST:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEP:                     config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEPIntuneChallenge:      config.SCEPIntuneChallenge{TrustAnchorsDER: [][]byte{intuneTrust}},
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, cmpCert),
	}, func(d *Deps) {
		d.ACMEValidators = &validators
		d.AttestedIssuance = attested.Config
	})
	d := h.srv.obHandler.(*issuanceDispatcher)
	for i := range recorded {
		key := fmt.Sprintf("protocol-issue:front-door-%d", i)
		if _, err := d.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
			Subject: "CN=front-door", Fingerprint: crypto.SHA256Hex([]byte(key)), Source: "issued",
			IssuanceIdempotencyKey: key,
		}); err != nil {
			t.Fatal(err)
		}
	}
	measure := func(name string, enroll func()) {
		t.Helper()
		envelopes, entries, reverified := h.log.SourceEnvelopesRead(), h.log.TenantIndexEntriesRead(), d.orch.CertificateHistoryEventsReverified()
		enroll()
		// The page of old history a recording re-verifies now and then is
		// counted apart: its size does not depend on how much there is.
		read := h.log.SourceEnvelopesRead() - envelopes - (d.orch.CertificateHistoryEventsReverified() - reverified)
		searched := h.log.TenantIndexEntriesRead() - entries
		t.Logf("%s: %d events and %d index entries read", name, read, searched)
		if read > handful || searched > 5*indexEntriesPerStep {
			t.Errorf("%s read %d events and %d index entries in a tenant with %d certificates", name, read, searched, recorded)
		}
	}
	post := func(path, contentType string, body []byte, header http.Header) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.ts.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if header != nil {
			req.Header = header
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		reply, _ := readAllClose(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", path, resp.StatusCode, reply)
		}
		return reply
	}

	estToken := seedAPIToken(t, h.store, servedTestTenant)
	estCSR := newDeviceCSR(t, "device-est-cost")
	measure("EST", func() {
		post("/.well-known/est/simpleenroll", "application/pkcs10", []byte(base64.StdEncoding.EncodeToString(estCSR)),
			http.Header{"Authorization": []string{"Bearer " + estToken}})
	})

	caResp, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	caBody, _ := readAllClose(caResp)
	challenge := signedServedIntuneChallenge(t, intuneSigner, map[string]any{
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"nonce": "served-device-scep-cost", "device_name": "device-scep-cost",
	})
	scepCert, scepKey, scepCSR := newSCEPClientWithChallenge(t, "device-scep-cost", challenge)
	scepRequest, err := crypto.BuildSCEPRequest(scepCSR, scepCert, scepKey, scepRARecipient(t, caBody), "cost-txn")
	if err != nil {
		t.Fatal(err)
	}
	measure("SCEP", func() {
		post("/scep?operation=PKIOperation", "application/x-pki-message", scepRequest, nil)
	})

	cmpRequest, err := crypto.BuildCMPRequest(cmpCSR, cmpCert, cmpKey, []byte("cost-cmp-txn"), []byte("nonce-1234567890"))
	if err != nil {
		t.Fatal(err)
	}
	measure("CMP", func() {
		reply := post("/cmp", "application/pkixcmp", cmpRequest, nil)
		if _, err := crypto.ParseCMPResponse(reply); err != nil {
			t.Fatalf("CMP returned no certificate: %v", err)
		}
	})

	measure("ACME", func() {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		client, err := acmekey.NewClient(h.ts.URL + "/directory")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
			t.Fatal(err)
		}
		const domain = "cost.served.test"
		order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		responder := httptest.NewServer(mux)
		t.Cleanup(responder.Close)
		challengeAddr = strings.TrimPrefix(responder.URL, "http://")
		for _, url := range order.AuthzURLs {
			authz, err := client.GetAuthorization(ctx, url)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range authz.Challenges {
				if c.Type != "http-01" {
					continue
				}
				answer, err := client.HTTP01ChallengeResponse(c.Token)
				if err != nil {
					t.Fatal(err)
				}
				mux.HandleFunc(client.HTTP01ChallengePath(c.Token), func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, answer)
				})
				if _, err := client.Accept(ctx, c); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.WaitAuthorization(ctx, url); err != nil {
				t.Fatal(err)
			}
		}
		if order, err = client.WaitOrder(ctx, order.URI); err != nil {
			t.Fatal(err)
		}
		if _, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, buildServedCSR(t, domain), true); err != nil {
			t.Fatal(err)
		}
	})

	token := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")
	publicKey := servedAttestedPublicKeyPEM(t)
	measure("attested workload", func() {
		servedAttestedIssue(t, h, token, "cost-attested", "k8s_sat", attested.K8sSAT, publicKey, http.StatusCreated)
	})
}
