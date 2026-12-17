// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

func TestPlatformPublicationNamesTheExactIssuerAndTenant(t *testing.T) {
	const origin = "https://pki.example.test"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.PublicationBaseURL = origin + "/"
	})
	der, _ := issueCR069Identity(t, h, h.tenant, "publication.example.test")
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	path := "/aia/" + crypto.SHA256Hex(h.srv.caCertDER) + ".cer"
	if len(info.IssuingCertificateURL) != 1 || info.IssuingCertificateURL[0] != origin+path ||
		len(info.OCSPServers) != 1 || info.OCSPServers[0] != origin+"/ocsp/"+h.tenant ||
		len(info.CRLDistributionPoints) != 1 || info.CRLDistributionPoints[0] != origin+"/crl/"+h.tenant+".crl" {
		t.Fatalf("signed URLs: issuer=%v OCSP=%v CRL=%v", info.IssuingCertificateURL, info.OCSPServers, info.CRLDistributionPoints)
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, path, http.StatusOK},
		{http.MethodGet, "/aia/" + strings.Repeat("0", 64) + ".cer", http.StatusNotFound},
		{http.MethodPost, path, http.StatusMethodNotAllowed},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, h.ts.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tc.want {
			t.Fatalf("%s %s = %d, %v", tc.method, tc.path, resp.StatusCode, err)
		}
		if tc.want == http.StatusOK {
			if resp.Header.Get("Content-Type") != "application/pkix-cert" || !bytes.Equal(payload, h.srv.caCertDER) || crypto.VerifyLeafSignedByCA(der, payload) != nil {
				t.Fatal("AIA download did not return the exact signing certificate in DER")
			}
		} else if bytes.Contains(payload, h.srv.caCertDER) {
			t.Fatal("issuer returned on an invalid request")
		}
	}
}

func TestOfflinePlatformPublicationIsExplicit(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "certs:request")
	owner := servedCreateID(t, h, token, "publication-owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "publication-requester"})
	code, body := secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", token, map[string]any{
		"owner_id": owner, "subject": "offline.example.test", "csr_pem": string(subjectCSR(t, "offline.example.test")),
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	})
	if code != http.StatusOK || !bytes.Contains(body, []byte("TRSTCTL_CA_PUBLICATION_BASE_URL")) || !bytes.Contains(body, []byte(`"ready":true`)) {
		t.Errorf("offline preview should explain how to enable publication: %d %s", code, body)
	}
	der, _ := issueCR069Identity(t, h, h.tenant, "offline.example.test")
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.CRLDistributionPoints)+len(info.OCSPServers)+len(info.IssuingCertificateURL) != 0 {
		t.Fatal("unconfigured authority advertised a guessed address")
	}
	resp, err := h.ts.Client().Get(h.ts.URL + "/aia/" + crypto.SHA256Hex(h.srv.caCertDER) + ".cer")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("issuer route enabled without publication: %d", resp.StatusCode)
	}
}
