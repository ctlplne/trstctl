// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/netsec"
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

// Stock revocation clients fetch CRLs, OCSP answers and issuer certificates over
// plain HTTP, and the console listener speaks only TLS. The publication listener
// gives a relying party everything the certificate's own addresses promise, and
// nothing that the main listener serves beside them.
func TestServedPublicationOverPlainHTTP(t *testing.T) {
	addr := privateSocketRuntimeAddress(t)
	origin := "http://" + addr
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.PublicationBaseURL = origin
		d.PublicationHTTPAddr = addr
		d.HierarchyRevocationBaseURL = origin
	})
	stop, _, err := startBackgroundRuntime(t.Context(), config.Default(), h.srv, h.store, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			stop()
		}
	}()
	builtIn, _ := issueCR069Identity(t, h, h.tenant, "http-publication.example.test")
	root, operator := servedPrivateRoot(t, h, "private.example.test")
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "private-publication-leaf",
		map[string]any{"csr_pem": string(subjectCSR(t, "www.private.example.test")), "ttl_seconds": 3600})
	if status != http.StatusCreated {
		t.Fatalf("issue from the private CA: %d %s", status, body)
	}
	var private servedCAIssuedLeaf
	if err := json.Unmarshal(body, &private); err != nil {
		t.Fatal(err)
	}
	privateLeaf, err := firstCertDER(private.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}

	client := netsec.InsecureLoopbackClient(10 * time.Second)
	fetch := func(method, url, contentType string, body []byte) (int, string, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		defer func() { _ = resp.Body.Close() }()
		answer, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), answer
	}

	// Follow a certificate the way a relying party does: its issuer, then that issuer's
	// list, then its answer about this certificate. A private CA's certificates name all
	// three as well; they lacked the issuer.
	for name, der := range map[string][]byte{"built-in": builtIn, "private": privateLeaf} {
		leaf, err := certinfo.Inspect(der)
		if err != nil {
			t.Fatal(err)
		}
		if len(leaf.IssuingCertificateURL) != 1 || len(leaf.CRLDistributionPoints) != 1 || len(leaf.OCSPServers) != 1 {
			t.Fatalf("the %s CA's certificate names issuer=%v CRL=%v OCSP=%v", name, leaf.IssuingCertificateURL, leaf.CRLDistributionPoints, leaf.OCSPServers)
		}
		code, kind, issuer := fetch(http.MethodGet, leaf.IssuingCertificateURL[0], "", nil)
		if code != http.StatusOK || kind != "application/pkix-cert" || crypto.VerifyLeafSignedByCA(der, issuer) != nil {
			t.Fatalf("issuer at %s = %d %s", leaf.IssuingCertificateURL[0], code, kind)
		}
		code, kind, crl := fetch(http.MethodGet, leaf.CRLDistributionPoints[0], "", nil)
		// The outbox publishes a private CA's first list right after its first certificate.
		for deadline := time.Now().Add(30 * time.Second); code != http.StatusOK && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			code, kind, crl = fetch(http.MethodGet, leaf.CRLDistributionPoints[0], "", nil)
		}
		if code != http.StatusOK || kind != "application/pkix-crl" {
			t.Fatalf("CRL at %s = %d %s", leaf.CRLDistributionPoints[0], code, kind)
		}
		if _, err := crypto.ParseCRL(crl, issuer); err != nil {
			t.Fatalf("the published CRL does not verify under the published issuer: %v", err)
		}
		request, err := crypto.BuildOCSPRequest(der, issuer)
		if err != nil {
			t.Fatal(err)
		}
		code, kind, answer := fetch(http.MethodPost, leaf.OCSPServers[0], "application/ocsp-request", request)
		// The responder's certificate comes with that list; until then the answer is "try later".
		for deadline := time.Now().Add(30 * time.Second); bytes.Equal(answer, crypto.OCSPTryLaterResponse()) && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			code, kind, answer = fetch(http.MethodPost, leaf.OCSPServers[0], "application/ocsp-request", request)
		}
		if code != http.StatusOK || kind != "application/ocsp-response" {
			t.Fatalf("OCSP at %s = %d %s", leaf.OCSPServers[0], code, kind)
		}
		if status, err := crypto.ParseOCSPResponse(answer, issuer); err != nil || status.Status != "good" {
			t.Fatalf("OCSP answer = %+v, %v", status, err)
		}
	}
	for _, path := range []string{"/aia/" + h.tenant + "/authorities/" + root.ID, "/aia/" + h.tenant + "/authorities/not-a-ca.cer",
		"/aia/" + secondTenantID + "/authorities/" + root.ID + ".cer"} {
		if code, _, _ := fetch(http.MethodGet, origin+path, "", nil); code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, code)
		}
	}

	// Nothing else is reachable, whatever the main listener serves there.
	for _, path := range []string{"/", "/index.html", "/healthz", "/readyz", "/metrics", "/setup/status", "/auth/login", "/scim/v2/Users",
		"/api/v1/identities", "/api/v1/openapi.json", "/v1/secret/data/x", "/enroll/bootstrap", "/.well-known/jwks.json", "/crl/../api/v1/identities"} {
		if code, _, body := fetch(http.MethodGet, origin+path, "", nil); code != http.StatusNotFound || len(body) > 200 {
			t.Errorf("GET %s = %d, %d bytes; want a short 404", path, code, len(body))
		}
	}
	if code, _, _ := fetch(http.MethodPost, origin+"/setup/claim", "application/json", []byte(`{}`)); code != http.StatusNotFound {
		t.Errorf("POST /setup/claim = %d, want 404", code)
	}

	stop()
	stopped = true
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = conn.Close()
		t.Error("the publication listener outlived the control plane")
	}
}

// A start that cannot open the configured publication address fails and says
// which setting it was, instead of serving certificates whose status nobody can
// fetch.
func TestPublicationAddressInUseStopsTheStart(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.PublicationHTTPAddr = taken.Addr().String() })
	stop, _, err := startBackgroundRuntime(t.Context(), config.Default(), h.srv, h.store, slog.New(slog.DiscardHandler))
	if stop != nil {
		stop()
	}
	if err == nil || !strings.Contains(err.Error(), "ca.publication_http_addr") {
		t.Fatalf("start with the address in use = %v, want an error naming the setting", err)
	}
}
