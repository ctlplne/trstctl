// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A certificate has a few renewals, and only a signed one uses one up: a device
// that asks again and again while the CA cannot sign is renewed once it can.
func TestServedESTRenewalSurvivesAnOutage(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	token := seedAPIToken(t, h.store, servedTestTenant)
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	const name = "pump-7.est.test"
	csr := func() []byte {
		der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	leaf := estEnroll(t, h.ts.Client(), h.ts.URL+"/.well-known/est/simpleenroll", token, csr(), http.StatusOK)
	pkcs8, err := key.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	client, err := mtls.ClientCertSourceFromDER(leaf, pkcs8)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := mtls.SelfSignedServerCert([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go h.srv.serveESTMTLS(ctx, ln, sc)
	transport, err := mtls.AgentHTTPTransport(client, sc.TrustPEM, "localhost", nil)
	if err != nil {
		t.Fatal(err)
	}
	send := func(request []byte) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/.well-known/est/simplereenroll", strings.NewReader(base64.StdEncoding.EncodeToString(request)))
		req.Header.Set("Content-Type", "application/pkcs10")
		resp, err := (&http.Client{Transport: transport}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(raw))
	}

	working := h.srv.caSigner
	h.srv.caSigner = unavailableCRLSigner{DigestSigner: working}
	for attempt := 1; attempt <= 8; attempt++ {
		if status, raw := send(csr()); status == http.StatusOK {
			t.Fatalf("the CA signed: %s", raw)
		}
	}
	h.srv.caSigner = working
	request := csr()
	status, first := send(request)
	if status != http.StatusOK {
		t.Fatalf("the CA signs again and the device is refused: %d %s", status, first)
	}
	if status, again := send(request); status != http.StatusOK || again != first {
		t.Fatalf("the same request again = %d, the same certificate: %v", status, again == first)
	}
	// The signed renewals are still counted.
	for renewal := 2; renewal <= 5; renewal++ {
		if status, raw := send(csr()); status != http.StatusOK {
			t.Fatalf("renewal %d = %d %s", renewal, status, raw)
		}
	}
	if status, raw := send(csr()); status != http.StatusForbidden {
		t.Fatalf("a sixth certificate from one certificate = %d %.100s", status, raw)
	}

	// A control plane that stops in the middle leaves its claim behind. Once it
	// is stale the next request takes it over.
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE idempotency_keys
		SET status = 'pending', completed_at = NULL, result = NULL, created_at = now() - interval '3 minutes'
		WHERE tenant_id = $1 AND key LIKE 'est-renewal:%'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	if status, raw := send(csr()); status != http.StatusOK {
		t.Fatalf("after a stop in the middle = %d %s", status, raw)
	}
}
