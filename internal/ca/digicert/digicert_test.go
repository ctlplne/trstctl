// SPDX-License-Identifier: BUSL-1.1

package digicert_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

func digicertCSR(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: cn, DNSNames: []string{cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// TestPluginIssuesEndToEnd is the acceptance: the DigiCert plugin issues a real
// certificate against a faithful CertCentral test double (order → poll → download
// pem_all).
func TestPluginIssuesEndToEnd(t *testing.T) {
	srv, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)

	p := digicert.New("digicert", srv.URL(), []byte(srv.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	if p.Name() != "digicert" {
		t.Errorf("Name = %q", p.Name())
	}

	cert, err := p.Issue(context.Background(), ca.IssueRequest{
		TenantID: "t1", CSR: digicertCSR(t, "svc.digicert.test"), DNSNames: []string{"svc.digicert.test"}, TTL: 90 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(cert.CertificatePEM) == 0 || cert.Serial == "" || cert.Issuer != "digicert" {
		t.Fatalf("issued cert = %+v", cert)
	}
	info, err := certinfo.Inspect(cert.CertificatePEM)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !info.NotBefore.Equal(info.NotBefore.UTC().Truncate(24*time.Hour)) ||
		info.NotAfter.Sub(info.NotBefore) != 90*24*time.Hour-time.Second {
		t.Fatalf("signed CertCentral interval = %s through %s, want 90 whole UTC dates", info.NotBefore, info.NotAfter)
	}
	found := false
	for _, n := range info.DNSNames {
		if n == "svc.digicert.test" {
			found = true
		}
	}
	if !found {
		t.Errorf("issued cert SANs = %v, want svc.digicert.test", info.DNSNames)
	}
	if !info.NotAfter.After(time.Now()) {
		t.Errorf("issued cert already expired: %s", info.NotAfter)
	}
}

func TestSubdayValidityIsRefusedBeforeSubmittingAnOrder(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	p := digicert.New("digicert", srv.URL, []byte("test"), digicert.WithHTTPClient(srv.Client()))
	name := "svc.digicert.test"
	_, err := p.Issue(context.Background(), ca.IssueRequest{
		TenantID: "t1", CSR: digicertCSR(t, name), DNSNames: []string{name}, TTL: 6 * time.Hour,
	})
	if !errors.Is(err, ca.ErrIssuanceNotSubmitted) {
		t.Fatalf("Issue returned %v, want ErrIssuanceNotSubmitted", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("CertCentral received %d requests for a six-hour policy, want zero", got)
	}
}

// TestPluginPassesConformance: the DigiCert plugin passes the shared CA-plugin
// conformance suite (S4.6).
func TestPluginPassesConformance(t *testing.T) {
	srv, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)

	p := digicert.New("digicert", srv.URL(), []byte(srv.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	report := catemplate.Conformance(context.Background(), p)
	if !report.OK() {
		t.Fatalf("DigiCert plugin failed conformance: %+v", report.Checks)
	}
}

// TestRejectsBadAPIKey: a wrong X-DC-DEVKEY is surfaced as an issuance error (the
// CertCentral API answers 403).
func TestRejectsBadAPIKey(t *testing.T) {
	srv, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)

	p := digicert.New("digicert", srv.URL(), []byte("wrong-key"), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	if _, err := p.Issue(context.Background(), ca.IssueRequest{
		TenantID: "t1", CSR: digicertCSR(t, "svc.digicert.test"), DNSNames: []string{"svc.digicert.test"}, TTL: 24 * time.Hour,
	}); err == nil {
		t.Error("Issue accepted a bad API key")
	}
}
