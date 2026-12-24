// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
)

// crlServer answers the three calls the comparison makes: the certificate list,
// the certificate with its chain, and the bulk revocation.
type crlServer struct {
	mu      sync.Mutex
	revoked []map[string]any
	keys    []string
	ca      *cryptoca.CA
	listed  []map[string]any
}

func (s *crlServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/certificates":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": s.listed, "next_cursor": ""})
		case "GET /api/v1/certificates/c-active":
			_ = json.NewEncoder(w).Encode(map[string]any{"certificate_pem": string(s.ca.CertificatePEM())})
		case "POST /api/v1/certificates/bulk-revoke":
			var req map[string]any
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("bulk revoke body: %v", err)
			}
			s.revoked = append(s.revoked, req)
			s.keys = append(s.keys, r.Header.Get("Idempotency-Key"))
			_, _ = io.WriteString(w, `{"total_matched":1,"total_revoked":1,"total_skipped":0,"total_failed":0,"items":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"title":"not found"}`)
		}
	}
}

func newCRLFixture(t *testing.T, next time.Time) (*crlServer, *httptest.Server, string) {
	t.Helper()
	root, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "Issuing", MaxPathLen: 0, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	s := &crlServer{ca: root, listed: []map[string]any{
		{"id": "c-active", "serial": "00ab01", "subject": "CN=a.example.test", "issuer": "CN=Issuing", "status": "active"},
		{"id": "c-done", "serial": "ab02", "subject": "CN=b.example.test", "issuer": "CN=Issuing", "status": "revoked"},
		// Another CA gave out the same numbers.
		{"id": "c-other", "serial": "ab01", "subject": "CN=c.example.test", "issuer": "CN=Another issuer", "status": "active"},
	}}
	srv := httptest.NewServer(s.handler(t))
	t.Cleanup(srv.Close)
	now := time.Now()
	der, err := root.CreateCRL([]cryptoca.RevokedSerial{
		{Serial: "ab01", RevokedAt: now.Add(-time.Hour), Reason: 1},
		{Serial: "ab02", RevokedAt: now.Add(-time.Hour), Reason: 4},
		{Serial: "ffee", RevokedAt: now.Add(-time.Hour), Reason: 0},
	}, 9, now.Add(-2*time.Hour), next)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "last.crl")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	return s, srv, path
}

func TestRevocationCompareListsWhatTheCRLRevokesAndTrstctlLost(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	code, stdout, stderr := run(t, []string{"revocation", "compare", "--crl", path}, env, "")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"CRL number 9", "3 serial numbers revoked", "serial ab01", "certificate c-active", "keyCompromise", "unknown to trstctl", "ffee", "--apply"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "c-done") || strings.Contains(stdout, "c-other") || len(s.revoked) != 0 {
		t.Fatalf("a certificate that is revoked, or that another CA issued, was listed, or something changed:\n%s", stdout)
	}
}

func TestRevocationCompareApplyRevokesEachOnceWithTheOriginalReason(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	for i := 0; i < 2; i++ {
		if code, _, stderr := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, ""); code != 0 {
			t.Fatalf("run %d: exit %d: %s", i, code, stderr)
		}
	}
	if len(s.revoked) != 2 || s.revoked[0]["reason"] != "keyCompromise" {
		t.Fatalf("revocations = %v", s.revoked)
	}
	if ids, _ := s.revoked[0]["certificate_ids"].([]any); len(ids) != 1 || ids[0] != "c-active" {
		t.Fatalf("certificate ids = %v", s.revoked[0]["certificate_ids"])
	}
	if s.keys[0] == "" || s.keys[0] != s.keys[1] {
		t.Fatalf("a repeated run must send the same idempotency key, got %q and %q", s.keys[0], s.keys[1])
	}
}

func TestRevocationCompareCountsAnExpiredCRLAsEvidence(t *testing.T) {
	_, srv, path := newCRLFixture(t, time.Now().Add(-time.Hour))
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	code, stdout, stderr := run(t, []string{"revocation", "compare", "--crl", path}, env, "")
	if code != 0 || !strings.Contains(stderr, "expired") || !strings.Contains(stdout, "serial ab01") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
}

func TestRevocationCompareRefusesACRLOfAnotherCA(t *testing.T) {
	_, srv, _ := newCRLFixture(t, time.Now().Add(time.Hour))
	other, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "Another", MaxPathLen: 0, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	der, err := other.CreateCRL(nil, 1, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "other.crl")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	code, _, stderr := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, "")
	if code == 0 || !strings.Contains(stderr, "CN=Another") || !strings.Contains(stderr, "holds no certificate of that CA") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}
