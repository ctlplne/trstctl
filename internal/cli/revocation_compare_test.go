// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"errors"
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
	refuse  map[string]string // certificate id to the reason the server gives
	solo    bool
	waiting bool // two-person control: every revocation waits for a second person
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
			s.keys = append(s.keys, r.Header.Get("Idempotency-Key"))
			if s.waiting {
				w.WriteHeader(http.StatusForbidden)
				if s.solo {
					_, _ = io.WriteString(w, certificateSoloWaiting)
				} else {
					_, _ = io.WriteString(w, certificateSetWaiting)
				}
				return
			}
			s.revoked = append(s.revoked, req)
			items := []map[string]any{}
			ids, _ := req["certificate_ids"].([]any)
			for _, id := range ids {
				if reason := s.refuse[id.(string)]; reason != "" {
					items = append(items, map[string]any{"id": id, "status": "failed", "error": reason})
				} else {
					items = append(items, map[string]any{"id": id, "status": "revoked"})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_matched": len(items), "items": items})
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

// The server decides about each certificate by itself and answers 200. One that it refuses stays
// valid, so the command names it with the reason, counts only the others and fails. A record
// that a scan made from a copied issuer name and serial does not hide the real one.
func TestRevocationCompareApplyNamesWhatTheServerRefused(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	s.listed = append(s.listed, map[string]any{"id": "c-found", "serial": "AB01", "subject": "CN=copy.example.test", "issuer": "CN=Issuing", "status": "active"})
	s.refuse = map[string]string{"c-found": "certificate revocation is not supported for this certificate"}
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	code, stdout, stderr := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, "")
	if code == 0 {
		t.Fatal("a refused revocation ended with exit code 0")
	}
	if !strings.Contains(stderr, "c-found is still not revoked: certificate revocation is not supported") || strings.Contains(stderr, "c-active") {
		t.Fatalf("stderr = %s", stderr)
	}
	if !strings.Contains(stdout, "certificates revoked again, each with the reason in the CRL: 1") || !strings.Contains(stdout, "c-active") {
		t.Fatalf("stdout = %s", stdout)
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

// Under two-person control the revocation waits for a second person. The command says so,
// names the request, and a second run sends the same request under the same key.
func TestRevocationCompareApplyWaitsForASecondPerson(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	s.waiting = true
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	for i := 0; i < 2; i++ {
		code, _, stderr := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, "")
		if code == 0 || !strings.Contains(stderr, "wait for a second person to approve (approval request r1)") ||
			!strings.Contains(stderr, "run the same command again") {
			t.Fatalf("run %d: exit %d: %s", i, code, stderr)
		}
	}
	if len(s.keys) != 2 || s.keys[0] == "" || s.keys[0] != s.keys[1] {
		t.Fatalf("a repeated run must send the same idempotency key, got %v", s.keys)
	}
}

// The identity of a certificate that is revoked again follows it, unless another of its
// certificates is in use.
func TestRevocationCompareApplyRevokesTheIdentityWithItsCertificate(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	s.listed[0]["identity_ids"] = []string{"gone"}
	s.listed[0]["status"] = "revoked"
	s.listed = append(s.listed,
		map[string]any{"id": "c-old", "serial": "ffee", "subject": "CN=d.example.test", "issuer": "CN=Issuing", "status": "revoked", "identity_ids": []string{"renewed"}},
		map[string]any{"id": "c-new", "serial": "0c", "subject": "CN=d.example.test", "issuer": "CN=Issuing", "status": "active", "identity_ids": []string{"renewed"}})
	var moved []string
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/identities/"):
			_, _ = io.WriteString(w, `{"status":"issued"}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/identities/"):
			body, _ := io.ReadAll(r.Body)
			moved = append(moved, r.URL.Path+" "+string(body))
			_, _ = io.WriteString(w, `{}`)
		default:
			s.handler(t)(w, r)
		}
	}))
	t.Cleanup(front.Close)
	_ = srv
	env := cli.Env{Server: front.URL, Token: "tok", HTTPClient: front.Client()}
	code, stdout, stderr := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, "")
	want := `/api/v1/identities/gone/transitions {"reason":"keyCompromise","to":"revoked"}`
	if code != 0 || len(moved) != 1 || moved[0] != want || !strings.Contains(stdout, "identity revoked too") {
		t.Fatalf("exit %d moved %v\nstdout: %s\nstderr: %s", code, moved, stdout, stderr)
	}
}

// A restore can bring back an authority whose revocation was made after the
// backup. The CRL of its parent still names it: the comparison says which
// authority it is, and with --apply opens the key ceremony that revokes it.
func TestRevocationCompareNamesALostAuthorityRevocationAndOpensItsCeremony(t *testing.T) {
	root, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "Root", MaxPathLen: 1, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	lost, err := root.CreateIntermediate(cryptoca.CASpec{CommonName: "Lost Issuing", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lost.Destroy)
	now := time.Now()
	der, err := root.CreateCRL([]cryptoca.RevokedSerial{{Serial: lost.Serial(), RevokedAt: now.Add(-time.Hour), Reason: 1}}, 3,
		now.Add(-2*time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	crlPath, caPath := filepath.Join(dir, "last.crl"), filepath.Join(dir, "root.pem")
	if err := errors.Join(os.WriteFile(crlPath, der, 0o600), os.WriteFile(caPath, root.CertificatePEM(), 0o600)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var ceremonies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/certificates":
			_, _ = io.WriteString(w, `{"items":[],"next_cursor":""}`)
		case "GET /api/v1/ca/authorities":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"id": "a-lost", "common_name": "Lost Issuing",
				"status": "active", "serial": lost.Serial(), "certificate_pem": string(lost.ChainPEM())}}})
		case "POST /api/v1/ca/ceremonies":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			ceremonies = append(ceremonies, req)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"k-1","status":"pending"}`)
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	args := []string{"revocation", "compare", "--crl", crlPath, "--ca-cert", caPath}
	code, stdout, stderr := run(t, args, env, "")
	if code != 0 || !strings.Contains(stdout, "authority a-lost") || !strings.Contains(stdout, "key ceremony") ||
		strings.Contains(stdout, "unknown to trstctl") || len(ceremonies) != 0 {
		t.Fatalf("listing: exit %d, ceremonies %v: %s%s", code, ceremonies, stdout, stderr)
	}
	code, stdout, stderr = run(t, append(args, "--apply"), env, "")
	if code != 0 || len(ceremonies) != 1 || ceremonies[0]["operation"] != "revoke_ca" || ceremonies[0]["authority_id"] != "a-lost" ||
		ceremonies[0]["reason"] != "key_compromise" || !strings.Contains(stdout, "ceremonies approve k-1") {
		t.Fatalf("apply: exit %d, ceremonies %v: %s%s", code, ceremonies, stdout, stderr)
	}
}

func TestRevocationCompareShowsAvailableSingleOperatorApproval(t *testing.T) {
	s, srv, path := newCRLFixture(t, time.Now().Add(time.Hour))
	s.waiting, s.solo = true, true
	env := cli.Env{Server: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	code, _, message := run(t, []string{"revocation", "compare", "--crl", path, "--apply"}, env, "")
	if code == 0 || !strings.Contains(message, "approval request r1") || !strings.Contains(message, "--single-operator=true") || strings.Contains(message, "second person") || !strings.Contains(message, "run the same command again") {
		t.Fatalf("exit %d: %s", code, message)
	}
}
