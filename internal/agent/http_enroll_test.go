// SPDX-License-Identifier: BUSL-1.1

package agent_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestAgentBootstrapRejectsPlainHTTP(t *testing.T) {
	a, closeServer := newHTTPBootstrapAgent(t)
	defer closeServer()

	err := a.Bootstrap(context.Background())
	if err == nil {
		t.Fatal("bootstrap over plaintext HTTP succeeded")
	}
	if !strings.Contains(err.Error(), "https") {
		t.Fatalf("bootstrap error = %v, want HTTPS rejection", err)
	}
}

func TestAgentBootstrapAllowsExplicitLoopbackDevHTTP(t *testing.T) {
	authority, token := newBootstrapAuthority(t)
	hsrv := httptest.NewServer(enroll.Handler(authority))
	t.Cleanup(hsrv.Close)

	a := newBootstrapAgent(t, token, authority.CABundlePEM(), agent.NewHTTPEnroller(hsrv.URL, nil, agent.WithLoopbackDevHTTP()))
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap over explicit loopback-dev HTTP: %v", err)
	}
	if a.CertificateSerial() == "" {
		t.Error("agent has no certificate after explicit loopback-dev bootstrap")
	}
}

// A refused enrollment printed "enrollment failed (status 409):" and nothing more, so the
// operator could not see that the agent's old certificate had to be revoked first.
func TestRefusedEnrollmentSaysWhy(t *testing.T) {
	for _, tc := range []struct{ name, contentType, body, want string }{
		{"problem", "application/problem+json", `{"type":"about:blank","title":"Conflict","status":409,"detail":"revoke its certificate first"}`, "(status 409): revoke its certificate first"},
		{"plain error", "application/json", `{"error":"token already used"}`, "(status 409): token already used"},
		{"proxy", "text/html", `<html>busy</html>`, "(status 409): Conflict"},
		{"empty problem", "application/problem+json", `{}`, "(status 409): Conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(server.Close)
			_, err := agent.NewHTTPEnroller(server.URL, nil, agent.WithLoopbackDevHTTP()).EnrollBootstrap(t.Context(), []byte("fixture-token"), []byte("fixture-csr"))
			if err == nil || !strings.HasSuffix(err.Error(), tc.want) {
				t.Fatalf("refused enrollment = %v, want it to end with %q", err, tc.want)
			}
		})
	}
}

func TestLoopbackEnrollmentWaitsForBoundedCertificateCommit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(5250 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"certificate":"certificate-ready"}`))
	}))
	t.Cleanup(server.Close)

	enroller := agent.NewHTTPEnroller(server.URL, nil, agent.WithLoopbackDevHTTP())
	certificate, err := enroller.EnrollBootstrap(t.Context(), []byte("fixture-token"), []byte("fixture-csr"))
	if err != nil {
		t.Fatalf("bounded loopback enrollment: %v", err)
	}
	if string(certificate) != "certificate-ready" {
		t.Fatalf("certificate = %q, want completed response", certificate)
	}
}

func TestAgentBootstrapPinsCABundle(t *testing.T) {
	authority, token := newBootstrapAuthority(t)
	enrollURL, trustPEM := newHTTPSEnrollServer(t, enroll.Handler(authority))

	a := newBootstrapAgent(t, token, authority.CABundlePEM(), agent.NewHTTPEnroller(enrollURL, pinnedClientFromPEM(t, trustPEM)))
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap over pinned HTTPS: %v", err)
	}
	if a.CertificateSerial() == "" {
		t.Error("agent has no certificate after pinned HTTPS bootstrap")
	}
}

func TestEnrollmentURLNormalization(t *testing.T) {
	cases := []struct {
		name     string
		suffix   string
		wantPath string
	}{
		{name: "origin", wantPath: "/enroll/bootstrap"},
		{name: "origin trailing slash", suffix: "/", wantPath: "/enroll/bootstrap"},
		{name: "legacy enroll base", suffix: "/enroll", wantPath: "/enroll/bootstrap"},
		{name: "legacy enroll base trailing slash", suffix: "/enroll/", wantPath: "/enroll/bootstrap"},
		{name: "complete bootstrap endpoint", suffix: "/enroll/bootstrap", wantPath: "/enroll/bootstrap"},
		{name: "path prefix", suffix: "/edge", wantPath: "/edge/enroll/bootstrap"},
		{name: "path prefix with legacy enroll base", suffix: "/edge/enroll", wantPath: "/edge/enroll/bootstrap"},
		{name: "path prefix with complete bootstrap endpoint", suffix: "/edge/enroll/bootstrap", wantPath: "/edge/enroll/bootstrap"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			enrollURL, trustPEM := newHTTPSEnrollServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"certificate":"pem"}`))
			}))

			enroller := agent.NewHTTPEnroller(enrollURL+tc.suffix, pinnedClientFromPEM(t, trustPEM))
			if _, err := enroller.EnrollBootstrap(context.Background(), []byte("tok"), []byte("csr")); err != nil {
				t.Fatalf("EnrollBootstrap: %v", err)
			}
			if gotPath != tc.wantPath {
				t.Fatalf("request path = %q, want %q", gotPath, tc.wantPath)
			}
		})
	}
}

func TestAgentBootstrapRejectsWrongCA(t *testing.T) {
	authority, token := newBootstrapAuthority(t)
	enrollURL, _ := newHTTPSEnrollServer(t, enroll.Handler(authority))
	wrongCA, err := mtls.SelfSignedServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	a := newBootstrapAgent(t, token, authority.CABundlePEM(), agent.NewHTTPEnroller(enrollURL, pinnedClientFromPEM(t, wrongCA.TrustPEM)))
	if err := a.Bootstrap(context.Background()); err == nil {
		t.Fatal("bootstrap succeeded with a client pinned to the wrong CA")
	}
}

func newHTTPBootstrapAgent(t *testing.T) (*agent.Agent, func()) {
	t.Helper()
	authority, token := newBootstrapAuthority(t)
	hsrv := httptest.NewServer(enroll.Handler(authority))
	return newBootstrapAgent(t, token, authority.CABundlePEM(), agent.NewHTTPEnroller(hsrv.URL, hsrv.Client())), hsrv.Close
}

func newBootstrapAuthority(t *testing.T) (*enroll.Authority, []byte) {
	t.Helper()
	authority, err := enroll.NewAuthority("cp", enroll.NewMemoryTokenStore())
	if err != nil {
		t.Fatal(err)
	}
	token, err := authority.IssueBootstrapToken(context.Background(), "11111111-1111-1111-1111-111111111111", "")
	if err != nil {
		t.Fatal(err)
	}
	return authority, token
}

func newBootstrapAgent(t *testing.T, token []byte, caPEM []byte, enroller agent.Enroller) *agent.Agent {
	t.Helper()
	dir := t.TempDir()
	return agent.New(agent.Config{
		CommonName: "agent-http", BootstrapToken: append([]byte(nil), token...),
		KeyPath: filepath.Join(dir, "a.key"), CertPath: filepath.Join(dir, "a.crt"),
		ServerName: "localhost", ServerCAPEM: caPEM, RefreshBefore: time.Hour,
	}, enroller)
}

func newHTTPSEnrollServer(t *testing.T, handler http.Handler) (string, []byte) {
	t.Helper()
	cert, err := mtls.SelfSignedServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler} // #nosec G112 -- local test listener owned and torn down by the test (CWE-400)
	errc := make(chan error, 1)
	go func() {
		errc <- cert.ServeHTTPS(srv, ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-errc; err != nil && err != http.ErrServerClosed {
			t.Fatalf("https enrollment server: %v", err)
		}
	})
	return "https://" + ln.Addr().String(), cert.TrustPEM
}

func pinnedClientFromPEM(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	tr, err := mtls.HTTPTransport(caPEM)
	if err != nil {
		t.Fatalf("build pinned test client: %v", err)
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}
