// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/k8s"
)

// c0253Original is base64 of the word "original": the victim Secret's
// placeholder content, not key material.
const c0253Original = "b3JpZ2luYWw="

// TestC0253UnwritableSecretNamespaceNeverReachesTheCA pins that a native
// Certificate in a namespace whose Secrets the agent may not touch is refused
// before any key is generated or any certificate is requested.
func TestC0253UnwritableSecretNamespaceNeverReachesTheCA(t *testing.T) {
	baseSigner, _ := caSigner(t)
	var signed atomic.Int64
	signer := k8s.SignerFunc(func(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		signed.Add(1)
		return baseSigner.Sign(ctx, csrDER, ttl)
	})
	api := newFakeIssuerAPI()
	api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
	api.certificates = []map[string]any{trstctlCertificate("web", "payments", "web-tls")}
	inner := api.handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/secrets") {
			http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), signer, "trstctl.com")
	_, _ = controller.Reconcile(context.Background(), "apps")
	if got := signed.Load(); got != 0 {
		t.Fatalf("the CA signed %d certificates for a Secret the agent cannot write", got)
	}
}

// TestC0254CertificateCannotAdoptAnotherSecret pins that a Certificate naming
// an existing Secret it neither owns nor previously wrote is refused, with the
// Secret untouched and nothing signed.
func TestC0254CertificateCannotAdoptAnotherSecret(t *testing.T) {
	baseSigner, _ := caSigner(t)
	var signed atomic.Int64
	signer := k8s.SignerFunc(func(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		signed.Add(1)
		return baseSigner.Sign(ctx, csrDER, ttl)
	})
	api := newFakeIssuerAPI()
	api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
	api.certificates = []map[string]any{trstctlCertificate("web", "apps", "victim-tls")}
	api.secrets["victim-tls"] = map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
		"metadata": map[string]any{"name": "victim-tls", "namespace": "apps", "resourceVersion": "5"},
		"data":     map[string]any{"tls.crt": c0253Original, "tls.key": c0253Original},
	}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()
	controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), signer, "trstctl.com")
	if _, err := controller.Reconcile(context.Background(), "apps"); err == nil {
		t.Fatal("Reconcile accepted a Certificate that names another workload's Secret")
	}
	if got := signed.Load(); got != 0 {
		t.Fatalf("the CA signed %d certificates for a Secret the Certificate does not own", got)
	}
	if data, _ := api.secrets["victim-tls"]["data"].(map[string]any); data["tls.crt"] != c0253Original {
		t.Fatal("the existing Secret was overwritten")
	}
}

// TestC0253RetryReusesIssuedCertificate pins that a retry after a failed
// status update delivers the certificate already issued for the generation
// instead of asking the CA for another one.
func TestC0253RetryReusesIssuedCertificate(t *testing.T) {
	baseSigner, _ := caSigner(t)
	var signed atomic.Int64
	signer := k8s.SignerFunc(func(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		signed.Add(1)
		return baseSigner.Sign(ctx, csrDER, ttl)
	})
	api := newFakeIssuerAPI()
	api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
	api.certificates = []map[string]any{trstctlCertificate("web", "apps", "web-tls")}
	inner := api.handler()
	var failures atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/certificates/") && strings.HasSuffix(r.URL.Path, "/status") && failures.Add(1) == 1 {
			http.Error(w, `{"kind":"Status","code":500}`, http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/secrets/") {
			r.Method = http.MethodPut // the shared fake stores a full object on PUT
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), signer, "trstctl.com")
	if _, err := controller.Reconcile(context.Background(), "apps"); err == nil {
		t.Fatal("first Reconcile hid the failed status update")
	}
	if _, err := controller.Reconcile(context.Background(), "apps"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := signed.Load(); got != 1 {
		t.Fatalf("the CA signed %d certificates across the retry, want 1", got)
	}
}
