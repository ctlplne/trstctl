// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/k8s"
)

// C-05: a Certificate in a namespace whose Secrets the controller's RBAC does
// not allow was dropped with no log and no status. Its Ready condition now
// says SecretAccessDenied with the grant that fixes it, the controller logs
// it, and a repeat of the same failure writes nothing more.
func TestNativeCertificateSecretAccessDenialIsReported(t *testing.T) {
	signer, _ := caSigner(t)
	api := newFakeIssuerAPI()
	api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
	api.certificates = []map[string]any{trstctlCertificate("web", "payments", "web-tls")}
	inner := api.handler()
	var mu sync.Mutex
	statusWrites := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/secrets") {
			http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/status") && strings.Contains(r.URL.Path, "/certificates/") {
			mu.Lock()
			statusWrites++
			mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	var logged []string
	controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), signer, "trstctl.com").
		WithLogger(func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	result, _ := controller.Reconcile(context.Background(), "apps")
	if report := result.PostureReport("sha256:"+strings.Repeat("a", 64), time.Minute).NativeCertificates; report.Complete || report.FailureCode != "reconcile_failed" ||
		len(report.Resources) != 1 || report.Resources[0].State != "failed" || report.Resources[0].Reason != "secret_access_denied" {
		t.Fatalf("the control plane is told %+v about the certificate", report)
	}

	status := api.certificateStatus["web"]
	st, _ := status["status"].(map[string]any)
	conds, _ := st["conditions"].([]any)
	var ready map[string]any
	for _, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" {
			ready = m
		}
	}
	if ready == nil || ready["status"] != "False" || ready["reason"] != "SecretAccessDenied" ||
		!strings.Contains(fmt.Sprint(ready["message"]), "Bind a Role in namespace payments") {
		t.Fatalf("Ready condition = %v", ready)
	}
	if len(logged) == 0 || !strings.Contains(logged[0], "payments/web not issued (SecretAccessDenied)") {
		t.Fatalf("controller log = %q", logged)
	}

	// The same failure again: the condition already says so, so no new write.
	api.certificates = []map[string]any{status}
	mu.Lock()
	before := statusWrites
	mu.Unlock()
	_, _ = controller.Reconcile(context.Background(), "apps")
	mu.Lock()
	after := statusWrites
	mu.Unlock()
	if after != before {
		t.Fatalf("a repeated failure wrote the status again (%d -> %d writes)", before, after)
	}
}
