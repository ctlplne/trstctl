// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A status that lost against another write is stored on the object as it is now. The
// certificate had been issued and its Secret written, and the controller still marked it
// not Ready and logged that it was not issued.
func TestAnIssuedCertificateSurvivesAConflictingWrite(t *testing.T) {
	ca, err := mtls.NewCA("conflict CA")
	if err != nil {
		t.Fatal(err)
	}
	api := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets)
	inner := api.handler()
	var statusWrites, signatures atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/certificates/web/status") && statusWrites.Add(1) == 1 {
			api.mutate(resCertificates, "apps", "web", func(obj map[string]any) {
				fakeMeta(obj)["labels"] = map[string]any{"team": "payments"}
			})
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(_ context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		signatures.Add(1)
		return ca.SignClientCSR(csrDER, ttl)
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, false, "apps"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logged []string
	controller.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, fmt.Sprintf(format, args...))
	}
	api.seed(resClusterIssuers, map[string]any{"metadata": map[string]any{"name": "platform"}, "spec": map[string]any{"signerURL": runSignerURL}})
	api.seed(resCertificates, map[string]any{
		"metadata": map[string]any{"name": "web", "namespace": "apps"},
		"spec": map[string]any{"secretName": "web-tls", "dnsNames": []any{"web.apps.svc"},
			"issuerRef": map[string]any{"name": "platform", "kind": "ClusterIssuer", "group": DefaultIssuerGroup}},
	})
	if _, err := controller.Reconcile(t.Context(), "apps"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	obj, _ := api.get(resCertificates, "apps", "web")
	labels, _ := fakeMeta(obj)["labels"].(map[string]any)
	if !isReady(obj) || labels["team"] != "payments" {
		t.Fatalf("after the conflict the Certificate reads %v with labels %v", obj["status"], labels)
	}
	if statusWrites.Load() != 2 || signatures.Load() != 1 || len(logged) != 0 {
		t.Fatalf("status writes = %d, signatures = %d, log = %q; want the refused write, its repetition and silence", statusWrites.Load(), signatures.Load(), logged)
	}
}

// A lifetime that a pod cannot keep up with stops the issuer, and its Ready condition names
// the smallest lifetime that works.
func TestAnIssuerRefusesALifetimeTooShortForMountedSecrets(t *testing.T) {
	c := &IssuerController{signerURL: "https://trstctl.test/api/v1/issue"}
	issuer := func(seconds float64) map[string]any {
		return map[string]any{"spec": map[string]any{"signerURL": c.signerURL, "ttlSeconds": seconds}}
	}
	for _, seconds := range []float64{1, 30, 599} {
		if _, reason := c.issuerConfig(issuer(seconds)); reason != "TTLTooShort" {
			t.Fatalf("ttlSeconds %v: reason %q, want TTLTooShort", seconds, reason)
		}
	}
	for _, seconds := range []float64{600, 7200} {
		if _, reason := c.issuerConfig(issuer(seconds)); reason != "" {
			t.Fatalf("ttlSeconds %v: reason %q, want a usable issuer", seconds, reason)
		}
	}
	condition := upsertIssuerCondition(nil, "ClusterIssuer", "TTLTooShort", ttlTooShortDetail(30), issuerConfig{})[0].(map[string]any)
	if condition["status"] != "False" || condition["reason"] != "TTLTooShort" ||
		!strings.Contains(condition["message"].(string), "ttlSeconds 30 is too short") || !strings.Contains(condition["message"].(string), "Use 600 or more") {
		t.Fatalf("condition = %v", condition)
	}
}
