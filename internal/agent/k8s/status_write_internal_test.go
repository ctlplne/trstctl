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

// A lifetime that a pod cannot keep up with is allowed, and the issuer says so where an
// operator looks when certificates expire in use.
func TestAnIssuerNamesALifetimeTooShortForMountedSecrets(t *testing.T) {
	message := func(seconds int) string {
		conds := upsertIssuerCondition(nil, "ClusterIssuer", "", issuerConfig{ttlCap: time.Duration(seconds) * time.Second})
		condition := conds[0].(map[string]any)
		if condition["status"] != "True" {
			t.Fatalf("ttlSeconds %d: %v", seconds, condition)
		}
		return condition["message"].(string)
	}
	if got := message(60); !strings.Contains(got, "ttlSeconds 60 is too short") {
		t.Fatalf("message for 60 seconds = %q", got)
	}
	for _, seconds := range []int{0, 600, 7200} {
		if got := message(seconds); strings.Contains(got, "too short") {
			t.Fatalf("message for %d seconds = %q", seconds, got)
		}
	}
	// A changed lifetime changes the message, so an old Ready condition is not enough.
	obj := map[string]any{"status": map[string]any{"conditions": upsertIssuerCondition(nil, "Issuer", "", issuerConfig{})}}
	if !issuerSaysReady(obj, "Issuer", issuerConfig{}) || issuerSaysReady(obj, "Issuer", issuerConfig{ttlCap: time.Minute}) {
		t.Fatal("the Ready condition is not compared with the present lifetime")
	}
}
