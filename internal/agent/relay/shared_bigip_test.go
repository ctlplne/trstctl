// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/native"
)

// The device replaces the whole array on PATCH. Only the second slot belongs
// to this job. The routing label deliberately differs from the profile name.
func TestSharedBIGIPRelay(t *testing.T) {
	ctx := context.Background()
	first, old, next := strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32)
	object := func(fp string) string { return connector.DeployedObjectName("payments", fp) }
	slots := []map[string]string{
		{"name": "rsa", "cert": "/Common/" + object(first) + ".crt", "key": "/Common/" + object(first) + ".key", "usage": "SERVER", "chain": "/Common/ca1.crt"},
		{"name": "ec", "cert": "/Common/" + object(old) + ".crt", "key": "/Common/" + object(old) + ".key", "usage": "SERVER", "chain": "/Common/ca2.crt"},
	}
	var mu sync.Mutex
	var patches, posts, deletes, reads int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != appliancePassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPost:
			posts++
		case http.MethodDelete:
			deletes++
		case http.MethodGet:
			if strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/") {
				_, _ = io.WriteString(w, `{"securityType":"normal"}`)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/crypto/") {
				// These certificates were delivered without issuers.
				if strings.HasSuffix(r.URL.Path, ".chain.crt") {
					w.WriteHeader(404)
				}
				return
			}
			if r.URL.Path != "/mgmt/tm/ltm/profile/client-ssl/payments" {
				t.Errorf("read wrong profile at %s", r.URL.Path)
				w.WriteHeader(404)
				return
			}
			reads++
			_ = json.NewEncoder(w).Encode(map[string]any{"certKeyChain": slots})
		case http.MethodPatch:
			var change struct {
				Chains []map[string]string `json:"certKeyChain"`
			}
			if r.URL.Path != "/mgmt/tm/ltm/profile/client-ssl/payments" || json.NewDecoder(r.Body).Decode(&change) != nil || len(change.Chains) != 2 {
				t.Error("incomplete or misdirected profile patch")
				w.WriteHeader(400)
				return
			}
			patches++
			slots = change.Chains
		default:
			t.Error("unexpected request")
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	raw := json.RawMessage(fmt.Sprintf(`{"endpoint":%q,"username":"admin","password_ref":"secret://f5","client_ssl_profile":"payments","cert_key_chain_name":"ec"}`, srv.URL))
	if _, err := native.DecodeTarget("f5", raw); err != nil {
		t.Errorf("native selection: %v", err)
	}
	intent := relay.DeployIntent{Connector: "f5", Target: "external-label", TargetConfig: raw, Fingerprint: next}
	material := relay.Material{"secret://f5": []byte(appliancePassword), "credential.cert_pem": []byte(testCertPEM), "credential.key_pem": []byte(testKeyPEM)}
	plan, err := relay.DryRun(ctx, srv.Client(), intent, material)
	if err != nil || !plan.Ready || !strings.Contains(strings.Join(plan.WouldMutate, " "), "slot ec") {
		t.Fatalf("plan did not name the selected slot, ready=%t err=%v", plan.Ready, err)
	}
	check := func(fp string, want int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if patches != want || deletes != 0 || reads == 0 || (want == 0 && posts != 0) || (want > 0 && posts != 6) {
			t.Fatalf("reads=%d posts=%d patches=%d deletes=%d", reads, posts, patches, deletes)
		}
		for i, item := range slots {
			base := object([]string{first, fp}[i])
			if item["name"] != []string{"rsa", "ec"}[i] || item["chain"] != fmt.Sprintf("/Common/ca%d.crt", i+1) || item["usage"] != "SERVER" || strings.TrimPrefix(item["cert"], "/Common/") != base+".crt" || strings.TrimPrefix(item["key"], "/Common/") != base+".key" {
				t.Fatalf("lost slot %d binding or metadata after %d patches", i, want)
			}
		}
	}
	check(old, 0)
	if _, err := relay.Execute(ctx, srv.Client(), intent, material); err != nil {
		t.Fatal(err)
	}
	check(next, 1)
	if _, err := relay.Rollback(ctx, srv.Client(), relay.RollbackIntent{Connector: "f5", Target: intent.Target, TargetConfig: raw, PredecessorFingerprint: old}, material); err != nil {
		t.Fatal(err)
	}
	check(old, 2)
	for _, fp := range []string{first, old} {
		if _, err := relay.Takedown(ctx, srv.Client(), relay.TakedownIntent{Connector: "f5", Target: intent.Target, TargetConfig: raw, Fingerprint: fp}, material); !errors.Is(err, connector.ErrTakedownObjectBound) {
			t.Fatalf("expected a binding refusal, got %v", err)
		}
		check(old, 2)
	}
}
