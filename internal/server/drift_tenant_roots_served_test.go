// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/drift"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func tenantDriftFixture(t *testing.T) (string, string) {
	t.Helper()
	parent := t.TempDir()
	child := filepath.Join(parent, servedTestTenant)
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	return parent, child
}

func TestServedDriftRootsStayWithinTenant(t *testing.T) {
	parent := t.TempDir()
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	for _, tenant := range []string{servedTestTenant, otherTenant} {
		if err := os.Mkdir(filepath.Join(parent, tenant), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	owned := filepath.Join(parent, servedTestTenant, "leaf.pem")
	other := filepath.Join(parent, otherTenant, "leaf.pem")
	for _, path := range []string{owned, other} {
		if err := os.WriteFile(path, []byte("fixture certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.DriftRoots = []string{parent} })
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	configFor := func(path string) map[string]any {
		return map[string]any{"watched": []map[string]any{{
			"path": path, "class": "certificate", "fingerprint": drift.Fingerprint([]byte("fixture certificate")),
		}}}
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", token,
		map[string]any{"name": "owned drift", "kind": "drift", "config": configFor(owned)}); status != http.StatusOK {
		t.Fatalf("owned preview status=%d body=%s", status, body)
	}
	for _, check := range []struct {
		name, route string
	}{
		{"preview", "/api/v1/discovery/plans/preview"},
		{"create", "/api/v1/discovery/sources"},
	} {
		t.Run(check.name, func(t *testing.T) {
			status, body := secretsReqKey(t, h, http.MethodPost, check.route, token, "drift-tenant-"+check.name,
				map[string]any{"name": "other drift", "kind": "drift", "config": configFor(other)})
			if status != http.StatusBadRequest || strings.Contains(string(body), other) {
				t.Fatalf("other-tenant %s status=%d body=%s", check.name, status, body)
			}
		})
	}
	scopeConfig := configFor(owned)
	scopeConfig["scope"] = []string{filepath.Dir(other)}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", token,
		map[string]any{"name": "scoped drift", "kind": "drift", "config": scopeConfig}); status != http.StatusBadRequest || strings.Contains(string(body), filepath.Dir(other)) {
		t.Fatalf("other-tenant scope status=%d body=%s", status, body)
	}
	if h.hasEvent(t, "discovery.source.upserted") {
		t.Fatal("refused drift path created a source")
	}
	configBytes, err := json.Marshal(configFor(other))
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := issuanceDispatcher{driftRoots: []string{parent}}
	report, status, _, err := dispatcher.executeDriftDiscoveryRun(t.Context(), servedTestTenant,
		store.DiscoverySource{Kind: "drift", Config: configBytes}, projections.DiscoveryRunQueued{})
	if err != nil || status != "failed" || report.Targets != 0 {
		t.Fatalf("retained drift run status=%q targets=%d err=%v", status, report.Targets, err)
	}
}
