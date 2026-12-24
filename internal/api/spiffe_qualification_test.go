// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

const spiffeQualificationTenant = "11111111-1111-4111-8111-111111111111"

func TestSPIFFEQualificationIsTenantScopedEffectFreeAndExact(t *testing.T) {
	var calls int
	var seenTenant string
	handler := api.New(nil, nil, nil,
		api.WithInsecureHeaderResolver(),
		api.WithSPIFFEQualificationPosture(func(_ context.Context, tenantID string) api.SPIFFERuntimePosture {
			calls++
			seenTenant = tenantID
			return api.SPIFFERuntimePosture{
				Configured: true, Served: true, Activated: true, TenantBound: true,
				TrustDomain: "workloads.example.test", SocketURI: "unix:///run/trstctl-spiffe/workload.sock",
				SocketReady: true, SocketOwnerOnly: true, SocketMode: "Srwx------",
				RegistrationEntryCount: 1, IssuingPathReady: true, BulkheadReady: true,
				LocalSocketDeprecated: true,
				HybridSVIDs:           true,
				SupportedOperations:   []string{"FetchX509SVID", "FetchX509Bundles", "FetchJWTSVID", "FetchJWTBundles", "ValidateJWTSVID"},
			}
		}),
	)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protocols/spiffe/qualification", nil)
	req.Header.Set("X-Tenant-ID", spiffeQualificationTenant)
	req.Header.Set("X-Subject", "operator-a")
	req.Header.Set("X-Roles", "admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("SPIFFE qualification status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got api.SPIFFEQualification
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode SPIFFE qualification: %v", err)
	}
	if calls != 1 || seenTenant != spiffeQualificationTenant {
		t.Fatalf("posture source calls=%d tenant=%q, want one call for authenticated tenant", calls, seenTenant)
	}
	if !got.Ready || !got.EffectFree || got.TrustDomain != "workloads.example.test" || got.Transport != "unix" {
		t.Fatalf("SPIFFE qualification=%+v, want exact ready UDS plan", got)
	}
	if got.SocketURI != "unix:///run/trstctl-spiffe/workload.sock" || got.RegistrationEntryCount != 1 || !got.LocalSocketDeprecated {
		t.Fatalf("SPIFFE runtime facts=%+v, want exact served posture", got)
	}
	if !got.HybridSVIDs || !strings.Contains(got.ClientBoundary, "go-spiffe v2.8.1 rejects") {
		t.Fatalf("hybrid wire compatibility was not disclosed: %+v", got)
	}
	if len(got.Checks) != 9 || len(got.Blockers) != 0 || len(got.Proof) < 3 || len(got.SupportedOperations) != 5 {
		t.Fatalf("SPIFFE qualification checks=%d blockers=%v proof=%v operations=%v", len(got.Checks), got.Blockers, got.Proof, got.SupportedOperations)
	}
	if len(got.PreviewWrites) != 0 || len(got.PreviewExternalEffects) != 0 || len(got.PreviewSignerCalls) != 0 {
		t.Fatalf("qualification claimed effects: writes=%v external=%v signer=%v", got.PreviewWrites, got.PreviewExternalEffects, got.PreviewSignerCalls)
	}
	body := strings.ToLower(rec.Body.String())
	for _, forbidden := range []string{"private_key", "jwt_svid", "x509_svid", "bundle_pem", "certificate_der", "token", "selector_value", "key_bytes", "secret"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("qualification exposed forbidden field %q: %s", forbidden, rec.Body.String())
		}
	}
}

// The console reads the host agents when its page opens, so this is a plain read, and it names
// nothing of a workload API that is not bound to the caller's tenant.
func TestSPIFFEHostsIsAReadOfTheTenantsOwnHosts(t *testing.T) {
	bound := true
	handler := api.New(nil, nil, nil,
		api.WithInsecureHeaderResolver(),
		api.WithSPIFFEQualificationPosture(func(context.Context, string) api.SPIFFERuntimePosture {
			return api.SPIFFERuntimePosture{TenantBound: bound, HostEntries: []api.SPIFFEHostEntry{
				{SPIFFEID: "spiffe://workloads.example.test/worker", Agent: "host-a", AgentServing: true},
				{SPIFFEID: "spiffe://workloads.example.test/batch", Agent: "host-b"},
			}}
		}),
	)
	for _, tc := range []struct {
		bound            bool
		serving, entries int
	}{{true, 1, 2}, {false, 0, 0}} {
		bound = tc.bound
		req := httptest.NewRequest(http.MethodGet, "/api/v1/protocols/spiffe/hosts", nil)
		req.Header.Set("X-Tenant-ID", spiffeQualificationTenant)
		req.Header.Set("X-Subject", "operator-a")
		req.Header.Set("X-Roles", "admin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var got api.SPIFFEHosts
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.HostEntries == nil {
			t.Fatalf("status=%d body=%s, want the hosts", rec.Code, rec.Body.String())
		}
		if got.HostAgentsServing != tc.serving || len(got.HostEntries) != tc.entries {
			t.Errorf("bound=%v: %+v, want %d serving and %d entries", tc.bound, got, tc.serving, tc.entries)
		}
	}
}

func TestSPIFFEQualificationFailsClosedAndNamesEveryBlockedGate(t *testing.T) {
	handler := api.New(nil, nil, nil,
		api.WithInsecureHeaderResolver(),
		api.WithSPIFFEQualificationPosture(func(context.Context, string) api.SPIFFERuntimePosture {
			return api.SPIFFERuntimePosture{Configured: true, TrustDomain: "workloads.example.test", SocketURI: "unix:///run/trstctl-spiffe/workload.sock"}
		}),
	)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protocols/spiffe/qualification", nil)
	req.Header.Set("X-Tenant-ID", spiffeQualificationTenant)
	req.Header.Set("X-Subject", "operator-a")
	req.Header.Set("X-Roles", "admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("blocked SPIFFE qualification status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got api.SPIFFEQualification
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode blocked SPIFFE qualification: %v", err)
	}
	if got.Ready || !got.EffectFree || len(got.Blockers) < 7 {
		t.Fatalf("blocked SPIFFE qualification=%+v, want effect-free fail-closed result", got)
	}
	for _, check := range got.Checks {
		if !check.Passed && strings.TrimSpace(check.Recovery) == "" {
			t.Errorf("failed check %q has no recovery action", check.ID)
		}
	}
}

func TestSPIFFEQualificationRedactsUnboundPosture(t *testing.T) {
	handler := api.New(nil, nil, nil,
		api.WithInsecureHeaderResolver(),
		api.WithSPIFFEQualificationPosture(func(context.Context, string) api.SPIFFERuntimePosture {
			return api.SPIFFERuntimePosture{
				Configured: true, Served: true, Activated: true, TenantBound: false,
				TrustDomain: "another.example.test", SocketURI: "unix:///private/other.sock",
				SocketReady: true, SocketOwnerOnly: true, SocketMode: "Srwx------",
				RegistrationEntryCount: 9, IssuingPathReady: true, BulkheadReady: true,
				LocalWorkloadsServed: true, HybridSVIDs: true, SupportedOperations: []string{"FetchX509SVID"},
			}
		}),
	)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protocols/spiffe/qualification", nil)
	req.Header.Set("X-Tenant-ID", spiffeQualificationTenant)
	req.Header.Set("X-Subject", "operator-a")
	req.Header.Set("X-Roles", "admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var got api.SPIFFEQualification
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("expected a readable qualification, got %d", rec.Code)
	}
	if got.Ready || !got.EffectFree || got.TrustDomain != "" || got.SocketURI != "" || got.SocketMode != "" ||
		got.RegistrationEntryCount != 0 || got.LocalWorkloadsServed || got.HybridSVIDs || got.SupportedOperations == nil || len(got.SupportedOperations) > 0 {
		t.Fatal("unbound qualification disclosed tenant configuration or advertised unavailable operations")
	}
	for _, c := range got.Checks {
		if c.Passed {
			t.Errorf("unbound tenant received a positive result for %s", c.ID)
		}
	}
	if len(got.Checks) != 9 || len(got.Blockers) != 9 {
		t.Fatal("missing blocked checks for unbound tenant")
	}
}

func TestSPIFFEQualificationRouteIsRegisteredReadOnlyAndAuthenticated(t *testing.T) {
	var found bool
	for _, route := range api.New(nil, nil, nil).Routes() {
		if route.Method == http.MethodPost && route.Path == "/api/v1/protocols/spiffe/qualification" {
			found = true
			if route.Mutation {
				t.Fatal("SPIFFE qualification is marked as a mutation; read-only review must not require idempotency or authorize writes")
			}
		}
	}
	if !found {
		t.Fatal("SPIFFE qualification route is not registered")
	}

	handler := api.New(nil, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protocols/spiffe/qualification", nil)
	req.Header.Set("X-Tenant-ID", spiffeQualificationTenant)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated SPIFFE qualification status=%d, want 401; body=%s", rec.Code, rec.Body.String())
	}
}
