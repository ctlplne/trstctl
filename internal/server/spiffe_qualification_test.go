// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

func TestServedSPIFFEQualificationIsolatesNeighbor(t *testing.T) {
	h, _, socket := servedSPIFFEWorkloadClient(t, false)
	const other = "22222222-3333-4444-8555-222222222222"
	registerServedTenantID(t, h, other, "Neighboring workload tenant")
	token := seedAPITokenWithScopes(t, h.store, other, []string{"certs:read"})
	status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/protocols/spiffe/qualification", token, nil)
	var result api.SPIFFEQualification
	if status != http.StatusOK || json.Unmarshal(raw, &result) != nil {
		t.Fatalf("expected a readable qualification for the second tenant, got %d", status)
	}
	if result.Ready || !result.EffectFree || len(result.Blockers) == 0 || len(result.SupportedOperations) > 0 ||
		result.SocketURI != "" || result.TrustDomain != "" || strings.Contains(string(raw), socket) || strings.Contains(string(raw), "served.test") {
		t.Fatal("neighboring tenant received live SPIFFE details")
	}
	own := servedSPIFFEQualificationA85(t, h)
	if !own.Ready || own.SocketURI != "unix://"+socket || own.TrustDomain != "served.test" {
		t.Fatal("bound tenant lost the live socket or its trust domain")
	}
}

func TestSPIFFEQualificationProtectsTenantSocketConfiguration(t *testing.T) {
	cfg := config.Protocols{SPIFFE: config.SPIFFEProtocol{
		Enabled: true, TrustDomain: "alpha.internal", SocketPath: "/run/private/alpha.sock", TenantID: "alpha", HybridSVIDs: true,
	}}
	source := newSPIFFEQualificationSource(nil, cfg, "fallback")
	if own := source.read(context.Background(), "alpha"); !own.TenantBound || own.TrustDomain != "alpha.internal" || own.SocketURI != "unix:///run/private/alpha.sock" || !own.HybridSVIDs {
		t.Fatalf("bound tenant lost its own setup evidence: %+v", own)
	}
	for _, tenant := range []string{"beta", "fallback", ""} {
		got := source.read(context.Background(), tenant)
		if got.Configured || got.TenantBound || got.SocketURI != "" || got.TrustDomain != "" || got.HybridSVIDs || len(got.SupportedOperations) != 0 {
			t.Errorf("tenant %q received another tenant's configuration", tenant)
		}
	}
	cfg.SPIFFE.TenantID = ""
	fallback := newSPIFFEQualificationSource(nil, cfg, "fallback")
	if got := fallback.read(context.Background(), "fallback"); !got.TenantBound || got.SocketURI != "unix:///run/private/alpha.sock" {
		t.Fatal("implicit tenant could not inspect its socket")
	}
	unbound := newSPIFFEQualificationSource(nil, cfg, "")
	if got := unbound.read(context.Background(), ""); got.TenantBound || got.SocketURI != "" || got.TrustDomain != "" {
		t.Fatal("empty tenant matched an unbound socket")
	}
}
