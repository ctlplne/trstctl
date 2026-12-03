// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/crypto"
)

type c0315Service struct{ tenant string }

func (s c0315Service) BreakglassConfiguration() BreakglassConfiguration {
	return BreakglassConfiguration{TenantID: s.tenant, ApprovalThreshold: 3, ConfiguredOperatorCount: 5}
}

func (c0315Service) StartBreakglassIssueCeremony(context.Context, string, breakglass.EmergencyRequest, time.Duration) (BreakglassCeremony, error) {
	return BreakglassCeremony{}, nil
}

func (c0315Service) IssueBreakglass(context.Context, string, breakglass.EmergencyRequest, time.Duration) (breakglass.Bundle, int, error) {
	return breakglass.Bundle{}, 0, nil
}

// TestC0315BreakglassPreviewHidesRosterFromOtherTenants proves a tenant other
// than the one the deployment's break-glass custody serves sees ready:false and
// neither the quorum threshold nor the operator count.
func TestC0315BreakglassPreviewHidesRosterFromOtherTenants(t *testing.T) {
	const owner, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "recovery.example.test", DNSNames: []string{"recovery.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	svc := c0315Service{tenant: owner}
	handler := New(nil, nil, nil, WithInsecureHeaderResolver(), WithBreakglassCeremonies(svc), WithBreakglassIssuer(svc))
	body, _ := json.Marshal(breakglassIssueRequest{RequestID: "bg-1", Subject: "recovery.example.test", CSRDer: csr, Reason: "test", TTLSeconds: 900})
	preview := func(tenant string) BreakglassIssuePlanPreview {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/breakglass/issue-ceremonies/preview", bytes.NewReader(body))
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Subject", "issuer")
		req.Header.Set("X-Roles", "admin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("preview for %s = %d: %s", tenant, rec.Code, rec.Body.String())
		}
		var out BreakglassIssuePlanPreview
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := preview(owner); !got.Ready || got.ApprovalThreshold != 3 || got.ConfiguredOperatorCount != 5 {
		t.Fatalf("owning tenant preview = ready %v threshold %d operators %d", got.Ready, got.ApprovalThreshold, got.ConfiguredOperatorCount)
	}
	if got := preview(other); got.Ready || got.ApprovalThreshold != 0 || got.ConfiguredOperatorCount != 0 {
		t.Fatalf("other tenant preview = ready %v threshold %d operators %d", got.Ready, got.ApprovalThreshold, got.ConfiguredOperatorCount)
	}
}
