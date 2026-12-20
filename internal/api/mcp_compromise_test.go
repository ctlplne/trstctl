// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

type mcpReportSigner struct {
	ComplianceEvidenceService
	ComplianceScheduledSigner
	key []byte
}

func (s *mcpReportSigner) ScheduledVerificationKeyDER() []byte { return s.key }

func TestMCPCompromiseCatalogTracksConnectorGrantsAndJobKinds(t *testing.T) {
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	jobs := map[string]bool{}
	signer := &mcpReportSigner{}
	a := New(nil, nil, &orchestrator.Orchestrator{}, WithInsecureHeaderResolver(),
		WithAISurface(AISurfaceBackend{MCPWriteTools: true}), WithABACDenyOverlay(rule, nil, nil),
		WithAgentJobClaimability(func(kind string) bool { return jobs[kind] }), WithComplianceEvidence(signer))
	list := func() mcpToolsResponse {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools", nil)
		r.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		r.Header.Set("X-Subject", "incident-commander")
		r.Header.Set("X-Roles", "admin")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, r)
		var out mcpToolsResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("catalog status %d", rec.Code)
		}
		return out
	}
	check := func(expect map[string]bool) {
		t.Helper()
		out := list()
		for name, want := range expect {
			n := "rest_" + name
			if got := slices.Contains(out.Tools, n); got != want || (out.Descriptions[n] != "") != want || (out.Impact[n] != "") != want {
				t.Errorf("%s visible=%v, want %v with consistent metadata", n, got, want)
			}
		}
	}
	// A disconnected host must not make retained evidence disappear.
	check(map[string]bool{
		"read_key_compromise": true, "preview_key_compromise": false, "execute_key_compromise": false,
		"preview_endpoint_containment": false, "contain_endpoint": false, "preview_endpoint_purge": false, "purge_endpoint": false,
		"get_report_signing_key": false,
	})
	jobs["endpoint.contain"] = true
	signer.key = []byte{1, 2, 3}
	check(map[string]bool{
		"read_key_compromise": true, "preview_key_compromise": true, "execute_key_compromise": true, "retry_key_compromise_effect": true,
		"preview_endpoint_containment": true, "contain_endpoint": true, "preview_endpoint_purge": false, "purge_endpoint": false,
		"get_report_signing_key": true,
	})
	jobs["endpoint.purge"] = true
	for _, denied := range []authz.Permission{authz.ConnectorsRead, authz.IdentitiesRead, authz.IdentitiesWrite, authz.ConnectorsWrite} {
		rule.denyReasons[string(denied)] = "test denial"
		reads := denied != authz.ConnectorsRead && denied != authz.IdentitiesRead
		writes := denied != authz.ConnectorsWrite && denied != authz.IdentitiesWrite
		check(map[string]bool{
			"read_key_compromise": reads, "preview_key_compromise": writes,
			"execute_key_compromise": writes, "retry_key_compromise_effect": writes,
			"preview_endpoint_purge": denied != authz.ConnectorsWrite, "purge_endpoint": denied != authz.ConnectorsWrite,
		})
		delete(rule.denyReasons, string(denied))
	}
	delete(jobs, "endpoint.contain")
	check(map[string]bool{"preview_key_compromise": false, "preview_endpoint_containment": false, "preview_endpoint_purge": true, "read_key_compromise": true})
}
