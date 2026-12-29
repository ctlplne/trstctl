// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestMCPSecretRoutesRequireTheInstalledService(t *testing.T) {
	a := &API{orch: &orchestrator.Orchestrator{}}
	check := func(op string, want bool) {
		t.Helper()
		ok, why := a.runtimeRouteAvailability(route{opID: op}, "tenant")
		if ok != want || ok != (why == "") {
			t.Errorf("%s availability=%t (%q), want %t", op, ok, why, want)
		}
	}
	for _, enabled := range []bool{false, true} {
		if enabled {
			a.secrets = &secretsService{}
		}
		for _, op := range []string{
			"createSecretRotationSchedule", "listSecretRotationSchedules", "getSecretRotationSchedule",
			"pauseSecretRotationSchedule", "resumeSecretRotationSchedule", "retireSecretRotationSchedule",
			"previewPKISecret", "issuePKISecret", "getSecretSyncJob", "reconcileSecretSync",
			"registerDecoySecret", "createDatabaseDecoy", "retireDatabaseDecoy",
		} {
			check(op, enabled)
		}
		// These do not need a live secret backend and remain useful during an outage.
		for _, op := range []string{"listDatabaseDecoys", "listDecoySecrets", "listSecretSyncTargets"} {
			check(op, true)
		}
		check("previewSecretScan", false)
		check("scanSecrets", false)
	}
	a.secrets.be.SecretScanner = struct{ SecretScanner }{}
	check("previewSecretScan", true)
	check("scanSecrets", true)
}

func TestMCPSecretPKIHonorsAdditionalIssueGrant(t *testing.T) {
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{}), WithSecrets(SecretsBackend{}), WithABACDenyOverlay(rule, nil, nil))
	send := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		r.Header.Set("X-Subject", "test-operator")
		r.Header.Set("X-Roles", "admin")
		r.Header.Set("Content-Type", "application/json")
		if method == http.MethodPost {
			r.Header.Set("Idempotency-Key", "abac-scope-check")
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, r)
		return rec
	}
	const preview = "rest_preview_pki_secret"
	for _, denied := range []bool{false, true} {
		if denied {
			rule.denyReasons[string(authz.CertsIssue)] = "test requires certificate approval"
		}
		rec := send(http.MethodGet, "/api/v1/mcp/tools", "")
		var catalog mcpToolsResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &catalog) != nil {
			t.Fatalf("catalog HTTP %d", rec.Code)
		}
		if slices.Contains(catalog.Tools, preview) == denied || (catalog.Descriptions[preview] != "") == denied || (catalog.Impact[preview] != "") == denied {
			t.Errorf("inconsistent PKI preview visibility with denied=%v", denied)
		}
		if slices.Contains(catalog.Tools, "rest_issue_pki_secret") {
			t.Error("sensitive issuer must stay excluded")
		}
	}
	// The second grant must apply even to callers that skip tools/list.
	for _, path := range []string{"/api/v1/secrets/pki/preview", "/api/v1/secrets/pki", "/api/v1/mcp/tools/" + preview, "/v1/pki/issue/default", "/v1/pki/sign/default"} {
		rec := send(http.MethodPost, path, "{}")
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s with certs:issue denied returned %d, want 403", path, rec.Code)
		}
	}
}
