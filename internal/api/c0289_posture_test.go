// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// C0289: deployment-wide aggregates are visible only to the designated operator
// tenant; another tenant's read-only caller gets coarse state without them.
func TestC0289DeploymentAggregatesAreOperatorTenantOnly(t *testing.T) {
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	lifecycle := &fakeDeploymentKEKLifecycle{
		domain: store.DeploymentKEKDomain{
			Generation: 1, WrapperKind: "pkcs11", WrapperID: "hsm-a", TenantsTotal: 7, TenantsDone: 3,
			OperationID: "op-1", OperationStatus: store.DeploymentKEKOperationRunning, Stage: store.DeploymentKEKStageSettling,
		},
		found: true,
	}
	posture := func(context.Context) (api.AgentJobPosture, error) {
		return api.AgentJobPosture{Served: true, ClaimableKinds: []string{"x"}, Queues: []api.AgentJobQueue{{Kind: "x", Pending: 9}},
			Redemptions: api.AgentJobRedemptions{Live: 4, Total: 8}}, nil
	}
	build := func(operator string) http.Handler {
		woken := 0
		_ = woken
		return api.New(nil, orchestrator.NewMemoryIdempotency(), nil,
			api.WithInsecureHeaderResolver(),
			api.WithAgentJobPosture(posture),
			api.WithDeploymentKEK(api.DeploymentKEKService{Lifecycle: lifecycle, OperatorTenantID: operator, Wake: func() {}}))
	}
	get := func(h http.Handler, tenant, path string) *httptest.ResponseRecorder {
		req := tenantDomainRequest(http.MethodGet, path, nil, "")
		req.Header.Set("X-Tenant-ID", tenant)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	h := build(otherTenant)
	rec := get(h, connectorTenantA, "/api/v1/platform/deployment-kek")
	var status api.DeploymentKEKStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("kek = %d %s", rec.Code, rec.Body.String())
	}
	if status.WrapperID != "" || status.Rotation == nil || status.Rotation.TenantsTotal != 0 || status.Rotation.TenantsDone != 0 {
		t.Fatalf("a non-operator tenant saw deployment-wide KEK figures: %+v %+v", status, status.Rotation)
	}
	rec = get(h, otherTenant, "/api/v1/platform/deployment-kek")
	status = api.DeploymentKEKStatus{}
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	if status.WrapperID != "hsm-a" || status.Rotation == nil || status.Rotation.TenantsTotal != 7 {
		t.Fatalf("the operator tenant lost its figures: %+v", status)
	}

	var jobs api.AgentJobPosture
	rec = get(h, connectorTenantA, "/api/v1/operations/jobs")
	if err := json.Unmarshal(rec.Body.Bytes(), &jobs); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("jobs = %d %s", rec.Code, rec.Body.String())
	}
	if len(jobs.Queues) != 0 || jobs.Redemptions.Live != 0 || jobs.Redemptions.Total != 0 {
		t.Fatalf("a non-operator tenant saw the global job ledger: %+v", jobs)
	}
	rec = get(h, otherTenant, "/api/v1/operations/jobs")
	jobs = api.AgentJobPosture{}
	_ = json.Unmarshal(rec.Body.Bytes(), &jobs)
	if len(jobs.Queues) != 1 || jobs.Redemptions.Live != 4 {
		t.Fatalf("the operator tenant lost its job ledger: %+v", jobs)
	}
	// With no designated operator the figures stay visible only while the
	// deployment hosts one tenant. A second tenant, or a tenant count that
	// cannot be read, withholds them.
	undesignated := func(count int, countErr error) api.AgentJobPosture {
		t.Helper()
		a := api.New(nil, orchestrator.NewMemoryIdempotency(), nil,
			api.WithInsecureHeaderResolver(),
			api.WithAgentJobPosture(posture),
			api.WithDeploymentKEK(api.DeploymentKEKService{Lifecycle: lifecycle, Wake: func() {}}))
		api.SetDeploymentTenantCountForTest(a, func(context.Context) (int, error) { return count, countErr })
		var out api.AgentJobPosture
		rec := get(a, connectorTenantA, "/api/v1/operations/jobs")
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("jobs = %d %s", rec.Code, rec.Body.String())
		}
		return out
	}
	if jobs := undesignated(1, nil); len(jobs.Queues) != 1 || jobs.Redemptions.Live != 4 {
		t.Fatalf("a single-tenant undesignated deployment hid its ledger: %+v", jobs)
	}
	if jobs := undesignated(2, nil); len(jobs.Queues) != 0 || jobs.Redemptions.Live != 0 || len(jobs.ClaimableKinds) != 1 {
		t.Fatalf("an undesignated deployment with two tenants showed the global ledger: %+v", jobs)
	}
	if jobs := undesignated(0, errors.New("registry unavailable")); len(jobs.Queues) != 0 || jobs.Redemptions.Live != 0 {
		t.Fatalf("an unreadable tenant count showed the global ledger: %+v", jobs)
	}
}

// C0292: the same signed SAML response mints one session, not one per post.
func TestC0292SAMLResponseIsAcceptedOnce(t *testing.T) {
	cfg, _ := authConfig()
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		return auth.Claims{Subject: "saml-user", Email: "saml@example.test"}, nil
	}
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
		return testTenant, []string{"viewer"}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	post := func(response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("assertion-one"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post("assertion-one"); code != http.StatusUnauthorized {
		t.Fatalf("replayed post = %d, want 401", code)
	}
	if code := post("assertion-two"); code != http.StatusFound {
		t.Fatalf("a different response = %d, want 302", code)
	}
}

// C0292: the replay record is durable, so a second replica (or a restart)
// that shares the store refuses a response another instance already accepted.
func TestC0292SAMLResponseIsRefusedByAnotherInstanceSharingTheStore(t *testing.T) {
	ctx := context.Background()
	dsn, stop := startMachineSessionPostgres(t)
	t.Cleanup(stop)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	build := func() http.Handler {
		cfg, _ := authConfig()
		cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
			return auth.Claims{Subject: "saml-user", Email: "saml@example.test"}, nil
		}
		cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
			return testTenant, []string{"viewer"}, nil
		}
		return api.New(st, orchestrator.NewMemoryIdempotency(), nil, api.WithAuth(cfg))
	}
	post := func(h http.Handler, response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post(build(), "durable-assertion"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post(build(), "durable-assertion"); code != http.StatusUnauthorized {
		t.Fatalf("replay on a second instance = %d, want 401", code)
	}
}

// C0292: the assertion ID is single-use, so a re-wrapped copy of a used
// assertion (different response bytes) is refused.
func TestC0292SAMLAssertionIDIsAcceptedOnce(t *testing.T) {
	cfg, _ := authConfig()
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		return auth.Claims{Subject: "saml-user", Email: "saml@example.test", Issuer: "idp", SAMLAssertionID: "_assertion-1"}, nil
	}
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
		return testTenant, []string{"viewer"}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	post := func(response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("wrapper-one"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post("wrapper-two"); code != http.StatusUnauthorized {
		t.Fatalf("same assertion in other bytes = %d, want 401", code)
	}
}
