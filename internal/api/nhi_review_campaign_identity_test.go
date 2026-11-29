// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestReviewCampaignIDIsServerAssigned(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	principal := authz.Principal{TenantID: tenant, Subject: "reviewer", Grants: []authz.Grant{{
		Role:  authz.Role{Name: "review", Permissions: []authz.Permission{authz.AccessWrite}},
		Scope: authz.Scope{TenantID: tenant},
	}}}
	srv := httptest.NewServer(api.New(nil, orchestrator.NewMemoryIdempotency(), nil,
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil })))
	defer srv.Close()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/access/reviews", strings.NewReader(`{"id":"`+uuid.NewString()+`","name":"Quarterly access review","items":[{"nhi_id":"identity","nhi_kind":"workload","resource":"database","entitlement":"read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", uuid.NewString())
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "server") {
		t.Fatalf("client-supplied campaign ID = %d %s, want 400 naming the server assignment", resp.StatusCode, body)
	}

	doc := fetchSpec(t)
	schemas := asMap(asMap(doc["components"])["schemas"])
	request := asMap(schemas["NHIReviewCampaignStartRequest"])
	properties := asMap(request["properties"])
	if _, present := properties["id"]; present {
		t.Fatal("public review campaign request still names a client-supplied ID")
	}
}
