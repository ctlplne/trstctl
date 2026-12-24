// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func TestARouteTheServerLacksIsNotAGoneObject(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"problem.resource.not_found","detail":"This API path is unavailable. Check the HTTP method and path in /api/v1/openapi.json.","status":404}`))
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(ClientConfig{Endpoint: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.CloseSite(t.Context(), "00000000-0000-4000-8000-000000000000", true, "k")
	if err == nil || !strings.Contains(err.Error(), "older than this provider") || !strings.Contains(err.Error(), "POST /api/v1/identities/close") {
		t.Fatalf("error = %v, want the missing route and that the server is older", err)
	}
	if maybeNotFound(err) {
		t.Fatal("a route that the server lacks was taken for an object that is gone, so a refresh would drop the resource from the state")
	}
	if !maybeNotFound(&Error{StatusCode: http.StatusNotFound, Detail: "identity x was not found"}) {
		t.Fatal("a missing object is no longer reported as gone")
	}
}

func TestAReadOnlyTokenCanPlanButNotApply(t *testing.T) {
	f, _ := newFake(t)
	readOnly := false
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if readOnly && r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"the token lacks connectors:write","status":403}`))
			return
		}
		f.serve(w, r)
	}))
	t.Cleanup(gate.Close)
	runPluginTest(t, f, gate, []resource.TestStep{
		{Config: targetConfig(gate.URL, "web-1-nginx", "/etc/nginx/tls/a.crt")},
		{
			PreConfig: func() { readOnly = true },
			Config:    targetConfig(gate.URL, "web-1-nginx", "/etc/nginx/tls/a.crt"),
			PlanOnly:  true,
		},
		{
			Config:      targetConfig(gate.URL, "web-1-nginx", "/etc/nginx/tls/changed.crt"),
			ExpectError: regexp.MustCompile(`403: the token lacks connectors:write`),
		},
		{PreConfig: func() { readOnly = false }, Config: targetConfig(gate.URL, "web-1-nginx", "/etc/nginx/tls/changed.crt")},
	})
}

func TestClosingASiteThatNeedsApprovalNamesTheRequest(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: siteConfig(srv.URL, `on_destroy = "close"`)},
		{
			PreConfig:   func() { f.closeNeedsApproval = true },
			Config:      providerBlock(srv.URL),
			Destroy:     true,
			ExpectError: regexp.MustCompile(`approve request req-1`),
		},
		{PreConfig: func() { f.closeNeedsApproval = false }, Config: providerBlock(srv.URL), Destroy: true},
	})
	var keys []string
	for _, c := range f.callsTo("POST", "/api/v1/identities/close") {
		if c.Body["preview"] != true {
			keys = append(keys, c.Key)
		}
	}
	if len(keys) < 2 || keys[0] != keys[len(keys)-1] {
		t.Fatalf("the repeated close used the keys %v, want one key so that the approval covers it", keys)
	}
}
