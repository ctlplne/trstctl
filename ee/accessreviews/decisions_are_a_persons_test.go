// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The key of an access run, of a machine, of the server's host or of an assistant decides
// nothing, on every operation that records a decision, also with every permission.
func TestNoKeyThatIsNotAPersonsDecidesAnything(t *testing.T) {
	w := newWorld(t)
	all := []authz.Grant{{Role: authz.Role{Name: "all", Permissions: []authz.Permission{authz.Wildcard}}, Scope: authz.Scope{TenantID: w.tenant}}}
	callers := map[string]authz.Principal{
		"the key of an access run":  {Subject: "bundle-run:pat", RunID: uuid.NewString(), TokenID: uuid.NewString()},
		"a key that no person made": {Subject: "ci-runner", TokenID: uuid.NewString()},
		"a key made on the host":    {Subject: "root", TokenID: uuid.NewString(), HostOrigin: true},
		"an assistant's key":        {Subject: "assistant:chat", TokenID: uuid.NewString(), Assistant: true},
	}
	a := api.New(w.st, orchestrator.NewIdempotency(w.st), w.orch, api.WithAccessCampaigns(w.service),
		api.WithPrincipalResolver(func(r *http.Request) (authz.Principal, error) {
			p := callers[r.Header.Get("X-Test-Subject")]
			p.TenantID, p.Grants = w.tenant, all
			return p, nil
		}))
	param := regexp.MustCompile(`\{[^}]+\}`)
	walked := 0
	for _, route := range a.Routes() {
		if !route.Decision {
			continue
		}
		walked++
		for name := range callers {
			r := httptest.NewRequest(route.Method, param.ReplaceAllString(route.Path, uuid.NewString()), bytes.NewReader([]byte("{}")))
			r.Header.Set("X-Test-Subject", name)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", uuid.NewString())
			res := httptest.NewRecorder()
			a.ServeHTTP(res, r)
			body := res.Body.String()
			refused := res.Code == http.StatusForbidden && (strings.Contains(body, "a decision comes from a person") ||
				strings.Contains(body, "cannot approve") || strings.Contains(body, "assistant"))
			if !refused && route.UnavailableReason == "" && !strings.Contains(body, "service_not_attached") {
				t.Errorf("%s (%s %s): %s is answered %d %.160s", route.OperationID, route.Method, route.Path, name, res.Code, body)
			}
		}
	}
	if walked < 30 {
		t.Fatalf("only %d operations record a decision", walked)
	}
}
