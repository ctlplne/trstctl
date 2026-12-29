// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Whoever held the session asks every address that a viewer, an operator and an auditor may
// ask, and nowhere finds the case, its title or the words of its notes.
func TestNoAddressTellsTheHolderOfACase(t *testing.T) {
	f := newFixture(t)
	a := api.New(f.st, orchestrator.NewIdempotency(f.st), orchestrator.NewOrchestrator(f.log, f.st, nil),
		api.WithInsecureHeaderResolver(), api.WithPAMCases(f.service), api.WithPAM(brokerRecordings{f: f}),
		api.WithEventLog(f.log), api.WithAudit(audit.NewService(f.log, nil)))
	f.server.Close()
	// An address whose service this fixture does not run stops there.
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}()
		a.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	id := f.open("sam@example.com")
	s := f.session("hank@example.com", "one")
	f.link(lead, id, s)
	f.want(200, lead, "POST", "/"+id+"/holds", nil)
	f.want(200, lead, "POST", "/"+id+"/notes", map[string]any{"body": "The jumphost was used by the contractor"})
	f.want(200, lead, "GET", "/"+id+"/timeline", nil)

	secrets := []string{id, "Outage of the orders database", "find out what happened", "jumphost"}
	param := regexp.MustCompile(`\{[^}]+\}`)
	asked := 0
	look := func(role, method, path, body string) {
		req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Tenant-ID", f.tenant)
		req.Header.Set("X-Subject", "hank@example.com")
		req.Header.Set("X-Roles", role)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", uuid.NewString())
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return // an address whose service this fixture does not run
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode >= 300 {
			return
		}
		asked++
		for _, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s %s answers %s with %q: %.300s", method, path, role, secret, raw)
			}
		}
	}
	for _, role := range []string{"viewer", "operator", "auditor"} {
		for _, route := range a.Routes() {
			if route.Method != http.MethodGet || strings.HasSuffix(route.Path, "/openapi.json") || strings.Contains(route.Path, "stream") {
				continue
			}
			look(role, route.Method, param.ReplaceAllString(route.Path, s), "")
		}
		for _, who := range []string{"hank@example.com", "sam@example.com"} {
			look(role, http.MethodPost, "/api/v1/privacy/subject-exports", `{"subject":"`+who+`"}`)
		}
		for _, q := range []string{"hank@example.com", s, "pam.case", "jumphost"} {
			look(role, http.MethodGet, "/api/v1/audit/events?limit=500&q="+q, "")
		}
		look(role, http.MethodGet, "/api/v1/audit/export", "")
	}
	if asked < 30 {
		t.Fatalf("only %d answers were read", asked)
	}
}
