// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenancy"
)

// A stopped organization says why on every surface, and readiness stays 200 with the count.
func TestServedStoppedOrganizationSaysWhy(t *testing.T) {
	c, tenant := claimedLab(t)
	signedIn := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: signedIn}); status != http.StatusOK {
		t.Fatalf("sign-in = %d", status)
	}
	if err := c.h.store.RecordProjectionTenantQuarantine(t.Context(), tenant, 7, projections.QuarantineUnknownSchema); err != nil {
		t.Fatal(err)
	}
	wantStoppedProblem := func(where string, status int, raw []byte) {
		t.Helper()
		var problem struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal(raw, &problem); err != nil || status != http.StatusServiceUnavailable ||
			problem.Code != tenancy.StoppedProblemCode || strings.Contains(problem.Detail, "7") ||
			!strings.Contains(problem.Detail, "Start the newer version again") {
			t.Fatalf("%s: %d %s", where, status, raw)
		}
	}
	status, raw, _ := c.login(t, claimUser, claimPass, postOpts{jar: newJar()})
	wantStoppedProblem("sign-in", status, raw)
	get := func(client *http.Client, path string) (int, []byte) {
		t.Helper()
		response, err := client.Get(c.h.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body
	}
	status, raw = get(&http.Client{Jar: signedIn}, "/api/v1/owners")
	wantStoppedProblem("API", status, raw)

	status, raw = get(http.DefaultClient, "/readyz")
	var ready map[string]any
	if err := json.Unmarshal(raw, &ready); err != nil || status != http.StatusOK ||
		ready[ReadyStoppedOrganizations] != float64(1) || ready[ReadyStoppedByNewer] != float64(1) || ready[ReadyNoOrganizationServed] != true {
		t.Fatalf("readiness = %d %s", status, raw)
	}
}
