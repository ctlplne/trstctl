// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// bearer makes one request with an access key and no test headers.
func (f *fixture) bearer(token, method, path string, body any) (int, []byte) {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.server.URL+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", uuid.NewString())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func (f *fixture) core(w who, method, path string, body any, into any) int {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.server.URL+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("X-Tenant-ID", f.tenant)
	req.Header.Set("X-Subject", w.subject)
	req.Header.Set("X-Roles", w.roles)
	req.Header.Set("Idempotency-Key", uuid.NewString())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		f.t.Logf("%s %s: %d %s", method, path, res.StatusCode, out)
	} else if into != nil {
		if err := json.Unmarshal(out, into); err != nil {
			f.t.Fatal(err)
		}
	}
	return res.StatusCode
}

// The guide: "A reviewer who did not investigate it closes it or returns it." Every other
// decision of the product refuses the key of an access run (authz.MayDecide); this one takes it.
func TestNobodyReviewsACaseInTheReviewersName(t *testing.T) {
	f := newFixture(t)
	orch := orchestrator.NewOrchestrator(f.log, f.st, nil)
	if _, err := orch.UpsertTenantMember(t.Context(), f.tenant, store.TenantMember{TenantID: f.tenant, Subject: "audra", Roles: []string{"auditor"}, Source: "manual", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	id := f.open()
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "audra", "role": "reviewer"})
	f.want(200, lead, "POST", "/"+id+"/submit", map[string]any{"finding": "nothing to see", "done": "nothing", "open_items": "none"})
	f.want(403, lead, "POST", "/"+id+"/review", map[string]any{"accept": true}, "did not investigate")

	// The lead alone: a bundle, a grant of it to audra, and a run in audra's name.
	var bundle struct{ ID string }
	if code := f.core(lead, "POST", "/api/v1/access/bundles", map[string]any{"name": "read recordings", "permissions": []string{"recordings:read"}, "audiences": []string{"ci"}}, &bundle); code != 201 {
		t.Fatalf("bundle: %d", code)
	}
	if code := f.core(lead, "POST", "/api/v1/access/bundles/"+bundle.ID+"/grants", map[string]any{"principal_type": "user", "principal": "audra"}, nil); code != 201 {
		t.Fatalf("grant: %d", code)
	}
	var run struct{ Token string }
	if code := f.core(lead, "POST", "/api/v1/access/runs", map[string]any{"principal": "audra", "bundle_ids": []string{bundle.ID}}, &run); code != 201 || run.Token == "" {
		t.Fatalf("run: %d", code)
	}
	code, raw := f.bearer(run.Token, "POST", "/api/v1/access/cases/"+id+"/review", map[string]any{"accept": true, "comment": "agreed"})
	c := f.get(lead, id)
	if code == 200 || c.State == "closed" {
		t.Errorf("review by the lead's own key: %d %s; the case is %s, reviewed by %q, single_operator_review=%v", code, raw, c.State, c.ReviewedBy, c.ReviewedAlone)
	}
}
