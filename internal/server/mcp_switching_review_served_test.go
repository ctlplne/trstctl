// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPImportAdmission(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	// The shared test server may retain other imports. Keep exact counts
	// and pending approvals in a fresh tenant.
	h.tenant = uuid.NewString()
	registerServedTenant(t, h, "Reviewed import")
	const tool = "/api/v1/mcp/tools/rest_apply_switching_import"
	const name = "admission"
	csv := "fingerprint_sha256,common_name,owner_email,application\n" + strings.Repeat("d", 64) + ",test.example.test,ops@example.test,billing\n"
	caller := seedScopedTokenSubject(t, h.store, h.tenant, "importer", "certs:write", "owners:write")
	limited := seedScopedTokenSubject(t, h.store, h.tenant, "writer", "certs:write")
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/switching/imports/preview", caller, "", map[string]string{"name": name, "export": csv})
	var preview struct{ Digest string }
	if code != http.StatusOK || json.Unmarshal(raw, &preview) != nil || preview.Digest == "" {
		t.Fatalf("preview HTTP %d", code)
	}
	digest := preview.Digest
	request := func(digest string) map[string]any {
		return map[string]any{"body": map[string]string{"name": name, "export": csv, "preview_digest": digest}}
	}
	cases := []struct {
		key, token string
		args       any
		want       int
	}{
		{"missing", caller, request(""), http.StatusBadRequest},
		{"mismatch", caller, request("sha256:" + strings.Repeat("0", 64)), http.StatusConflict},
		{"needs-owner", limited, request(digest), http.StatusForbidden},
		{"account-order", limited, map[string]any{"body": map[string]any{"account_order": map[string]string{"order_id": "5"}, "name": name, "preview_digest": digest}}, http.StatusForbidden},
	}
	for _, tc := range cases {
		got, _ := doBearer(t, h.ts, http.MethodPost, tool, tc.token, tc.key, tc.args)
		if got != tc.want {
			t.Errorf("%s HTTP %d, want %d", tc.key, got, tc.want)
		}
	}
	if h.hasEvent(t, "mcp.tool.rest.proposed") {
		t.Error("invalid or unauthorized request opened a review")
	}
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	code, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if code != http.StatusOK || json.Unmarshal(raw, &queue) != nil || len(queue.Items) != 0 {
		t.Error("refused import opened a pending review")
	}
}

func TestServedMCPImportReview(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		// Two proposals, one denial retry and one approved retry per importer.
		d.AIRateMax = 4
	})
	const imports = "/api/v1/switching/imports"
	// The shared test server may retain other imports. Keep exact counts
	// and pending approvals in a fresh tenant.
	h.tenant = uuid.NewString()
	registerServedTenant(t, h, "Reviewed import")
	const tool = "/api/v1/mcp/tools/rest_apply_switching_import"
	const queue = "/api/v1/approval-requests"
	const name = "private-import-label"
	const email = "operator@import-lab.example.test"
	const application = "unpublished-app"
	const host = "private-service.example.test"
	const fp = "abababababababababababababababababababababababababababababababab"
	csv := "fingerprint_sha256,Certificate Status,common_name,not_after,owner_email,application\n" +
		fp + ",issued," + host + ",2099-01-02," + email + "," + application + "\n" +
		strings.Repeat("b", 64) + ",revoked,old.example.test,2099-01-02,,\n" +
		strings.Repeat("c", 64) + ",issued,expired.example.test,2020-01-02,,\n"
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	caller := seedScopedTokenSubject(t, h.store, h.tenant, "importer", "certs:write", "certs:read", "owners:write")
	limited := seedScopedTokenSubject(t, h.store, h.tenant, "writer", "certs:write")
	call := func(method, path, token, key string, body any, status int) []byte {
		t.Helper()
		got, raw := doBearer(t, h.ts, method, path, token, key, body)
		if got != status {
			t.Fatalf("%s %s (%s) HTTP %d, want %d", method, path, key, got, status)
		}
		return raw
	}
	preview := func() string {
		t.Helper()
		raw := call(http.MethodPost, imports+"/preview", caller, "", map[string]string{"name": name, "export": csv}, http.StatusOK)
		var r struct {
			Digest string
			Rows   int
			Counts map[string]int
		}
		if json.Unmarshal(raw, &r) != nil || r.Digest == "" || r.Rows != 3 || r.Counts["expired"] != 1 || r.Counts["withheld"] != 1 {
			t.Fatal("expected a current preview of a live, held and expired row")
		}
		return r.Digest
	}
	request := func(digest string) map[string]any {
		return map[string]any{"body": map[string]string{"name": name, "export": csv, "preview_digest": digest}}
	}
	pending := func(want int) mcpReviewRow {
		t.Helper()
		raw := call(http.MethodGet, queue+"?status=pending", reviewer, "", nil, http.StatusOK)
		var q struct{ Items []mcpReviewRow }
		if json.Unmarshal(raw, &q) != nil || len(q.Items) != want {
			t.Fatalf("pending reviews %d, want %d", len(q.Items), want)
		}
		if want == 0 {
			return mcpReviewRow{}
		}
		return q.Items[0]
	}
	count := func(want int, digest string) {
		t.Helper()
		raw := call(http.MethodGet, imports, caller, "", nil, http.StatusOK)
		var found struct {
			Items []struct {
				Preview string `json:"preview_digest"`
			}
		}
		if json.Unmarshal(raw, &found) != nil || len(found.Items) != want {
			t.Fatalf("imports %d, want %d", len(found.Items), want)
		}
		if want == 1 && found.Items[0].Preview != digest {
			t.Fatal("import used a different preview")
		}
	}
	propose := func(key, digest, ownerCount string) mcpReviewRow {
		t.Helper()
		raw := call(http.MethodPost, tool, caller, key, request(digest), http.StatusAccepted)
		var result struct {
			ID string `json:"approval_request_id"`
		}
		if json.Unmarshal(raw, &result) != nil || result.ID == "" {
			t.Fatal("missing proposal")
		}
		list := call(http.MethodGet, queue+"?status=pending", reviewer, "", nil, http.StatusOK)
		var q struct {
			Items []struct {
				mcpReviewRow
				Refs []string `json:"evidence_refs"`
			}
		}
		if json.Unmarshal(list, &q) != nil || len(q.Items) != 1 {
			t.Fatal("expected one pending review")
		}
		row := q.Items[0]
		if row.ID != result.ID || !slices.Contains(row.Refs, "preview:"+digest) {
			t.Error("review lacks the validated preview digest")
		}
		for _, want := range []string{"rows 3", "expired 1", "withheld 1", "new owners " + ownerCount} {
			if !strings.Contains(row.ResourceName, want) {
				t.Errorf("review missing %q", want)
			}
		}
		// The label is the requester's own word for the import, and a reviewer reads what was
		// asked. What the export says stays out of a request that is kept.
		if !strings.Contains(string(list), name) {
			t.Error("the review does not name the import")
		}
		for _, private := range []string{host, application, email, fp} {
			if strings.Contains(string(list), private) {
				t.Fatalf("the review shows %q of the export", private)
			}
		}
		return row.mcpReviewRow
	}
	decide := func(row mcpReviewRow, action string) {
		t.Helper()
		body := map[string]string{"intent_digest": row.IntentDigest}
		if action == "denials" {
			body["reason"] = "decline trial"
		}
		call(http.MethodPost, queue+"/"+row.ID+"/"+action, reviewer, "review-"+row.ID, body, http.StatusOK)
	}
	digest := preview()
	pending(0)
	denied := propose("declined", digest, "1")
	decide(denied, "denials")
	call(http.MethodPost, tool, caller, "declined", request(digest), http.StatusForbidden)
	count(0, "")
	approved := propose("before-drift", digest, "1")
	decide(approved, "approvals")
	// A new owner changes the resolved plan without changing any input byte.
	call(http.MethodPost, "/api/v1/owners", reviewer, "match-owner", map[string]string{"kind": "team", "name": "Owner", "email": email, "application_id": application}, http.StatusCreated)
	call(http.MethodPost, tool, caller, "before-drift", request(digest), http.StatusConflict)
	pending(0)
	count(0, "")
	if h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatal("a stale approval was spent")
	}
	next := preview()
	if digest == next {
		t.Fatal("the new owner must change the preview digest")
	}
	// No new owner is needed now. The narrower grant can submit this file.
	code, _ := doBearer(t, h.ts, http.MethodPost, tool, limited, "existing-owner", request(next))
	if code != http.StatusAccepted {
		t.Fatalf("existing owner import HTTP %d", code)
	}
	live := pending(1)
	if live.ID == approved.ID || !strings.Contains(live.ResourceName, "new owners 0") {
		t.Fatal("a fresh review must show the current owner count")
	}
	decide(live, "approvals")
	call(http.MethodPost, tool, limited, "existing-owner", request(next), http.StatusCreated)
	count(1, next)
	for i := 0; i < 3; i++ {
		applySwitchingImportsPass(t, h, t.Context())
		if preview() != next {
			break
		}
	}
	if preview() == next {
		t.Fatal("the completed import must change the inventory")
	}
	call(http.MethodPost, tool, limited, "existing-owner", request(next), http.StatusCreated)
	count(1, next)
	pending(0)
}
