// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

type revisionRefusal struct {
	Code      string         `json:"code"`
	Detail    string         `json:"detail"`
	Current   map[string]any `json:"current"`
	ChangedBy string         `json:"changed_by"`
	ChangedAt string         `json:"changed_at"`
}

// Two tabs that edit one record: the second save is refused and says who changed what, and
// when. A client that sends no If-Match works as before.
func TestServedEditFromAnOldRevisionIsRefused(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.EnableSecretsAPI = true })
	first := seedScopedTokenSubject(t, h.store, h.tenant, "first@lab.example", "owners:write", "owners:read", "secrets:write", "secrets:read")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "second@lab.example", "owners:write", "owners:read", "secrets:write", "secrets:read")
	send := func(token, method, path, key, revision string, body map[string]any, want int) []byte {
		t.Helper()
		headers := map[string]string{}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		if revision != "" {
			headers["If-Match"] = `"` + revision + `"`
		}
		var payload any
		if body != nil {
			payload = body
		}
		status, raw := servedMutationRequestWithHeaders(t, h, method, path, token, headers, payload)
		if status != want {
			t.Fatalf("%s %s (%s): HTTP %d, want %d: %s", method, path, key, status, want, raw)
		}
		return raw
	}
	revisionOf := func(raw []byte) string {
		t.Helper()
		var record struct {
			Revision string `json:"edit_revision"`
		}
		if err := json.Unmarshal(raw, &record); err != nil || record.Revision == "" {
			t.Fatalf("no edit_revision in %s: %v", raw, err)
		}
		return record.Revision
	}

	created := send(first, http.MethodPost, "/api/v1/owners", "owner-new", "", map[string]any{"name": "Web", "kind": "team"}, http.StatusCreated)
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(created, &owner); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/owners/" + owner.ID
	opened := revisionOf(send(first, http.MethodGet, path, "", "", nil, http.StatusOK))
	if fromCreate := revisionOf(created); fromCreate != opened {
		t.Fatalf("create answered revision %s, read answered %s", fromCreate, opened)
	}

	edit := map[string]any{"name": "Web platform", "kind": "team"}
	saved := send(first, http.MethodPut, path, "owner-first", opened, edit, http.StatusOK)
	if revisionOf(saved) == opened {
		t.Fatal("the revision did not change with the name")
	}
	// The repeat of a save that went through is answered from its record.
	send(first, http.MethodPut, path, "owner-first", opened, edit, http.StatusOK)

	stale := map[string]any{"name": "Web", "kind": "team", "email": "web@lab.example"}
	var refused revisionRefusal
	if err := json.Unmarshal(send(second, http.MethodPut, path, "owner-second", opened, stale, http.StatusConflict), &refused); err != nil {
		t.Fatal(err)
	}
	if refused.Code != "record_changed" || refused.ChangedBy != "first@lab.example" || refused.ChangedAt == "" ||
		!strings.Contains(refused.Detail, "first@lab.example changed this on ") || refused.Current["name"] != "Web platform" {
		t.Fatalf("refusal: %+v", refused)
	}
	// Somebody who may write owners and not read them learns only that it changed.
	blind := seedScopedTokenSubject(t, h.store, h.tenant, "blind@lab.example", "owners:write")
	if raw := send(blind, http.MethodPut, path, "owner-blind", opened, stale, http.StatusConflict); strings.Contains(string(raw), "Web platform") ||
		strings.Contains(string(raw), "first@lab.example") || !strings.Contains(string(raw), "record_changed") {
		t.Fatalf("the refusal shows an unreadable record: %s", raw)
	}
	if current := send(first, http.MethodGet, path, "", "", nil, http.StatusOK); strings.Contains(string(current), "web@lab.example") {
		t.Fatalf("the refused save changed the owner: %s", current)
	}
	// Keeping one's own change: the same edit from the current revision, or without one.
	send(second, http.MethodPut, path, "owner-second-again", refused.Current["edit_revision"].(string), stale, http.StatusOK)
	send(second, http.MethodPut, path, "owner-no-header", "", edit, http.StatusOK)

	// A client that reads a record and sends it back names the revision in the body.
	back := map[string]any{"name": "Web", "kind": "team", "edit_revision": opened}
	send(second, http.MethodPut, path, "owner-body", "", back, http.StatusConflict)
	back["edit_revision"] = revisionOf(send(second, http.MethodGet, path, "", "", nil, http.StatusOK))
	send(second, http.MethodPut, path, "owner-body-current", "", back, http.StatusOK)

	// A secret has no field to merge; its revision is its version.
	send(first, http.MethodPost, "/api/v1/secrets/store", "secret-new", "", map[string]any{"name": "app/db", "value": "b25l"}, http.StatusCreated)
	var list struct {
		Items []struct {
			Name     string `json:"name"`
			Revision string `json:"edit_revision"`
		} `json:"items"`
	}
	if err := json.Unmarshal(send(first, http.MethodGet, "/api/v1/secrets/store", "", "", nil, http.StatusOK), &list); err != nil || len(list.Items) != 1 || list.Items[0].Revision == "" {
		t.Fatalf("secret list: %+v %v", list, err)
	}
	send(first, http.MethodPut, "/api/v1/secrets/store/app/db", "secret-first", list.Items[0].Revision, map[string]any{"value": "dHdv"}, http.StatusOK)
	send(second, http.MethodPut, "/api/v1/secrets/store/app/db", "secret-second", list.Items[0].Revision, map[string]any{"value": "c2l4"}, http.StatusConflict)

	// Records that only a list answers: a member and a custom role.
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "admin@lab.example", "*")
	listed := func(path, field, name string) string {
		t.Helper()
		var page struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(send(admin, http.MethodGet, path, "", "", nil, http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			if item[field] == name {
				revision, _ := item["edit_revision"].(string)
				return revision
			}
		}
		t.Fatalf("%s lists no %s %q", path, field, name)
		return ""
	}
	send(admin, http.MethodPut, "/api/v1/access/members/pat@lab.example", "member-new", "", map[string]any{"roles": []string{"viewer"}}, http.StatusOK)
	member := listed("/api/v1/access/members", "subject", "pat@lab.example")
	send(admin, http.MethodPut, "/api/v1/access/members/pat@lab.example", "member-first", member, map[string]any{"roles": []string{"operator"}}, http.StatusOK)
	send(admin, http.MethodPut, "/api/v1/access/members/pat@lab.example", "member-second", member, map[string]any{"roles": []string{"auditor"}}, http.StatusConflict)
	role := func(permission string) map[string]any {
		return map[string]any{"description": permission, "permissions": []string{permission}}
	}
	send(admin, http.MethodPut, "/api/v1/access/roles/helpdesk", "role-new", "", role("certs:read"), http.StatusOK)
	defined := listed("/api/v1/access/roles", "name", "helpdesk")
	send(admin, http.MethodPut, "/api/v1/access/roles/helpdesk", "role-first", defined, role("owners:read"), http.StatusOK)
	send(admin, http.MethodPut, "/api/v1/access/roles/helpdesk", "role-second", defined, role("audit:read"), http.StatusConflict)

	// A settings record with no ID.
	rule := revisionOf(send(admin, http.MethodGet, "/api/v1/access/personal-keys", "", "", nil, http.StatusOK))
	send(admin, http.MethodPut, "/api/v1/access/personal-keys", "keys-first", rule, map[string]any{"enabled": true, "max_lifetime_days": 7}, http.StatusOK)
	send(admin, http.MethodPut, "/api/v1/access/personal-keys", "keys-second", rule, map[string]any{"enabled": false, "max_lifetime_days": 30}, http.StatusConflict)

	// A record that was removed in the meantime.
	owners := send(first, http.MethodPost, "/api/v1/owners", "owner-gone", "", map[string]any{"name": "Gone", "kind": "team"}, http.StatusCreated)
	if err := json.Unmarshal(owners, &owner); err != nil {
		t.Fatal(err)
	}
	send(first, http.MethodDelete, "/api/v1/owners/"+owner.ID, "owner-delete", "", nil, http.StatusNoContent)
	send(second, http.MethodPut, "/api/v1/owners/"+owner.ID, "owner-after-delete", revisionOf(owners), map[string]any{"name": "Back", "kind": "team"}, http.StatusConflict)
}

// Many saves of one record at the same moment neither stop the server nor lose a change: one
// wins, and every other one is told to read the record again.
func TestServedManyEditsOfOneRecordDoNotStopTheServer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	editor := seedScopedTokenSubject(t, h.store, h.tenant, "editor@lab.example", "owners:write", "owners:read")
	status, raw := servedMutationRequestWithHeaders(t, h, http.MethodPost, "/api/v1/owners", editor,
		map[string]string{"Idempotency-Key": "crowd-new"}, map[string]any{"name": "Crowd", "kind": "team"})
	var owner struct {
		ID       string `json:"id"`
		Revision string `json:"edit_revision"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &owner) != nil || owner.Revision == "" {
		t.Fatalf("create: %d %s", status, raw)
	}
	const crowd = 60 // More than the server has connections for requests.
	answers := make(chan int, crowd)
	for i := range crowd {
		go func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, h.ts.URL+"/api/v1/owners/"+owner.ID,
				strings.NewReader(fmt.Sprintf(`{"name":"Crowd %d","kind":"team"}`, i)))
			if err != nil {
				answers <- 0
				return
			}
			req.Header.Set("Authorization", "Bearer "+editor)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", fmt.Sprintf("crowd-%d", i))
			req.Header.Set("If-Match", `"`+owner.Revision+`"`)
			res, err := h.ts.Client().Do(req)
			if err != nil {
				answers <- 0
				return
			}
			_ = res.Body.Close()
			answers <- res.StatusCode
		}()
	}
	counts := map[int]int{}
	for range crowd {
		counts[<-answers]++
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusOK]+counts[http.StatusConflict]+counts[http.StatusTooManyRequests]+counts[http.StatusServiceUnavailable] != crowd {
		t.Fatalf("answers: %v, want one save and refusals", counts)
	}
	if status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+owner.ID, editor, "", nil); status != http.StatusOK {
		t.Fatalf("the server no longer reads: %d %s", status, raw)
	}
}
