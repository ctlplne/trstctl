// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// A person has several names. An export or erasure by any of them finds the others from the
// person's records, the review shows them, and one erasure removes them all. An address that
// somebody else has too is named and left alone.
func TestServedPrivacyErasureCoversEveryNameOfAPerson(t *testing.T) {
	h := newHistoryHarness(t, Deps{})
	admin := seedScopedToken(t, h.store, h.tenant, "*")
	const (
		account, display = "erin.former", "Erin Former"
		former, current  = "erin.old@example.test", "erin.former@example.test"
		team             = "payments-team@example.test"
	)
	post := func(path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, admin, key, body)
		if status != want {
			t.Fatalf("POST %s: %d %s", path, status, raw)
		}
		return raw
	}
	put := func(subject, key string, body any) {
		t.Helper()
		if status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/"+subject, admin, key, body); status != http.StatusOK {
			t.Fatalf("member %s: %d %s", subject, status, raw)
		}
	}
	for i, mail := range []string{former, team, current} {
		put(account, "person-member-"+string(rune('a'+i)), map[string]any{"display_name": display, "email": mail, "roles": []string{"viewer"}})
	}
	put("sam.other", "person-other", map[string]any{"email": team, "roles": []string{"viewer"}})
	post("/api/v1/owners", "person-owner", map[string]any{"kind": "user", "name": display, "email": current}, http.StatusCreated)
	type person struct {
		Names []struct {
			Value string `json:"value"`
		} `json:"names"`
		Shared []struct {
			Value  string   `json:"value"`
			HeldBy []string `json:"held_by"`
		} `json:"shared"`
	}
	names := func(p person) []string {
		var out []string
		for _, name := range p.Names {
			out = append(out, name.Value)
		}
		slices.Sort(out)
		return out
	}
	want := []string{display, current, account, former}
	slices.Sort(want)
	export := func(subject string) (person, map[string]int) {
		t.Helper()
		var out struct {
			Person person         `json:"person"`
			Counts map[string]int `json:"counts"`
		}
		if err := json.Unmarshal(post("/api/v1/privacy/subject-exports", "person-export-"+subject+uuid.NewString(), map[string]any{"subject": subject}, http.StatusOK), &out); err != nil {
			t.Fatal(err)
		}
		return out.Person, out.Counts
	}
	for _, subject := range want {
		found, counts := export(subject)
		if got := names(found); !slices.Equal(got, want) {
			t.Fatalf("export by %q finds %v, want %v", subject, got, want)
		}
		if counts["tenant_members"] != 1 || counts["owners"] != 1 {
			t.Fatalf("export by %q: %v", subject, counts)
		}
		if len(found.Shared) != 1 || found.Shared[0].Value != team || !slices.Equal(found.Shared[0].HeldBy, []string{account, "sam.other"}) {
			t.Fatalf("export by %q: shared = %+v", subject, found.Shared)
		}
	}

	request := reviewedErasure(t, h.ts, admin, map[string]string{"subject": current, "reason": "they left"})
	var receipt struct {
		AlsoErased []string `json:"also_erased"`
	}
	// The review of several names is not one for a single name.
	post("/api/v1/privacy/subject-erasures", "person-erase-one", map[string]any{"subject": current, "reason": "they left", "reviewed_fingerprint": request["reviewed_fingerprint"]}, http.StatusConflict)
	if err := json.Unmarshal(post("/api/v1/privacy/subject-erasures", "person-erase", request, http.StatusCreated), &receipt); err != nil || len(receipt.AlsoErased) != len(want)-1 {
		t.Fatalf("receipt: %v %+v", err, receipt)
	}
	post("/api/v1/privacy/subject-erasures", "person-erase", request, http.StatusCreated)

	for _, name := range want {
		if h.logContains(t, name) {
			t.Errorf("the history still holds %q", name)
		}
		if _, counts := export(name); counts["tenant_members"] != 0 || counts["owners"] != 0 {
			t.Errorf("records still name %q: %v", name, counts)
		}
	}
	if !h.logContains(t, team) || !h.logContains(t, "sam.other") {
		t.Error("the erasure took an address that somebody else has")
	}
}
