// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// Home names the rules that end soon, with how many identities follow each, and moving a
// rule's end date waits for the same second decision as any other change of a rule.
func TestServedRuleEndShowsOnHomeAndItsChangeNeedsApproval(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "rule end tenant")
	author := seedScopedTokenSubject(t, h.store, h.tenant, "rule-author", "profiles:read", "profiles:write", "owners:write", "identities:write", "identities:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write")
	soon := time.Now().UTC().Add(5 * 24 * time.Hour).Truncate(time.Second)
	later := soon.Add(400 * 24 * time.Hour)
	post := func(key, path string, body any) (int, []byte) {
		t.Helper()
		return secretsReqKey(t, h, http.MethodPost, path, author, key, body)
	}
	rule := func(key, name string, spec map[string]any) (int, []byte) {
		t.Helper()
		return post(key, "/api/v1/profiles", map[string]any{"name": name, "spec": spec})
	}
	for name, spec := range map[string]map[string]any{
		"ends-soon":  {"max_validity": "24h", "ends_at": soon},
		"ends-later": {"max_validity": "24h", "ends_at": later},
		"stands":     {"max_validity": "24h"},
	} {
		if status, body := rule("create-"+name, name, spec); status != http.StatusCreated {
			t.Fatalf("create rule %s: %d %s", name, status, body)
		}
	}
	status, body := post("rule-end-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "rule owner"})
	var owner struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &owner) != nil {
		t.Fatalf("owner: %d %s", status, body)
	}
	for _, name := range []string{"one.rule-end.test", "two.rule-end.test"} {
		if status, body := post("identity-"+name, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name,
			"owner_id": owner.ID, "attributes": map[string]any{"profile_name": "ends-soon"}}); status != http.StatusCreated {
			t.Fatalf("identity: %d %s", status, body)
		}
	}
	type ending struct {
		Name       string    `json:"name"`
		EndsAt     time.Time `json:"ends_at"`
		Identities int       `json:"identities"`
	}
	home := func() []ending {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/home/attention", author, nil)
		var out struct {
			RulesEnding []ending `json:"rules_ending"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("home: %d %s", status, body)
		}
		return out.RulesEnding
	}
	if got := home(); len(got) != 1 || got[0].Name != "ends-soon" || !got[0].EndsAt.Equal(soon) || got[0].Identities != 2 {
		t.Fatalf("Home must name only the rule that ends soon, with its identities: %+v", got)
	}

	status, body = rule("move-the-end", "ends-soon", map[string]any{"max_validity": "24h", "ends_at": later})
	if status != http.StatusAccepted {
		t.Fatalf("a new end date must wait for a second person: %d %s", status, body)
	}
	if got := home(); len(got) != 1 || !got[0].EndsAt.Equal(soon) {
		t.Fatalf("an unreviewed end date took effect: %+v", got)
	}
	approveServedProfileChange(t, h, reviewer, body)
	if got := home(); len(got) != 0 {
		t.Fatalf("the reviewed end date is far away, yet Home still warns: %+v", got)
	}
}
