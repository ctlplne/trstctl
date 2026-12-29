// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// The people of a customer hold their organization. A token that somebody made on the host of the
// provider may not say who is a member there. The member route refuses it; a change set with the
// same member has to refuse it too.
func TestHostTokenCannotAddAnAdministratorByChangeSet(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		VALUES ($1, 'acme', 'Acme', 'active', now(), now())`, h.tenant); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplySSOSignInTx(t.Context(), tx, h.tenant, "ref-alice", "alice@customer.test", "Alice", "alice@customer.test",
			"oidc", []string{"admin"}, "group_rule", now, 1)
	}); err != nil {
		t.Fatal(err)
	}
	hostToken, _ := mintHostToken(t, h, "pia@provider.test", "*")

	const intruder = "mallory@provider.test"
	code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/access/members/"+intruder, hostToken, "host-change-set-member",
		map[string]any{"roles": []string{"admin"}})
	if code != http.StatusForbidden || !strings.Contains(string(body), "host_cli") {
		t.Fatalf("setup: the member route answers the host token with %d %s, want the refusal", code, body)
	}
	t.Logf("the member route refuses the host token: %d %s", code, body)

	set := api.ChangeSet{Name: "quarterly review", Members: []api.BaselineMember{{Subject: intruder, Roles: []string{"admin"}}}}
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/changes/plan", hostToken, "", set)
	if code == http.StatusForbidden && strings.Contains(string(body), "host_cli") {
		return
	}
	var plan api.ChangePlan
	if code != http.StatusOK || json.Unmarshal(body, &plan) != nil {
		t.Fatalf("plan: %d %s", code, body)
	}
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/changes/apply", hostToken, "host-change-set-apply",
		api.ChangeApplyRequest{ChangeSet: set, PlanDigest: plan.PlanDigest})
	t.Logf("applying the change set with the same token: %d %s", code, body)
	member, err := h.store.GetTenantMember(t.Context(), h.tenant, intruder)
	if err != nil {
		return
	}
	if slices.Contains(member.Roles, "admin") {
		t.Errorf("a token of the provider's host made %s an administrator (%v, source %q) of a customer whose own people hold it",
			member.Subject, member.Roles, member.Source)
	}
}
