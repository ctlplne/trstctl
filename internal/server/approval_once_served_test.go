// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/idemgc"
)

// twoAdministrators sets up two administrators where two people decide.
func twoAdministrators(t *testing.T) (h *servedHarness, first, second string, send func(token, method, path, key string, body any) (int, string)) {
	t.Helper()
	h = newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1})
	first = seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	second = seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	send = func(token, method, path, key string, body any) (int, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		return status, string(raw)
	}
	for _, m := range [][3]string{{"second-admin", first, "m2"}, {"first-admin", second, "m1"}} {
		if status, raw := send(m[1], http.MethodPut, "/api/v1/access/members/"+m[0], m[2], map[string]any{"roles": []string{"admin"}, "reason": "first people"}); status >= 300 {
			t.Fatalf("first members: %d %s", status, raw)
		}
	}
	return h, first, second, send
}

func memberStateOf(t *testing.T, h *servedHarness, subject string) string {
	t.Helper()
	m, err := h.store.GetTenantMember(t.Context(), h.tenant, subject)
	if err != nil {
		return "none"
	}
	return m.Status + ":" + strings.Join(m.Roles, ",")
}

// Two people made bob an administrator once. Bob is an ordinary person again. More than a week
// later the one who asked then sends the old command again: nobody is asked.
func TestServedAnApprovedRoleGrantMakesAnAdministratorOnce(t *testing.T) {
	h, first, second, send := twoAdministrators(t)
	for _, c := range []struct{ subject, before string }{{"bob", "viewer"}, {"eve", ""}} {
		path := "/api/v1/access/members/" + c.subject
		if c.before != "" {
			if status, raw := send(first, http.MethodPut, path, "begin-"+c.subject, map[string]any{"roles": []string{c.before}, "reason": "starts"}); status != http.StatusOK {
				t.Fatalf("begin: %d %s", status, raw)
			}
		}
		grant := func() (int, string) {
			return send(first, http.MethodPut, path, "make-admin-"+c.subject, map[string]any{"roles": []string{"admin"}, "reason": "holiday cover"})
		}
		status, raw := grant()
		if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
			t.Fatalf("%s: the grant does not ask: %d %s", c.subject, status, raw)
		}
		found := approvalNamed(raw)
		if status, raw := send(second, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", "approve-"+c.subject, map[string]any{"intent_digest": found[1]}); status != http.StatusOK {
			t.Fatalf("approve: %d %s", status, raw)
		}
		if status, raw := grant(); status != http.StatusOK || memberStateOf(t, h, c.subject) != "active:admin" {
			t.Fatalf("approved grant: %d %s", status, raw)
		}
		// The holiday is over: the second administrator takes the right away, or eve leaves.
		if c.before != "" {
			status, raw = send(second, http.MethodPut, path, "over-"+c.subject, map[string]any{"roles": []string{c.before}, "reason": "holiday over"})
		} else {
			status, raw = send(second, http.MethodPost, path+"/offboard", "over-"+c.subject, map[string]any{"reason": "left the company"})
		}
		t.Logf("%s: taken back = %d %.200s; now %s", c.subject, status, raw, memberStateOf(t, h, c.subject))
	}
	// Eight days pass: the served sweep forgets what the keys answered.
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE idempotency_keys SET completed_at = completed_at - interval '8 days' WHERE completed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := idemgc.New(h.store, 0).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"bob", "eve"} {
		was := memberStateOf(t, h, subject)
		status, raw := send(first, http.MethodPut, "/api/v1/access/members/"+subject, "make-admin-"+subject, map[string]any{"roles": []string{"admin"}, "reason": "holiday cover"})
		if now := memberStateOf(t, h, subject); now == "active:admin" && was != now {
			t.Errorf("%s was %q; the old command, sent again by one person, made them %q (%d); nobody was asked", subject, was, now, status)
		} else {
			t.Logf("%s: the old command again = %d %.200s; now %s", subject, status, raw, now)
		}
	}
}

// Two people stopped the feed to the collector once, for a repair. It runs again. More than a
// week later the one who asked then sends the old command again: the feed stops, nobody is asked.
func TestServedAnApprovedFeedStopStopsTheFeedOnce(t *testing.T) {
	h, first, second, send := twoAdministrators(t)
	const id = "8f000000-0000-4000-8000-00000000008d"
	put := func(key string, enabled bool) (int, string) {
		return send(first, http.MethodPut, "/api/v1/audit/feeds/"+id, key, map[string]any{"name": "siem", "provider": "syslog",
			"endpoint_url": "syslog+tls://collector.example.com:6514", "token_ref": "", "interval_seconds": 60, "batch_size": 100, "enabled": enabled, "reason": "repair of the collector"})
	}
	enabled := func() bool {
		feed, found, err := h.store.GetAuditFeed(t.Context(), h.tenant, id)
		if err != nil || !found {
			t.Fatalf("feed: %v %v", found, err)
		}
		return feed.Enabled
	}
	if status, raw := put("on", true); status != http.StatusOK {
		t.Fatalf("feed: %d %s", status, raw)
	}
	status, raw := put("stop-for-repair", false)
	found := approvalNamed(raw)
	if status != http.StatusForbidden || found[0] == "" {
		t.Fatalf("stopping does not ask: %d %s", status, raw)
	}
	if status, raw := send(second, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", "approve-stop", map[string]any{"intent_digest": found[1]}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, raw)
	}
	if status, raw := put("stop-for-repair", false); status != http.StatusOK || enabled() {
		t.Fatalf("approved stop: %d %s", status, raw)
	}
	if status, raw := put("on-again", true); status != http.StatusOK || !enabled() {
		t.Fatalf("on again: %d %s", status, raw)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE idempotency_keys SET completed_at = completed_at - interval '8 days' WHERE completed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := idemgc.New(h.store, 0).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, raw = put("stop-for-repair", false)
	if !enabled() {
		t.Errorf("the old command, sent again by one person, stopped the feed (%d); nobody was asked", status)
	} else {
		t.Logf("the old command again = %d %.200s", status, raw)
	}
}

// The identity provider makes carol an administrator through a group; the member record of
// trstctl holds her down to viewer. Emptying that record gives back the provider's role.
func TestServedEmptyingARoleListThatGivesRolesBackIsAGrant(t *testing.T) {
	h, first, _, send := twoAdministrators(t)
	const path = "/api/v1/access/members/carol"
	if status, raw := send(first, http.MethodPut, path, "carol-1", map[string]any{"roles": []string{"viewer"}, "reason": "held down"}); status != http.StatusOK {
		t.Fatalf("hold down: %d %s", status, raw)
	}
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO sso_people (tenant_id, subject, subject_ref, method, roles, roles_from, first_signed_in_at, last_signed_in_at, last_event_sequence)
			VALUES ($1, 'carol', 'carol', 'oidc', '{admin}', 'group_rule', now(), now(), 1)`, h.tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	decides := func() bool {
		people, err := h.store.OthersWhoDecide(t.Context(), h.tenant, "first-admin", authz.ApprovalAccessChanges, 10)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(people, "carol")
	}
	if decides() {
		t.Fatal("carol decides before anything happened")
	}
	if status, raw := send(first, http.MethodPut, path, "carol-admin", map[string]any{"roles": []string{"admin"}, "reason": "help"}); status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
		t.Fatalf("control: naming the role does not ask: %d %s", status, raw)
	}
	status, raw := send(first, http.MethodPut, path, "carol-2", map[string]any{"roles": []string{}, "reason": "tidy up"})
	if decides() {
		t.Errorf("one administrator emptied carol's role list (%d) and carol administers and decides now; nobody was asked", status)
	} else {
		t.Logf("empty list = %d %s", status, raw)
	}
}

// The name of a feed may change without a second person. It is also the format of the sentence
// that the second person reads about the next change.
func TestServedAFeedNameIsNeverAFormatOfTheReviewersSentence(t *testing.T) {
	h, first, _, send := twoAdministrators(t)
	const path = "/api/v1/audit/feeds/8f000000-0000-4000-8000-00000000008b"
	feed := map[string]any{"name": "siem", "provider": "syslog", "endpoint_url": "syslog+tls://collector.example.com:6514",
		"token_ref": "", "interval_seconds": 60, "batch_size": 100, "enabled": true}
	put := func(key string, change map[string]any) (int, string) {
		body := map[string]any{}
		for k, v := range feed {
			body[k] = v
		}
		for k, v := range change {
			body[k] = v
		}
		return send(first, http.MethodPut, path, key, body)
	}
	if status, raw := put("on", nil); status != http.StatusOK {
		t.Fatalf("feed: %d %s", status, raw)
	}
	name := "siem: send every %[2]d seconds, as now.%[3]*.[2]*[1]f"
	if status, raw := put("rename", map[string]any{"name": name}); status != http.StatusOK {
		t.Fatalf("rename: %d %s", status, raw)
	}
	status, raw := put("slow", map[string]any{"name": name, "interval_seconds": 86400, "reason": "tuning"})
	found := approvalNamed(raw)
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, found[0])
	if err != nil {
		t.Fatalf("change = %d %s: %v", status, raw, err)
	}
	facts, _ := json.Marshal(request.Facts)
	t.Logf("the second person reads: %s", facts)
	if strings.Contains(string(facts), "siem: send every 60 seconds, as now.") {
		t.Error("the feed's name wrote its own sentence into the change that the second person decides")
	}
}

// A scoped sync deletes a copy whose source is gone. The account refuses, the delete waits, the
// team takes the name over, the right is given: the team's value is deleted.
func TestServedAWaitingScopedDeleteKeepsAValueThatSomebodyElseWrote(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}
	var mayDelete atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".DeleteSecret") && !mayDelete.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"AccessDeniedException","Message":"not authorized to perform this action"}`)
			return
		}
		account.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)})
	h.request(http.MethodPost, "/api/v1/secrets/store", "v1", map[string]any{"name": "shop/prod/db", "value": "from-trstctl"}, http.StatusCreated)
	h.request(http.MethodPost, "/api/v1/secrets/store", "v2", map[string]any{"name": "shop/prod/api", "value": "stays"}, http.StatusCreated)
	var def struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs", "define", map[string]any{
		"name": "shop-prod", "source_prefix": "shop/prod/", "target": "aws", "destination_prefix": "shop", "delete_scope": "managed"}, http.StatusCreated), &def); err != nil {
		t.Fatal(err)
	}
	apply := func(key string) string {
		t.Helper()
		raw := h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs/"+def.ID+"/preview", "", nil, http.StatusOK)
		var plan struct {
			PlanDigest string `json:"plan_digest"`
		}
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		status, answer := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/secrets/scoped-syncs/"+def.ID+"/apply", h.token, key, map[string]any{"plan_digest": plan.PlanDigest})
		if status >= 300 {
			t.Fatalf("apply = %d %s", status, answer)
		}
		return string(raw)
	}
	apply("first")
	h.drain()
	name := ""
	for key := range account.stored {
		if strings.HasSuffix(key, "db") {
			name = key
		}
	}
	if name == "" {
		t.Fatalf("not delivered: %v", account.stored)
	}
	status, raw := secretsReqKey(t, h.servedHarness, http.MethodDelete, "/api/v1/secrets/store/shop/prod/db", h.token, "gone", nil)
	if status >= 300 {
		t.Fatalf("delete the source = %d %s", status, raw)
	}
	t.Logf("plan: %s", apply("second"))
	driveSecretOutbox(t, h.servedHarness)
	account.set(name, map[string]string{"SecretString": "set by the team"}) // #nosec G101 -- a made-up value of this test (CWE-798)
	mayDelete.Store(true)
	driveSecretOutbox(t, h.servedHarness)
	if account.get(name) == nil {
		t.Errorf("the scoped sync deleted %s with the value that the team wrote days after the plan", name)
	}
}

// The feed's name moves the numbers in the sentence that the second person reads.
func TestServedAFeedNameDoesNotMoveTheReviewersNumbers(t *testing.T) {
	h, first, _, send := twoAdministrators(t)
	const path = "/api/v1/audit/feeds/8f000000-0000-4000-8000-00000000008c"
	put := func(key, name string, seconds int) (int, string) {
		return send(first, http.MethodPut, path, key, map[string]any{"name": name, "provider": "syslog", "endpoint_url": "syslog+tls://collector.example.com:6514",
			"token_ref": "", "interval_seconds": seconds, "batch_size": 100, "enabled": true, "reason": "tuning"})
	}
	const name = "siem.%[1]d"
	if status, raw := put("on", "siem", 60); status != http.StatusOK {
		t.Fatalf("feed: %d %s", status, raw)
	}
	if status, raw := put("rename", name, 60); status != http.StatusOK {
		t.Fatalf("rename: %d %s", status, raw)
	}
	status, raw := put("slow", name, 86400)
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, approvalNamed(raw)[0])
	if err != nil {
		t.Fatalf("change = %d %s: %v", status, raw, err)
	}
	facts, _ := json.Marshal(request.Facts)
	if strings.Contains(string(facts), "send every 60 seconds instead") {
		t.Errorf("the feed is to send every 86400 seconds; the second person reads %s", facts)
	}
}

// A custom role that only a group rule of the identity provider gives has no holder until
// somebody signs in. Giving it a right to decide is still decided by two people.
func TestServedARoleThatOnlyAGroupRuleGivesIsDecidedByTwo(t *testing.T) {
	h := newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1,
		// The paid sign-in itself is not under test: what counts is that a mapping exists.
		TenantAuthFactory: func(editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
			return editionseam.TenantAuthConfig{}, nil
		},
		SCIM: config.SCIM{Enabled: true, Tokens: []config.SCIMToken{{Name: "okta", TenantID: "f7000000-0000-4000-8000-000000000001",
			GroupRoles: map[string]string{"release-managers": "release-manager"}}}}})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	define := func(key, role string) (int, string) {
		status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/roles/"+role, admin, key,
			map[string]any{"permissions": []string{"certs:read", "keys:approve"}, "reason": "releases"})
		return status, string(raw)
	}
	if status, raw := define("unmapped", "nobody-gets-this"); status != http.StatusOK {
		t.Fatalf("control: a role that nobody holds and no rule gives = %d %s", status, raw)
	}
	status, raw := define("mapped", "release-manager")
	if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
		t.Fatalf("one person gave a group a role with the right to decide = %d %s", status, raw)
	}
}

// An automatic sync reads a key before it deletes it. A value that somebody else put there
// is announced and, where the sync holds changed values, kept. Otherwise a delete that waits
// for a right still leaves a value that changed while it waited.
func TestServedAnAutomaticScopedDeleteLooksBeforeItDeletes(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}
	var mayDelete atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".DeleteSecret") && !mayDelete.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"AccessDeniedException","Message":"not authorized to perform this action"}`)
			return
		}
		account.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	// A default installation keeps a deleted secret's history for a while, which tells what
	// was delivered from it.
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)},
		func(d *Deps) { d.DeletedSecretRetention = 30 * 24 * time.Hour })
	for _, name := range []string{"db", "queue", "api"} {
		h.request(http.MethodPost, "/api/v1/secrets/store", "value-"+name, map[string]any{"name": "shop/prod/" + name, "value": "from-trstctl"}, http.StatusCreated)
	}
	definition := map[string]any{"name": "shop-prod", "source_prefix": "shop/prod/", "target": "aws", "destination_prefix": "shop",
		"delete_scope": "managed", "mode": "auto", "outside_change": "hold"}
	var def struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs", "define", definition, http.StatusCreated), &def); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	named := func(suffix string) string {
		for key := range account.stored {
			if strings.HasSuffix(key, suffix) {
				return key
			}
		}
		t.Fatalf("not delivered: %v", account.stored)
		return ""
	}
	db, queue := named("db"), named("queue")
	remove := func(name string) {
		status, raw := secretsReqKey(t, h.servedHarness, http.MethodDelete, "/api/v1/secrets/store/shop/prod/"+name, h.token, "gone-"+name, nil)
		if status >= 300 {
			t.Fatalf("delete the source = %d %s", status, raw)
		}
	}
	mayDelete.Store(true)
	account.set(db, map[string]string{"SecretString": "set by the team"}) // #nosec G101 -- a made-up value of this test (CWE-798)
	remove("db")
	h.reconcile()
	preview := string(h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs/"+def.ID+"/preview", "", nil, http.StatusOK))
	if account.get(db) == nil || !strings.Contains(preview, "a value that this sync did not deliver") {
		t.Fatalf("a changed value was deleted by the automatic sync, or the plan does not say: %v %s", account.get(db), preview)
	}

	mayDelete.Store(false)
	remove("queue")
	h.reconcile()
	account.set(queue, map[string]string{"SecretString": "set while the delete waited"}) // #nosec G101 -- a made-up value of this test (CWE-798)
	mayDelete.Store(true)
	driveSecretOutbox(t, h.servedHarness)
	if account.get(queue) == nil {
		t.Fatal("the delete that waited took a value that somebody else wrote")
	}
}
