// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// real is the API as the program resolves its callers: by access key or browser session.
func (w *world) real(options ...api.Option) *api.API {
	return api.New(w.st, orchestrator.NewIdempotency(w.st), w.orch, append(options, api.WithAccessCampaigns(w.service))...)
}

func ask(t *testing.T, a *api.API, bearer, method, path string, body any) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set("Idempotency-Key", uuid.NewString())
	r.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	a.ServeHTTP(res, r)
	return res.Code, res.Body.String()
}

func (w *world) campaign(by string, def map[string]any) string {
	w.t.Helper()
	var out accessreviews.CampaignView
	w.must(by, http.MethodPost, "/api/v1/access/campaigns", def, &out)
	return out.ID
}

func (w *world) status(subject string) (string, []string) {
	w.t.Helper()
	m, err := w.st.GetTenantMember(w.t.Context(), w.tenant, subject)
	w.ok(err)
	return m.Status, m.Roles
}

// The guide: "Nobody can make an API key for another member's account through the console, API or
// command line, so nobody decides in a reviewer's name."
func TestNobodyDecidesARowInTheReviewersName(t *testing.T) {
	w := newWorld(t)
	w.role("reviewer", authz.AccessReview, authz.AccessRead)
	w.member("admin", "admin")
	w.member("olga", "operator")
	w.member("friend", "viewer")
	w.member("paylead", "reviewer")
	id := w.campaign("admin", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"person"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"paylead"}}}, "every_months": 0, "escalate_to": "admin"})
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	friend := row(t, round, "member:friend")
	if friend.Reviewer != "paylead" {
		t.Fatalf("reviewer %q", friend.Reviewer)
	}
	var bundle struct{ ID string }
	// No bundle carries access:review; a run in the reviewer's name with what a bundle may carry decides nothing.
	if code, text := w.call("olga", http.MethodPost, "/api/v1/access/bundles", map[string]any{"name": "a", "permissions": []string{"access:review"}, "audiences": []string{"ci"}}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("a bundle with access:review: %d %s", code, text)
	}
	w.must("olga", http.MethodPost, "/api/v1/access/bundles", map[string]any{"name": "b", "permissions": []string{"access:read"}, "audiences": []string{"ci"}}, &bundle)
	w.must("olga", http.MethodPost, "/api/v1/access/bundles/"+bundle.ID+"/grants", map[string]any{"principal_type": "user", "principal": "paylead"}, nil)
	var run struct{ Token string }
	w.must("olga", http.MethodPost, "/api/v1/access/runs", map[string]any{"principal": "paylead", "bundle_ids": []string{bundle.ID}}, &run)
	code, text := ask(t, w.real(), run.Token, http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
		map[string]any{"decisions": []any{map[string]any{"item_id": friend.ID, "decision": "keep"}}})
	w.start()
	after := row(t, w.round("admin", round.ID), friend.Ref)
	if code == http.StatusOK || after.Decision != "" {
		t.Errorf("olga decided paylead's row with a key that olga made: %d %s; the row says decision=%q decided_by=%q", code, text, after.Decision, after.DecidedBy)
	}
}

// An operator may not touch an administrator. A round of an administrator's review does it for them.
func TestAReviewRemovesNobodyThatItsReviewerMayNotRemove(t *testing.T) {
	setup := func(t *testing.T, undecided string) (*world, string) {
		w := newWorld(t)
		w.member("admin", "admin")
		w.member("second", "admin")
		w.member("third", "admin")
		w.member("olga", "operator")
		if code, text := w.call("olga", http.MethodPost, "/api/v1/access/members/second/offboard", map[string]any{"reason": "x"}, nil); code != http.StatusForbidden {
			t.Fatalf("control: olga removes an administrator by hand: %d %s", code, text)
		}
		return w, w.campaign("admin", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"person"}},
			"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"third", "admin"}}}, "every_months": 12, "window_days": 30, "undecided": undecided,
			"escalate_to": "admin", "first_start": time.Now().Add(300 * 24 * time.Hour)})
	}
	t.Run("a round of one second, and the rule for what nobody decides", func(t *testing.T) {
		w, id := setup(t, "withdraw")
		w.must("olga", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{"ends_at": w.clock.Add(time.Second)}, nil)
		w.clock = w.clock.Add(2 * time.Second)
		w.tick()
		w.tick()
		for _, who := range []string{"second", "third"} {
			if status, _ := w.status(who); status != "active" {
				t.Errorf("%s (admin) is %s: nobody decided it, olga (operator) set the end one second ahead", who, status)
			}
		}
	})
	t.Run("a row that the operator moves to themselves", func(t *testing.T) {
		w, id := setup(t, "leave")
		var round accessreviews.RoundView
		w.must("olga", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
		second := row(t, round, "member:second")
		move := map[string]any{"item_ids": []string{second.ID}, "reviewer": "olga", "reason": "I take it"}
		if code, text := w.call("olga", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/reassign", move, nil); code != http.StatusForbidden {
			t.Errorf("olga takes the row about an administrator: %d %s", code, text)
		}
		// Given the row by somebody else, olga decides it, and it stays for somebody who may.
		w.must("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/reassign", move, nil)
		w.must("olga", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
			map[string]any{"decisions": []any{map[string]any{"item_id": second.ID, "decision": "withdraw", "reason": "bye"}}}, nil)
		w.tick()
		if status, _ := w.status("second"); status != "active" {
			got := row(t, w.round("admin", round.ID), "member:second")
			t.Errorf("second (admin) is %s: decided by %s (operator), carried out by %s", status, got.DecidedBy, got.CarriedBy)
		}
	})
}

// A key of an administrator that may not assign roles sets up a review, and the worker acts with
// everything that the administrator may do.
func TestAReviewActsWithNoMoreThanTheKeyThatMadeIt(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("second", "admin")
	w.member("pat", "viewer")
	var key struct{ Token string }
	w.must("admin", http.MethodPost, "/api/v1/access/api-tokens", map[string]any{"subject": "admin", "scopes": []string{"access:write", "access:read"}, "expires_at": time.Now().Add(24 * time.Hour)}, &key)
	a := w.real()
	if code, text := ask(t, a, key.Token, http.MethodPost, "/api/v1/access/members/second/offboard", map[string]any{"reason": "x"}); code != http.StatusForbidden {
		t.Fatalf("control: the key removes an administrator by hand: %d %s", code, text)
	}
	code, text := ask(t, a, key.Token, http.MethodPost, "/api/v1/access/campaigns", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"person"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"admin", "second"}}}, "every_months": 0, "undecided": "withdraw", "escalate_to": "admin", "first_start": time.Now().Add(300 * 24 * time.Hour)})
	if code != http.StatusCreated {
		t.Fatalf("campaign: %d %s", code, text)
	}
	var c accessreviews.CampaignView
	w.ok(json.Unmarshal([]byte(text), &c))
	if code, text := ask(t, a, key.Token, http.MethodPost, "/api/v1/access/campaigns/"+c.ID+"/rounds", map[string]any{"ends_at": w.clock.Add(time.Second)}); code != http.StatusCreated {
		t.Fatalf("round: %d %s", code, text)
	}
	w.clock = w.clock.Add(2 * time.Second)
	w.tick()
	w.tick()
	for _, who := range []string{"second", "pat"} {
		if status, _ := w.status(who); status != "active" {
			t.Errorf("%s is %s: the key holds access:write and access:read only", who, status)
		}
	}
}

// The guide: "Nobody moves a row about their own access, or names the delegate of somebody who
// decides about it."
func TestNobodyChoosesWhoDecidesAboutThemselves(t *testing.T) {
	w := newWorld(t)
	w.role("reviewer", authz.AccessReview, authz.AccessRead)
	w.member("boss", "admin")
	w.member("bob", "admin")
	w.member("opslead", "reviewer")
	w.member("friend", "reviewer")
	id := w.campaign("boss", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"person"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"opslead"}}}, "every_months": 0, "escalate_to": "boss", "first_start": time.Now().Add(time.Hour)})
	delegation := map[string]any{"reviewer": "opslead", "delegate": "friend", "until": w.clock.Add(300 * 24 * time.Hour), "reason": "away"}
	code, _ := w.call("bob", http.MethodPost, "/api/v1/access/delegations", delegation, nil)
	var round accessreviews.RoundView
	w.must("boss", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	if again, text := w.call("bob", http.MethodPost, "/api/v1/access/delegations", delegation, nil); again != http.StatusForbidden {
		t.Fatalf("control: with the round open bob is refused: %d %s", again, text)
	}
	bobs := row(t, round, "member:bob")
	var out accessreviews.Decisions
	got, _ := w.call("friend", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
		map[string]any{"decisions": []any{map[string]any{"item_id": bobs.ID, "decision": "keep"}}}, &out)
	if code == http.StatusCreated && got == http.StatusOK {
		after := row(t, w.round("boss", round.ID), "member:bob")
		t.Errorf("bob named the person who decided bob's access: %s by %s for %s", after.Decision, after.DecidedBy, after.OnBehalfOf)
	}
}

// A person whom the identity provider makes an administrator and whom the member record holds
// down to viewer. The review takes the role "viewer" away.
func TestAWithdrawnRoleNeverGivesMore(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("second", "admin")
	w.member("pat", "viewer")
	sessions := auth.NewSessionIssuer([]byte("review-session-test-secret-0123456789abcdef"), time.Hour)
	cookie, err := sessions.Issue("pat", w.tenant, "pat@x.test", []string{"admin"}) // what the provider's group gives
	w.ok(err)
	ask := func(path string) (int, string) {
		a := w.real(api.WithAuth(api.AuthConfig{Sessions: sessions}))
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Cookie", "__Host-trstctl_session="+cookie+"; trstctl_session="+cookie)
		res := httptest.NewRecorder()
		a.ServeHTTP(res, r)
		return res.Code, res.Body.String()
	}
	roles := func() string {
		code, body := ask("/auth/me")
		var me struct{ Roles []string }
		if code != http.StatusOK || json.Unmarshal([]byte(body), &me) != nil {
			t.Fatalf("/auth/me = %d %s", code, body)
		}
		return strings.Join(me.Roles, ",")
	}
	// The guard asks for audit:read. Behind it this fixture has no audit log and answers 500.
	members := func() int {
		code, _ := ask("/api/v1/audit/events")
		t.Logf("pat's roles: %s; pat reads the audit log: %d", roles(), code)
		return code
	}
	if code := members(); code != http.StatusForbidden {
		t.Fatalf("control: pat is held down to viewer: %d", code)
	}
	w.start()
	// The program has one API: the reviews follow its sign-in settings.
	w.api = w.newAPI(api.WithAccessCampaigns(w.service), api.WithAuth(api.AuthConfig{Sessions: sessions}))
	id := w.campaign("admin", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"role"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"second"}}}, "every_months": 0, "escalate_to": "second", "first_start": time.Now().Add(time.Hour)})
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	pats := row(t, round, "member-role:viewer:pat")
	w.must("second", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
		map[string]any{"decisions": []any{map[string]any{"item_id": pats.ID, "decision": "withdraw", "reason": "pat needs nothing here"}}}, nil)
	w.tick()
	after := row(t, w.round("admin", round.ID), pats.Ref)
	if code := members(); code != http.StatusForbidden {
		t.Errorf("after the withdrawal pat holds %q (audit log: %d); the row says %s: %s", roles(), code, after.Withdrawal, after.Detail)
	}
}

// Whoever used a brokered account in the last 90 days does not review it. In an organization with
// more than 5,000 sessions in that time the newest ones are not seen.
func TestTheNewestUsersOfAnAccountDoNotReviewIt(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("user", "operator")
	now := time.Now().UTC()
	w.ok(w.st.WithTenant(t.Context(), w.tenant, func(tx pgx.Tx) error {
		for _, id := range []string{"orders-db", "busy-db"} {
			if err := w.st.ApplyPAMTargetRegisteredTx(t.Context(), tx, store.PAMTarget{TenantID: w.tenant, TargetType: "postgres", ID: id,
				Host: "db.x.test", Port: 5432, RegisteredBy: "admin", RegisteredAt: now.Add(-100 * 24 * time.Hour)}); err != nil {
				return err
			}
		}
		first := uuid.NewString()
		if err := w.st.ApplyPAMSessionStartedTx(t.Context(), tx, store.PAMSession{TenantID: w.tenant, ID: first, TargetType: "postgres", TargetID: "busy-db",
			Role: "reader", Status: "expired", Subject: "batch", RequestedBy: "batch", Delivery: "direct", StartedAt: now.Add(-80 * 24 * time.Hour), ExpiresAt: now.Add(-80*24*time.Hour + time.Hour), IdempotencyKey: first}); err != nil {
			return err
		}
		var columns string
		if err := tx.QueryRow(t.Context(), `SELECT string_agg(CASE column_name WHEN 'id' THEN 'gen_random_uuid()' WHEN 'idempotency_key' THEN 'gen_random_uuid()::text'
				WHEN 'started_at' THEN 'started_at + n * interval ''1 minute''' WHEN 'expires_at' THEN 'expires_at + n * interval ''1 minute''' ELSE column_name END, ',' ORDER BY ordinal_position)
			FROM information_schema.columns WHERE table_name = 'pam_sessions' AND table_schema = 'public' AND is_generated = 'NEVER'`).Scan(&columns); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO pam_sessions SELECT `+columns+` FROM pam_sessions, generate_series(1, 4999) n WHERE tenant_id = $1 AND id = $2`, w.tenant, first); err != nil {
			return err
		}
		return w.st.ApplyPAMSessionStartedTx(t.Context(), tx, store.PAMSession{TenantID: w.tenant, ID: uuid.NewString(), TargetType: "postgres", TargetID: "orders-db",
			Role: "reader", Status: "active", Subject: "user", RequestedBy: "user", Delivery: "direct", StartedAt: now.Add(-24 * time.Hour), ExpiresAt: now.Add(-23 * time.Hour), IdempotencyKey: "yesterday"})
	}))
	id := w.campaign("admin", map[string]any{"name": "accounts", "every_months": 0, "escalate_to": "admin", "first_start": time.Now().Add(time.Hour),
		"scope":     map[string]any{"type": "organization", "kinds": []string{"privileged_account"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"user", "admin"}}}})
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	for _, it := range round.Items {
		if it.Ref == "pam-account:postgres/orders-db" && (it.Reviewer == "user" || strings.Contains(strings.Join(it.Facts, " "), "no session")) {
			t.Errorf("user had a session on orders-db yesterday; the row goes to %q and says %q", it.Reviewer, it.Facts)
		}
	}
}

// A viewer may not read secrets projects (secrets:read). The round lists who is in them.
func TestAReviewShowsSecretsProjectsOnlyToWhoMaySeeThem(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("second", "admin")
	w.member("vera", "viewer")
	team := w.owner(store.OwnerTeam, "m-and-a", "", "Board", "admin@x.test")
	w.ok(w.orch.CreateSecretProject(t.Context(), w.tenant, projections.SecretProjectCreated{Slug: "project-falcon-takeover", Name: "Falcon takeover", OwnerID: team.ID, CreatedBy: "admin",
		Environments: []projections.SecretProjectEnvironment{{Slug: "prod", Restricted: true}}}))
	w.ok(w.orch.GrantSecretProjectMember(t.Context(), w.tenant, projections.SecretProjectMemberGranted{Project: "project-falcon-takeover", Subject: "second", Role: "admin", GrantedBy: "admin"}))
	if code, text := w.call("vera", http.MethodGet, "/api/v1/secrets/projects", nil, nil); code != http.StatusForbidden {
		t.Fatalf("control: %d %s", code, text)
	}
	id := w.campaign("admin", map[string]any{"name": "projects", "every_months": 0, "escalate_to": "admin", "first_start": time.Now().Add(time.Hour),
		"scope": map[string]any{"type": "organization", "kinds": []string{"secrets_project"}}, "reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"admin"}}}})
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	if code, text := w.call("vera", http.MethodGet, "/api/v1/access/campaign-rounds/"+round.ID, nil, nil); code == http.StatusOK && strings.Contains(text, "project-falcon-takeover") {
		t.Errorf("vera (viewer) reads the project and its member: %s", text)
	}
}
