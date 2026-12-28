// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type estate struct {
	*world
	payIdentity          string
	aliceKey, bobKey     string
	payments, operations string
	// as is the administrator who reads.
	as                           string
	aliceRef, bobRef, projectRef string
}

// departments builds two departments with their own reviewers.
func departments(t *testing.T) *estate {
	w := newWorld(t)
	w.role("reviewer", authz.AccessReview, authz.AccessRead, authz.OwnersRead)
	w.member("admin", "admin")
	w.member("admin2", "admin")
	// paylead runs the secrets project too, so may remove its members.
	w.member("paylead", "reviewer", "secrets-developer")
	w.member("deputy", "reviewer")
	w.member("opslead", "reviewer")
	w.member("cfo", "reviewer")
	w.member("alice", "viewer")
	w.member("bob", "viewer")
	// A second account of alice, told apart only by the name.
	w.memberAt("alice-ops", "alice@x.test", "reviewer")
	team := w.owner(store.OwnerTeam, "payments-team", "", "Payments", "paylead@x.test", "deputy@x.test")
	w.owner(store.OwnerUser, "alice", "alice@x.test", "Payments", "paylead@x.test")
	w.owner(store.OwnerUser, "paylead", "paylead@x.test", "Payments", "cfo@x.test")
	w.owner(store.OwnerTeam, "operations-team", "", "Operations", "opslead@x.test")
	w.owner(store.OwnerUser, "bob", "bob@x.test", "Operations", "opslead@x.test")
	w.owner(store.OwnerUser, "admin", "admin@x.test", "Operations", "opslead@x.test")
	e := &estate{world: w, as: "admin", aliceKey: w.token("alice", "certs:read"), bobKey: w.token("bob", "certs:read")}
	identity, err := w.orch.CreateIdentity(t.Context(), w.tenant, store.Identity{TenantID: w.tenant, Kind: store.KindWorkloadIdentity, Name: "payments-worker", OwnerID: team.ID})
	w.ok(err)
	e.payIdentity = identity.ID
	w.ok(w.orch.CreateSecretProject(t.Context(), w.tenant, projections.SecretProjectCreated{Slug: "payvault", Name: "Pay vault", OwnerID: team.ID, CreatedBy: "admin",
		Environments: []projections.SecretProjectEnvironment{{Slug: "prod", Restricted: true}}}))
	for subject, role := range map[string]string{"paylead": "admin", "alice": "developer"} {
		w.ok(w.orch.GrantSecretProjectMember(t.Context(), w.tenant, projections.SecretProjectMemberGranted{Project: "payvault", Subject: subject, Role: role, GrantedBy: "admin"}))
	}
	e.aliceRef, e.bobRef, e.projectRef = "token:"+e.aliceKey, "token:"+e.bobKey, "secret-member:payvault:alice"
	create := func(name, unit string) string {
		var out accessreviews.CampaignView
		w.must("admin", http.MethodPost, "/api/v1/access/campaigns", map[string]any{"name": name,
			"scope":        map[string]any{"type": "department", "value": unit},
			"reviewers":    []any{map[string]any{"kind": "manager"}, map[string]any{"kind": "owner"}},
			"every_months": 3, "window_days": 14, "remind_days": 7, "escalate_days": 3, "undecided": "withdraw", "escalate_to": "cfo"}, &out)
		return out.ID
	}
	e.payments, e.operations = create("Payments quarterly", "Payments"), create("Operations quarterly", "Operations")
	return e
}

func (e *estate) latest(campaign string) accessreviews.RoundSummary {
	e.t.Helper()
	var out struct{ Items []accessreviews.CampaignView }
	e.must(e.as, http.MethodGet, "/api/v1/access/campaigns", nil, &out)
	for _, c := range out.Items {
		if c.ID == campaign && len(c.Rounds) > 0 {
			return c.Rounds[0]
		}
	}
	e.t.Fatalf("campaign %s has no round", campaign)
	return accessreviews.RoundSummary{}
}

func (e *estate) decide(actor, round string, item accessreviews.ItemView, body map[string]any) (int, accessreviews.Decisions, string) {
	e.t.Helper()
	body["item_id"] = item.ID
	var out accessreviews.Decisions
	code, text := e.call(actor, http.MethodPost, "/api/v1/access/campaign-rounds/"+round+"/decisions", map[string]any{"decisions": []any{body}}, &out)
	return code, out, text
}

func keep() map[string]any { return map[string]any{"decision": "keep"} }
func withdraw() map[string]any {
	return map[string]any{"decision": "withdraw", "reason": "left the project"}
}

func TestQuarterAcrossTwoDepartments(t *testing.T) {
	e := departments(t)
	e.tick() // both campaigns are due: the first rounds start by themselves
	pay, ops := e.latest(e.payments), e.latest(e.operations)
	p, o := e.round("admin", pay.ID), e.round("admin", ops.ID)

	// Reviewers by rule, independent of who is reviewed.
	for ref, want := range map[string]string{
		"member:alice": "paylead", "member-role:viewer:alice": "paylead", e.aliceRef: "paylead", e.projectRef: "paylead",
		"member:paylead": "cfo", "secret-member:payvault:paylead": "cfo",
	} {
		if got := row(t, p, ref); got.Reviewer != want {
			t.Errorf("%s is reviewed by %q (%s), want %q", ref, got.Reviewer, got.ReviewerRule, want)
		}
	}
	if got := row(t, p, "id:"+e.payIdentity); got.Reviewer != "deputy" {
		t.Errorf("the machine's manager is the next name of its owner record, got %q (%s)", got.Reviewer, got.ReviewerRule)
	}
	for ref, want := range map[string]string{"member:bob": "opslead", e.bobRef: "opslead", "member:admin": "opslead"} {
		if got := row(t, o, ref); got.Reviewer != want {
			t.Errorf("%s is reviewed by %q (%s), want %q", ref, got.Reviewer, got.ReviewerRule, want)
		}
	}
	for _, it := range p.Items {
		if strings.Contains(it.Ref, e.bobKey) || it.Ref == "member:bob" {
			t.Errorf("the Payments review lists Operations access: %s", it.Ref)
		}
	}
	// One message for each reviewer, with everything that waits.
	for email, rows := range map[string]string{"paylead@x.test": "waits for your decision", "opslead@x.test": "Operations quarterly", "cfo@x.test": "Payments quarterly"} {
		if e.told(email, rows) != 1 {
			t.Errorf("%s was told %d times, want once", email, e.told(email, rows))
		}
	}
	e.tick()
	if n := e.told("paylead@x.test", "Payments quarterly"); n != 1 {
		t.Errorf("paylead got %d messages after a second pass", n)
	}

	// Nobody reviews their own access: not alice, not her second account, not through
	// a delegate, not by moving the row.
	alices := row(t, p, e.aliceRef)
	for _, actor := range []string{"alice-ops"} {
		if code, _, text := e.decide(actor, pay.ID, alices, keep()); code != http.StatusForbidden || !strings.Contains(text, "your own access") {
			t.Fatalf("%s decided on alice's key: %d %s", actor, code, text)
		}
	}
	if code, _, _ := e.decide("alice", pay.ID, alices, keep()); code != http.StatusForbidden {
		t.Fatalf("alice may not decide at all: %d", code)
	}
	until := e.clock.Add(48 * time.Hour)
	for _, delegate := range []string{"alice", "alice-ops"} {
		code, text := e.call("paylead", http.MethodPost, "/api/v1/access/delegations", map[string]any{"delegate": delegate, "until": until, "reason": "leave"}, nil)
		if delegate == "alice" && code != http.StatusUnprocessableEntity {
			t.Fatalf("a delegate without the permission: %d %s", code, text)
		}
		if delegate == "alice-ops" && code != http.StatusCreated {
			t.Fatalf("delegating to alice-ops: %d %s", code, text)
		}
	}
	// The delegation exists, and still alice's own rows are closed to her account.
	if code, _, text := e.decide("alice-ops", pay.ID, alices, keep()); code != http.StatusForbidden {
		t.Fatalf("a delegate decided on their own access: %d %s", code, text)
	}
	if code, text := e.call("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+pay.ID+"/reassign",
		map[string]any{"item_ids": []string{alices.ID}, "reviewer": "alice-ops", "reason": "try"}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("alice's row moved to her second account: %d %s", code, text)
	}
	own := row(t, o, "member:admin")
	if code, text := e.call("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+ops.ID+"/reassign",
		map[string]any{"item_ids": []string{own.ID}, "reviewer": "cfo", "reason": "try"}, nil); code != http.StatusForbidden {
		t.Fatalf("the administrator chose who reviews them: %d %s", code, text)
	}

	// The reviewer is away: a delegate decides for them, and the row says so.
	e.must("paylead", http.MethodPost, "/api/v1/access/delegations", map[string]any{"delegate": "deputy", "until": until, "reason": "leave"}, nil)
	if e.told("deputy@x.test", "Payments quarterly") < 1 {
		t.Error("the delegate was not asked")
	}
	code, out, text := e.decide("deputy", pay.ID, alices, withdraw())
	if code != http.StatusOK || len(out.Decided) != 1 {
		t.Fatalf("delegate withdraws alice's key: %d %s", code, text)
	}
	got := row(t, e.round("admin", pay.ID), e.aliceRef)
	if got.DecidedBy != "deputy" || got.OnBehalfOf != "paylead" || got.Withdrawal != accessreviews.WithdrawalOpen {
		t.Fatalf("after the delegate's decision: %+v", got)
	}
	// The delegate may not revoke the key by hand, so it stays, also after a restart,
	// until somebody who may takes it away.
	e.start()
	e.tick()
	if got = row(t, e.round("admin", pay.ID), e.aliceRef); got.Withdrawal != accessreviews.WithdrawalOpen {
		t.Fatalf("the key went with somebody else's rights: %+v", got)
	}
	e.must("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+pay.ID+"/withdrawals", map[string]any{"item_id": got.ID}, nil)
	got = row(t, e.round("admin", pay.ID), e.aliceRef)
	if got.Withdrawal != accessreviews.WithdrawalProven || !strings.Contains(got.Detail, "refuses this key") || got.CarriedBy != "admin" || got.CheckedAt == nil {
		t.Fatalf("alice's key: %+v", got)
	}
	// The decided row cannot be decided again.
	if code, _, _ := e.decide("paylead", pay.ID, got, keep()); code != http.StatusConflict {
		t.Fatalf("decided twice: %d", code)
	}

	// A withdrawal with the reviewer's own decision and an exception.
	role := row(t, p, "member-role:viewer:alice")
	if code, _, text := e.decide("paylead", pay.ID, role, withdraw()); code != http.StatusOK {
		t.Fatalf("withdraw the role: %d %s", code, text)
	}
	project := row(t, p, e.projectRef)
	ends := e.clock.Add(40 * 24 * time.Hour)
	exception := map[string]any{"decision": "exception", "reason": "month end close", "accountable": "cfo", "control": "session recording", "ends_at": ends}
	bad := map[string]any{"decision": "exception", "reason": "x", "accountable": "alice", "control": "y", "ends_at": ends}
	if code, _, _ := e.decide("paylead", pay.ID, project, bad); code != http.StatusBadRequest {
		t.Fatalf("the holder answered for their own exception: %d", code)
	}
	if code, _, text := e.decide("paylead", pay.ID, project, exception); code != http.StatusOK {
		t.Fatalf("exception: %d %s", code, text)
	}
	if code, _, text := e.decide("paylead", pay.ID, row(t, p, "member:alice"), keep()); code != http.StatusOK {
		t.Fatalf("keep: %d %s", code, text)
	}

	// Operations: a withdrawal that fails stays open and visible. The
	// administrator's membership is withdrawn; their own rights cannot remove them.
	admins := row(t, o, "member:admin")
	if code, _, text := e.decide("opslead", ops.ID, admins, withdraw()); code != http.StatusOK {
		t.Fatalf("withdraw admin: %d %s", code, text)
	}
	e.tick()
	failed := row(t, e.round("admin2", ops.ID), "member:admin")
	if failed.Withdrawal != accessreviews.WithdrawalOpen || !strings.Contains(failed.Detail, "still active") {
		t.Fatalf("a withdrawal that cannot be made: %+v", failed)
	}
	if code, _, text := e.decide("opslead", ops.ID, row(t, o, e.bobRef), keep()); code != http.StatusOK {
		t.Fatalf("keep bob's key: %d %s", code, text)
	}

	// The reviewed reviewer's rows are cfo's; a key that paylead made for a script
	// is paylead's access too.
	// cfo is named by a Payments owner record, so paylead reviews cfo in turn.
	for _, it := range e.round("cfo", pay.ID).Items {
		if (it.Reviewer == "cfo" || it.Reviewer == "paylead") && it.Decision == "" {
			if code, _, text := e.decide(it.Reviewer, pay.ID, it, keep()); code != http.StatusOK {
				t.Fatalf("%s keeps %s: %d %s", it.Reviewer, it.Ref, code, text)
			}
		}
	}
	// Reminder, then escalation to the named person, once each.
	e.clock = pay.EndsAt.Add(-6 * 24 * time.Hour)
	e.tick()
	e.tick()
	if e.told("deputy@x.test", "Reminder:") != 1 {
		t.Errorf("deputy reminders = %d", e.told("deputy@x.test", "Reminder:"))
	}
	e.clock = pay.EndsAt.Add(-2 * 24 * time.Hour)
	e.tick()
	e.tick()
	if n := e.told("cfo@x.test", "still has undecided rows"); n != 2 {
		t.Errorf("escalations to cfo = %d, want one for each department", n)
	}

	// The end of the window: what nobody decided is withdrawn, as configured.
	e.clock = pay.EndsAt.Add(time.Minute)
	e.tick()
	e.tick()
	closed := e.round("admin2", pay.ID)
	if closed.State != "closed" || closed.Counts.Waiting != 0 {
		t.Fatalf("after the end: %+v", closed.Counts)
	}
	if machine := row(t, closed, "id:"+e.payIdentity); !machine.ByDefault || machine.Decision != "withdraw" || machine.Withdrawal != accessreviews.WithdrawalProven {
		t.Errorf("the row that the deputy did not decide: %+v", machine)
	}
	if code, _, _ := e.decide("paylead", pay.ID, row(t, closed, "member:alice"), keep()); code != http.StatusConflict {
		t.Fatalf("decided after the end: %d", code)
	}

	// The result is signed and verifies with the audit key alone.
	var result api.CertificationResult
	e.must("admin2", http.MethodGet, "/api/v1/access/campaign-rounds/"+ops.ID+"/result", nil, &result)
	public, err := e.key.PublicJWKS()
	e.ok(err)
	keys, err := jose.ParseJWKSet(public)
	e.ok(err)
	payload, err := keys.VerifyArtifact(result.Signature, jose.ArtifactAccessCampaignResult)
	e.ok(err)
	var signed struct {
		StayedOpen []string `json:"stayed_open"`
		Rows       []struct {
			Ref       string `json:"access_ref"`
			DecidedBy string `json:"decided_by"`
		} `json:"rows"`
	}
	e.ok(json.Unmarshal(payload, &signed))
	if !slices.Contains(signed.StayedOpen, "member:admin") || len(signed.Rows) != len(o.Items) {
		t.Fatalf("signed result: %s", payload)
	}
	// The second administrator takes it away with their own rights.
	e.must("admin2", http.MethodPost, "/api/v1/access/campaign-rounds/"+ops.ID+"/withdrawals", map[string]any{"item_id": admins.ID}, nil)
	if after := row(t, e.round("admin2", ops.ID), "member:admin"); after.Withdrawal != accessreviews.WithdrawalProven || after.CarriedBy != "admin2" {
		t.Fatalf("after the second administrator: %+v", after)
	}

	// The exception is asked about before its end, then ends by itself and the
	// access goes.
	e.clock = ends.Add(-10 * 24 * time.Hour)
	e.tick()
	var queue struct {
		Exceptions []accessreviews.ExceptionView `json:"exceptions"`
	}
	e.must("paylead", http.MethodGet, "/api/v1/access/campaign-queue", nil, &queue)
	if len(queue.Exceptions) != 1 || e.told("cfo@x.test", "The exception for") != 1 {
		t.Fatalf("asked about the exception: %d in the queue, cfo told %d times", len(queue.Exceptions), e.told("cfo@x.test", "The exception for"))
	}
	e.clock = ends.Add(time.Hour)
	e.tick()
	ended := row(t, e.round("cfo", pay.ID), e.projectRef)
	if ended.Withdrawal != accessreviews.WithdrawalProven || ended.Decision != "exception" {
		t.Fatalf("after the exception ran out: %+v", ended)
	}

	// The second quarter starts from the first.
	e.clock = pay.StartedAt.AddDate(0, 3, 1)
	e.tick()
	// The first administrator left in the Operations review.
	e.as = "admin2"
	second := e.latest(e.payments)
	if second.Number != 2 || second.ID == pay.ID {
		t.Fatalf("second quarter: %+v", second)
	}
	next := e.round("cfo", second.ID)
	kept := row(t, next, "member:alice")
	if kept.Change != "reviewed_before" || kept.Previous != "keep" {
		t.Errorf("alice in the second quarter: %q %q", kept.Change, kept.Previous)
	}
	for _, it := range next.Items {
		if it.Ref == e.aliceRef {
			t.Error("the withdrawn key is listed again")
		}
	}

	// Every state is in the history: a read model built again from the events
	// reads the same, both quarters.
	views := func() string {
		raw, err := json.Marshal([]any{e.round("cfo2", pay.ID), e.round("cfo2", second.ID), e.round("cfo2", ops.ID)})
		e.ok(err)
		return string(raw)
	}
	e.member("cfo2", "reviewer")
	before := views()
	projection := accessreviews.NewProjection(e.st)
	e.ok(projection.Reset(t.Context()))
	e.ok(e.log.Replay(t.Context(), 0, func(ev events.Event) error { return projection.Apply(t.Context(), ev) }))
	if after := views(); after != before {
		t.Fatalf("after a rebuild:\n%s\nbefore:\n%s", after, before)
	}
}

// The person under review cannot make an access key in the reviewer's name, so
// they cannot decide as the reviewer.
func TestNobodyMakesAKeyInTheReviewersName(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("other", "admin")
	code, text := w.call("admin", http.MethodPost, "/api/v1/access/api-tokens", map[string]any{"subject": "other", "scopes": []string{"access:review"}}, nil)
	if code != http.StatusForbidden {
		t.Fatalf("made a key for another member: %d %s", code, text)
	}
}

// Every column that the erasure of a person reaches can be read and rewritten.
func TestPersonColumnsOfThePackage(t *testing.T) {
	w := newWorld(t)
	w.ok(w.st.WithTenant(t.Context(), w.tenant, func(tx pgx.Tx) error {
		return w.st.CheckPrivacyPersonColumnsTx(t.Context(), tx, w.tenant)
	}))
}

func TestWithoutAndAfterTheLicense(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("second", "admin")
	// No license attached the service: every way in says the same sentence.
	licensed := w.api
	w.api = w.newAPI()
	id := uuid.NewString()
	for _, route := range [][2]string{
		{"GET", "/campaigns"}, {"POST", "/campaigns"}, {"POST", "/campaigns/" + id + "/stop"}, {"POST", "/campaigns/" + id + "/rounds"},
		{"GET", "/campaign-rounds/" + id}, {"POST", "/campaign-rounds/" + id + "/close"}, {"POST", "/campaign-rounds/" + id + "/reassign"},
		{"POST", "/campaign-rounds/" + id + "/withdrawals"}, {"GET", "/campaign-rounds/" + id + "/result"}, {"GET", "/campaign-queue"},
		{"POST", "/campaign-rounds/" + id + "/decisions"}, {"GET", "/delegations"}, {"POST", "/delegations"}, {"DELETE", "/delegations/" + id},
		{"GET", "/exceptions"}, {"POST", "/exceptions/" + id + "/answer"},
	} {
		code, text := w.call("admin", route[0], "/api/v1/access"+route[1], map[string]any{}, nil)
		if code != http.StatusForbidden || !strings.Contains(text, api.AccessCampaignsUnlicensed) {
			t.Errorf("%s %s without a license: %d %s", route[0], route[1], code, text)
		}
	}
	w.api = licensed
	def := map[string]any{"name": "admins", "scope": map[string]any{"type": "administrators"}, "reviewers": []any{map[string]any{"kind": "role", "role": "admin"}},
		"every_months": 3, "escalate_to": "admin"}
	var created accessreviews.CampaignView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns", def, &created)
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+created.ID+"/rounds", map[string]any{}, &round)
	mine := row(t, round, "member:admin")
	if mine.Reviewer != "second" {
		t.Fatalf("an administrator's own row goes to the other one, got %q", mine.Reviewer)
	}

	w.mode = license.ModeReadOnly
	for path, body := range map[string]any{"/api/v1/access/campaigns": def, "/api/v1/access/delegations": map[string]any{"delegate": "admin", "until": w.clock.Add(time.Hour), "reason": "x"}} {
		if code, text := w.call("second", http.MethodPost, path, body, nil); code != http.StatusForbidden || !strings.Contains(text, "license is not in force now") {
			t.Errorf("after the license ended %s: %d %s", path, code, text)
		}
	}
	// What is open is finished, read and exported.
	var out accessreviews.Decisions
	w.must("second", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
		map[string]any{"decisions": []any{map[string]any{"item_id": mine.ID, "decision": "keep"}}}, &out)
	w.must("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/close", nil, nil)
	w.must("admin", http.MethodGet, "/api/v1/access/campaign-rounds/"+round.ID+"/result", nil, nil)
	w.clock = w.clock.AddDate(1, 0, 0)
	w.tick()
	var list struct{ Items []accessreviews.CampaignView }
	w.must("admin", http.MethodGet, "/api/v1/access/campaigns", nil, &list)
	if len(list.Items[0].Rounds) != 1 {
		t.Fatalf("a new round started without a license: %d", len(list.Items[0].Rounds))
	}
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+created.ID+"/stop", nil, nil)
}
