// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

const (
	soleMarkRefusal       = "single-operator approval is not available"
	soleRegulatedRefusal  = "not available under regulated governance"
	soleSelfNamingRefusal = "cannot name yourself"
)

type solePAM struct {
	t       *testing.T
	h       *servedHarness
	target  string
	subject string
	token   string
}

// newSolePAM starts a served PAM broker over a real PostgreSQL target with one
// operator, who holds every privileged-access permission, as the tenant's only
// member that can operate it.
func newSolePAM(t *testing.T, regulated bool) *solePAM {
	t.Helper()
	pgDSN, stopPG := startPAMPostgres(t)
	t.Cleanup(stopPG)
	seedPAMPostgresTable(t, pgDSN)
	adminDSNRef := pamPostgresAdminFileRef(t, pgDSN)
	const target = "sole-pam-pg"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, adminDSNRef, time.Minute)
		d.RegulatedGovernance = regulated
		d.PAM = PAMConfig{
			Enabled: true, MaxTTL: 30 * time.Second, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{TenantID: servedTestTenant, ID: target, ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"}}},
		}
	})
	startServedExternalCADispatcher(t, h)
	subject := "sole-pam-" + strings.ToLower(uuid.NewString()[:8])
	token := seedScopedTokenSubject(t, h.store, h.tenant, subject, "access:read", "access:write", "access:approve",
		"access:targets.write", "access:sessions.open", "access:bundle.run")
	return &solePAM{t: t, h: h, target: target, subject: subject, token: token}
}

func (s *solePAM) setMode(enabled bool) {
	s.t.Helper()
	if _, err := s.h.srv.orch.SetSingleOperator(s.t.Context(), s.h.tenant, enabled, s.subject); err != nil {
		s.t.Fatalf("set single-operator mode: %v", err)
	}
}

func (s *solePAM) req(token, method, path string, body any) (int, string) {
	s.t.Helper()
	status, raw := secretsReqKey(s.t, s.h, method, path, token, uuid.NewString(), body)
	return status, string(raw)
}

// addSecondOperator adds a member who can operate the tenant, which ends the
// single-operator standing at once.
func (s *solePAM) addSecondOperator() {
	s.t.Helper()
	// Assigning a role needs every permission the role carries, so the
	// second operator is added by an administrator token.
	admin := seedScopedTokenSubject(s.t, s.h.store, s.h.tenant, "sole-admin-"+s.subject, "*")
	if status, body := s.req(admin, http.MethodPut, "/api/v1/access/members/second-"+s.subject,
		map[string]any{"display_name": "second", "email": "second@sole.example.test", "roles": []string{"operator"}, "source": "manual"}); status != http.StatusOK {
		s.t.Fatalf("add a second operator: %d %s", status, body)
	}
}

func (s *solePAM) sessionBody(reason string) map[string]any {
	return map[string]any{"request_id": uuid.NewString(), "target_type": "postgres", "target_id": s.target, "role": "readonly",
		"reason": reason, "method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 20}
}

// ask files a session request as token and returns the review.
func (s *solePAM) ask(token, reason string) (api.PAMApprovalRequest, map[string]any) {
	s.t.Helper()
	body := s.sessionBody(reason)
	status, raw := s.req(token, http.MethodPost, "/api/v1/access/session-requests", body)
	var out api.PAMApprovalRequest
	if status != http.StatusAccepted || json.Unmarshal([]byte(raw), &out) != nil {
		s.t.Fatalf("session request = %d %s", status, raw)
	}
	return out, body
}

// open opens the session an approved review allows and fails the test if it
// does not open.
func (s *solePAM) open(token string, review api.PAMApprovalRequest, body map[string]any) {
	s.t.Helper()
	body["approval_request_id"], body["intent_digest"] = review.ApprovalRequestID, review.IntentDigest
	if status, raw := s.req(token, http.MethodPost, "/api/v1/access/sessions", body); status != http.StatusCreated {
		s.t.Fatalf("open the approved session = %d %s", status, raw)
	}
}

// decisionSole reads how the review's approvals were recorded.
func (s *solePAM) decisionSole(approvalRequestID string) (sole int, other int) {
	s.t.Helper()
	rows, err := s.h.store.SystemPool().Query(s.t.Context(),
		`SELECT sole_operator, approver FROM operation_approval_decisions WHERE tenant_id = $1 AND request_id = $2`, s.h.tenant, approvalRequestID)
	if err != nil {
		s.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var isSole bool
		var approver string
		if err := rows.Scan(&isSole, &approver); err != nil {
			s.t.Fatal(err)
		}
		if isSole {
			if approver != s.subject && approver != "bundle-run:"+s.subject {
				s.t.Fatalf("a single-operator decision recorded under %q, want %q", approver, s.subject)
			}
			sole++
		} else {
			other++
		}
	}
	return sole, other
}

// soleEvents counts the tenant's events of a type whose payload records
// sole_operator: true.
func (s *solePAM) soleEvents(eventType string) int {
	s.t.Helper()
	n := 0
	if err := s.h.log.Replay(context.Background(), 0, func(e events.Event) error {
		var pl struct {
			Sole bool `json:"sole_operator"`
		}
		if e.TenantID == s.h.tenant && e.Type == eventType && json.Unmarshal(e.Data, &pl) == nil && pl.Sole {
			n++
		}
		return nil
	}); err != nil {
		s.t.Fatal(err)
	}
	return n
}

// An automatic review rule normally never approves its own author's request,
// so a lone operator could never have automatic approval. Saved with an
// explicit single_operator mark by the tenant's only operator, the rule may
// approve its author's own request, as that operator's single-operator
// approval: recorded as such, standing for the whole quorum, the session then
// opening. Without the mark nothing changes; the mark is refused while the
// mode is off; another requester's request does not get the sole path; and a
// second operator ends it at once, for new requests and for new marked rules.
func TestServedSingleOperatorAutoApprovalRule(t *testing.T) {
	s := newSolePAM(t, false)
	outsider := seedScopedTokenSubject(t, s.h.store, s.h.tenant, "sole-outsider-"+s.subject, "access:read", "access:write")
	ruleID := uuid.NewString()
	rule := func(revision int64, mark bool) map[string]any {
		return map[string]any{"name": "sole operator rule", "revision": revision, "applies_to": []string{"session"},
			"target_ids": []string{s.target}, "max_ttl_seconds": 120, "enabled": true, "single_operator": mark}
	}
	save := func(revision int64, mark bool) (int, string) {
		return s.req(s.token, http.MethodPut, "/api/v1/access/auto-approval-rules/"+ruleID, rule(revision, mark))
	}

	// The mark is refused while the mode is off.
	if status, body := save(0, true); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("a marked rule while the mode is off: %d %s", status, body)
	}
	// Unmarked, a rule never approves its own author's request: today's behavior.
	if status, body := save(0, false); status != http.StatusOK {
		t.Fatalf("save an unmarked rule: %d %s", status, body)
	}
	if got, _ := s.ask(s.token, "own request under an unmarked rule"); got.Status != "pending" || got.ApprovalCount != 0 {
		t.Fatalf("an unmarked rule approved its own author: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}

	s.setMode(true)
	status, body := save(1, true)
	if status != http.StatusOK || !strings.Contains(body, `"single_operator":true`) {
		t.Fatalf("save a marked rule: %d %s", status, body)
	}
	// Another requester gets no sole path from the mark: its request is one
	// ordinary approval short of the quorum, never approved.
	if got, _ := s.ask(outsider, "another requester under a marked rule"); got.Status != "pending" || got.ApprovalCount > 1 {
		t.Fatalf("another requester's request under a marked rule: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}
	got, open := s.ask(s.token, "own request under a marked rule")
	if got.Status != "approved" || got.ApprovalCount < got.RequiredApprovals {
		t.Fatalf("a marked rule did not approve its author's own request: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}
	if sole, other := s.decisionSole(got.ApprovalRequestID); sole != 1 || other != 0 {
		t.Fatalf("recorded decisions: %d single-operator, %d other; want one single-operator", sole, other)
	}
	if n := s.soleEvents("pam.auto_approval.applied"); n != 1 {
		t.Fatalf("applied events recording sole_operator = %d, want 1", n)
	}
	s.open(s.token, got, open)

	// A second operator ends the standing: the marked rule no longer
	// applies to its author's request, and no new marked rule is saved.
	s.addSecondOperator()
	if got, _ := s.ask(s.token, "own request with a second operator"); got.Status != "pending" || got.ApprovalCount != 0 {
		t.Fatalf("a marked rule approved its author after a second operator appeared: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}
	if status, body := save(2, true); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("a marked rule with a second operator present: %d %s", status, body)
	}
}

// A session request approved by its own lone requester goes through the shared
// approval engine route, which already takes single_operator: this is the
// privileged-access case of it. Refused without the mark and while the mode is
// off, refused to anyone but the requester, accepted when the mode is on and
// recorded, the session then opening, and refused again once a second operator
// exists.
func TestServedSingleOperatorSessionRequestApprovedByItsRequester(t *testing.T) {
	s := newSolePAM(t, false)
	outsider := seedScopedTokenSubject(t, s.h.store, s.h.tenant, "sole-reviewer-"+s.subject, "access:read", "access:approve")
	approve := func(token string, review api.PAMApprovalRequest, mark bool) (int, string) {
		return s.req(token, http.MethodPost, "/api/v1/approval-requests/"+review.ApprovalRequestID+"/approvals",
			map[string]any{"intent_digest": review.IntentDigest, "single_operator": mark})
	}
	review, body := s.ask(s.token, "lone requester")
	if status, raw := approve(s.token, review, false); status != http.StatusForbidden || !strings.Contains(raw, "cannot approve their own request") {
		t.Fatalf("own approval without the mark: %d %s", status, raw)
	}
	if status, raw := approve(s.token, review, true); status != http.StatusForbidden || !strings.Contains(raw, soleMarkRefusal) {
		t.Fatalf("own approval with the mark while the mode is off: %d %s", status, raw)
	}
	s.setMode(true)
	if status, raw := approve(outsider, review, true); status != http.StatusForbidden || !strings.Contains(raw, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", status, raw)
	}
	if status, raw := approve(s.token, review, true); status != http.StatusOK || !strings.Contains(raw, `"approved"`) {
		t.Fatalf("single-operator approval of a session request: %d %s", status, raw)
	}
	if sole, other := s.decisionSole(review.ApprovalRequestID); sole != 1 || other != 0 {
		t.Fatalf("recorded decisions: %d single-operator, %d other", sole, other)
	}
	s.open(s.token, review, body)

	s.addSecondOperator()
	second, _ := s.ask(s.token, "lone requester, second operator present")
	if status, raw := approve(s.token, second, true); status != http.StatusForbidden || !strings.Contains(raw, soleMarkRefusal) {
		t.Fatalf("single-operator approval with a second operator present: %d %s", status, raw)
	}
}

// An emergency responder list may not name its own author, and the responder
// may not review their own emergency access. The tenant's only operator may do
// both with an explicit single_operator mark, checked live and recorded.
func TestServedSingleOperatorEmergencyAccess(t *testing.T) {
	s := newSolePAM(t, false)
	outsider := seedScopedTokenSubject(t, s.h.store, s.h.tenant, "sole-other-"+s.subject, "access:read", "access:write", "access:approve", "access:targets.write")
	responders := func(mark bool, subjects ...string) (int, string) {
		return s.req(s.token, http.MethodPut, "/api/v1/access/emergency/responders", map[string]any{"subjects": subjects, "single_operator": mark})
	}
	emergency := func(reason string) (int, string) {
		return s.req(s.token, http.MethodPost, "/api/v1/access/emergency-sessions", map[string]any{
			"target_type": "postgres", "target_id": s.target, "role": "readonly", "reason": reason,
			"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 20})
	}
	review := func(token, id string, mark bool) (int, string) {
		return s.req(token, http.MethodPost, "/api/v1/access/emergency-sessions/"+id+"/review",
			map[string]any{"outcome": "justified", "notes": "checked", "single_operator": mark})
	}

	if status, body := responders(false, s.subject); status != http.StatusForbidden || !strings.Contains(body, soleSelfNamingRefusal) {
		t.Fatalf("naming yourself without the mark: %d %s", status, body)
	}
	if status, body := responders(true, s.subject); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("naming yourself with the mark while the mode is off: %d %s", status, body)
	}
	s.setMode(true)
	if status, body := responders(true, "someone-else"); status != http.StatusForbidden || !strings.Contains(body, "single_operator is for naming yourself") {
		t.Fatalf("the mark on a list that does not name its author: %d %s", status, body)
	}
	if status, body := responders(true, s.subject); status != http.StatusOK || !strings.Contains(body, s.subject) {
		t.Fatalf("a lone operator naming themself: %d %s", status, body)
	}
	var rowSole bool
	if err := s.h.store.SystemPool().QueryRow(s.t.Context(), `SELECT sole_operator FROM pam_emergency_responders WHERE tenant_id = $1 AND subject = $2`,
		s.h.tenant, s.subject).Scan(&rowSole); err != nil || !rowSole {
		t.Fatalf("responder row: sole_operator=%v err=%v", rowSole, err)
	}
	if n := s.soleEvents("pam.emergency.responders_set"); n != 1 {
		t.Fatalf("responder events recording sole_operator = %d, want 1", n)
	}

	// The gated operation completes: the self-named responder opens emergency access.
	opened := func(reason string) string {
		t.Helper()
		status, body := emergency(reason)
		var out struct {
			ID        string `json:"id"`
			Emergency struct {
				Review struct {
					Status string `json:"status"`
				} `json:"review"`
			} `json:"emergency"`
		}
		if status != http.StatusCreated || json.Unmarshal([]byte(body), &out) != nil || out.ID == "" || out.Emergency.Review.Status != "pending" {
			t.Fatalf("a self-named responder opened emergency access: %d %s", status, body)
		}
		return out.ID
	}
	ids := []string{opened("primary database refusing writes")}

	// Review: refused without the mark; the mark is the responder's alone.
	if status, body := review(s.token, ids[0], false); status != http.StatusForbidden || !strings.Contains(body, "cannot review their own emergency access") {
		t.Fatalf("own review without the mark: %d %s", status, body)
	}
	if status, body := review(outsider, ids[0], true); status != http.StatusForbidden || !strings.Contains(body, "single_operator is for the responder") {
		t.Fatalf("another subject using the review mark: %d %s", status, body)
	}
	if status, body := review(s.token, ids[0], true); status != http.StatusOK || !strings.Contains(body, `"sole_operator":true`) {
		t.Fatalf("a lone responder reviewing their own emergency access: %d %s", status, body)
	}
	var reviewSole bool
	if err := s.h.store.SystemPool().QueryRow(s.t.Context(), `SELECT review_sole_operator FROM pam_emergency_grants WHERE tenant_id = $1 AND session_id = $2`,
		s.h.tenant, ids[0]).Scan(&reviewSole); err != nil || !reviewSole {
		t.Fatalf("grant row: review_sole_operator=%v err=%v", reviewSole, err)
	}
	if n := s.soleEvents("pam.emergency.reviewed"); n != 1 {
		t.Fatalf("review events recording sole_operator = %d, want 1", n)
	}

	// A second operator ends the standing, for the responder list, for opening
	// emergency access as a self-named responder, and for reviewing.
	second := opened("a second incident")
	s.addSecondOperator()
	if status, body := responders(true, s.subject); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("naming yourself with a second operator present: %d %s", status, body)
	}
	if status, body := review(s.token, second, true); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("own review with a second operator present: %d %s", status, body)
	}
	if status, body := emergency("after a second operator joined"); status != http.StatusForbidden || !strings.Contains(body, "named by another custodian") {
		t.Fatalf("a self-named responder opened emergency access with a second operator present: %d %s", status, body)
	}
}

// An access bundle's standing approval never approves a run its own granter
// uses or issued. The tenant's only operator may grant one with an explicit
// single_operator mark: it then approves their own agent run's session
// request, recorded as their single-operator approval, and the session opens.
// Refused without the mark and while the mode is off; a second operator ends
// it at once.
func TestServedSingleOperatorStandingApproval(t *testing.T) {
	s := newSolePAM(t, false)
	status, body := s.req(s.token, http.MethodPost, "/api/v1/access/bundles", map[string]any{
		"name": "sole-agent-" + s.subject, "permissions": []string{"access:sessions.open"}, "max_run_ttl_seconds": 3600,
		"access_targets": []map[string]any{{"target_type": "postgres", "target_id": s.target, "roles": []string{"readonly"}}}})
	var bundle struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal([]byte(body), &bundle) != nil || bundle.ID == "" {
		t.Fatalf("create the bundle: %d %s", status, body)
	}
	// The operator is the agent: the bundle is granted to them.
	if status, body := s.req(s.token, http.MethodPost, "/api/v1/access/bundles/"+bundle.ID+"/grants",
		map[string]any{"principal_type": "machine", "principal": s.subject}); status != http.StatusCreated {
		t.Fatalf("grant the bundle: %d %s", status, body)
	}
	path := "/api/v1/access/bundles/" + bundle.ID + "/standing-approvals"
	grant := func(mark bool) (int, string) {
		return s.req(s.token, http.MethodPost, path, map[string]any{"target_type": "postgres", "target_id": s.target, "role": "readonly",
			"reason": "my own agent", "expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339), "single_operator": mark})
	}
	if status, body := grant(false); status != http.StatusForbidden || !strings.Contains(body, "granted to you") {
		t.Fatalf("a standing approval for your own bundle without the mark: %d %s", status, body)
	}
	if status, body := grant(true); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("a marked standing approval while the mode is off: %d %s", status, body)
	}
	s.setMode(true)
	status, body = grant(true)
	var standing struct {
		ID           string `json:"id"`
		SoleOperator bool   `json:"sole_operator"`
	}
	if status != http.StatusCreated || json.Unmarshal([]byte(body), &standing) != nil || !standing.SoleOperator {
		t.Fatalf("a lone operator's marked standing approval: %d %s", status, body)
	}
	var rowSole bool
	if err := s.h.store.SystemPool().QueryRow(s.t.Context(), `SELECT sole_operator FROM access_bundle_standing_approvals WHERE tenant_id = $1 AND id = $2`,
		s.h.tenant, standing.ID).Scan(&rowSole); err != nil || !rowSole {
		t.Fatalf("standing approval row: sole_operator=%v err=%v", rowSole, err)
	}
	if n := s.soleEvents("access.bundle_standing_approval.granted"); n != 1 {
		t.Fatalf("grant events recording sole_operator = %d, want 1", n)
	}
	// The same operator may also issue their own run while it stands.
	status, body = s.req(s.token, http.MethodPost, "/api/v1/access/runs",
		map[string]any{"principal": s.subject, "bundle_ids": []string{bundle.ID}, "ttl_seconds": 1800, "label": "own run"})
	var run struct {
		Token string `json:"token"`
	}
	if status != http.StatusCreated || json.Unmarshal([]byte(body), &run) != nil || run.Token == "" {
		t.Fatalf("issue the operator's own run under their own standing approval: %d %s", status, body)
	}
	got, open := s.ask(run.Token, "the agent's own session")
	if got.Status != "approved" || got.ApprovalCount < got.RequiredApprovals {
		t.Fatalf("the sole operator's standing approval did not approve their own run: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}
	if sole, other := s.decisionSole(got.ApprovalRequestID); sole != 1 || other != 0 {
		t.Fatalf("recorded decisions: %d single-operator, %d other; want one single-operator", sole, other)
	}
	if n := s.soleEvents("access.bundle_standing_approval.used"); n != 1 {
		t.Fatalf("use events recording sole_operator = %d, want 1", n)
	}
	s.open(run.Token, got, open)

	s.addSecondOperator()
	if got, _ := s.ask(run.Token, "the agent's session with a second operator"); got.Status != "pending" || got.ApprovalCount != 0 {
		t.Fatalf("the standing approval approved its granter's run after a second operator appeared: %s %d/%d", got.Status, got.ApprovalCount, got.RequiredApprovals)
	}
	if status, body := grant(true); status != http.StatusForbidden || !strings.Contains(body, soleMarkRefusal) {
		t.Fatalf("a marked standing approval with a second operator present: %d %s", status, body)
	}
}

// Under ca.governance_mode: regulated no single-operator mark in privileged
// access is accepted, whatever the tenant's mode says.
func TestServedSingleOperatorPAMMarksRefusedUnderRegulatedGovernance(t *testing.T) {
	s := newSolePAM(t, true)
	s.setMode(true)
	check := func(name, method, path string, body any) {
		t.Helper()
		if status, raw := s.req(s.token, method, path, body); status != http.StatusForbidden || !strings.Contains(raw, soleRegulatedRefusal) {
			t.Fatalf("%s under regulated governance: %d %s", name, status, raw)
		}
	}
	check("a marked responder list", http.MethodPut, "/api/v1/access/emergency/responders", map[string]any{"subjects": []string{s.subject}, "single_operator": true})
	check("a marked emergency review", http.MethodPost, "/api/v1/access/emergency-sessions/"+uuid.NewString()+"/review",
		map[string]any{"outcome": "justified", "notes": "x", "single_operator": true})
	check("a marked rule", http.MethodPut, "/api/v1/access/auto-approval-rules/"+uuid.NewString(), map[string]any{"name": "r", "revision": 0,
		"applies_to": []string{"session"}, "target_ids": []string{s.target}, "max_ttl_seconds": 60, "enabled": true, "single_operator": true})
	status, body := s.req(s.token, http.MethodPost, "/api/v1/access/bundles", map[string]any{"name": "reg-" + s.subject,
		"permissions": []string{"access:sessions.open"}, "max_run_ttl_seconds": 3600,
		"access_targets": []map[string]any{{"target_type": "postgres", "target_id": s.target, "roles": []string{"readonly"}}}})
	var bundle struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal([]byte(body), &bundle) != nil {
		t.Fatalf("create the bundle: %d %s", status, body)
	}
	check("a marked standing approval", http.MethodPost, "/api/v1/access/bundles/"+bundle.ID+"/standing-approvals", map[string]any{
		"target_type": "postgres", "target_id": s.target, "role": "readonly", "reason": "x",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "single_operator": true})
}
