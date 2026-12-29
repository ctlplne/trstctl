// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

var pendingDecision = regexp.MustCompile(`request_id=([0-9a-f-]+) intent_digest=(sha256:[0-9a-f]+)`)

// refusing answers as agree does, but the firewall refuses its step.
func (l *rolloutLab) refusing(kind string, payload []byte) orderedrollout.Report {
	report := l.agree(kind, payload)
	var step orderedrollout.StepPayload
	if kind == orderedrollout.JobStep && json.Unmarshal(payload, &step) == nil && step.Target.TargetID == l.firewall.ID {
		report.Answer.Units[0].State, report.Answer.Units[0].Why = orderedrollout.UnitRefused, "another administrator holds a lock"
	}
	return report
}

func (l *rolloutLab) send(method, path, token, key string, body any) (int, string) {
	l.t.Helper()
	code, raw := secretsReqKey(l.t, l.servedHarness, method, path, token, key, body)
	return code, string(raw)
}

func (l *rolloutLab) act(token, verb, key string, body map[string]any) (int, string) {
	l.t.Helper()
	return l.send(http.MethodPost, "/api/v1/ordered-rollout-runs/"+l.run().ID+"/"+verb, token, key, body)
}

// A run that stops is told to the owner of the certificate and to the owner of the
// destination that holds it up, in the words that the run's page and the command
// line show.
func TestServedOrderedRolloutStoppedNoticeReachesBothOwners(t *testing.T) {
	lab := newRolloutLab(t, "ordered-notice.test", true)
	ctx := t.Context()
	team, err := lab.srv.orch.CreateOwner(ctx, lab.tenant, string(store.OwnerTeam), "network-team", "net@example.test")
	if err != nil {
		t.Fatal(err)
	}
	order := maps.Clone(lab.order)
	stages := slices.Clone(order["stages"].([]map[string]any))
	stages[0] = map[string]any{"mode": "beside", "destinations": []map[string]any{{"target_id": lab.firewall.ID, "copy_key": true, "owner_id": team.ID}}}
	order["stages"], order["revision"] = stages, 1
	code, body := lab.send(http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, lab.token, "owner", order)
	if code != http.StatusOK || !strings.Contains(body, "network-team hears when fw/edge holds a run up.") {
		t.Fatalf("name the owner = %d %s", code, body)
	}
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.refusing)
	lab.sweep()
	lab.sweep()
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped {
		t.Fatalf("run = %s %s", run.Step, run.Status)
	}
	var alerts []notify.Alert
	rows, err := lab.store.SystemPool().Query(ctx, `SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = $2 AND idempotency_key LIKE 'ordered-rollout-%'`,
		lab.tenant, notify.DestinationRenewalFailure)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var alert notify.Alert
		if err := rows.Scan(&raw); err != nil || json.Unmarshal(raw, &alert) != nil {
			t.Fatal(err)
		}
		alerts = append(alerts, alert)
	}
	if len(alerts) != 2 {
		t.Fatalf("%d notices, want one to each owner", len(alerts))
	}
	heard := map[string]bool{}
	for _, alert := range alerts {
		heard[alert.OwnerName] = true
		for _, say := range []string{"fw/edge", "another administrator holds a lock", "Traffic keeps working.", "run-show " + run.ID} {
			if !strings.Contains(alert.Detail, say) {
				t.Errorf("the notice to %s does not say %q: %s", alert.OwnerName, say, alert.Detail)
			}
		}
		if alert.Headline != "Ordered renewal stopped" {
			t.Errorf("headline %q", alert.Headline)
		}
	}
	if !heard["network-team"] || len(heard) != 2 {
		t.Errorf("heard: %v", heard)
	}
	code, body = lab.send(http.MethodGet, "/api/v1/ordered-rollout-runs/"+run.ID, lab.token, "", nil)
	if code != http.StatusOK || !strings.Contains(body, `"traffic":"Traffic keeps working."`) {
		t.Errorf("run page = %d %s", code, body)
	}
}

// The renewal of a certificate with a rollout starts early enough for the overlap and
// a weekend, the preview says whether there is time, and an overlap longer than what
// is left of the certificate is refused.
func TestServedOrderedRolloutLeavesTheRunItsTime(t *testing.T) {
	lab := newRolloutLab(t, "ordered-window.test", false)
	ctx := t.Context()
	current, err := lab.store.GetCertificateByFingerprint(ctx, lab.tenant, lab.served())
	if err != nil {
		t.Fatal(err)
	}
	life := current.NotAfter.Sub(*current.NotBefore)
	third := life / 3
	// A lead of an overlap and a weekend that begins before the last third.
	overlap := int(third/time.Hour) - 48
	preview := func(hours int) (int, string) {
		order := maps.Clone(lab.order)
		order["overlap_hours"] = hours
		return lab.send(http.MethodPost, "/api/v1/ordered-rollouts/preview", lab.token, "", order)
	}
	if code, body := preview(overlap); code != http.StatusOK || !strings.Contains(body, "enough for the overlap") {
		t.Errorf("preview = %d %s", code, body)
	}
	if code, body := preview(int(third/time.Hour) * 2); code != http.StatusOK || !strings.Contains(body, "Too little time") || !strings.Contains(body, "set overlap_hours to") {
		t.Errorf("preview of a long overlap = %d %s", code, body)
	}
	if code, body := preview(int(time.Until(*current.NotAfter)/time.Hour) + 1); code != http.StatusBadRequest || !strings.Contains(body, "longer than what is left of the certificate") {
		t.Errorf("an overlap longer than what is left = %d %s", code, body)
	}

	order := maps.Clone(lab.order)
	order["overlap_hours"], order["revision"] = overlap, 1
	if code, body := lab.send(http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, lab.token, "longer", order); code != http.StatusOK {
		t.Fatalf("change = %d %s", code, body)
	}
	// One day before the last third begins.
	at := current.NotAfter.Add(-third - 12*time.Hour)
	queued, err := lab.srv.queueTenantLifecycleRenewals(ctx, lab.tenant, at, at)
	if err != nil || queued != 1 {
		t.Fatalf("queued %d renewals a day before the last third, want 1: %v (life %s)", queued, err, life)
	}
}

// decideAs sends a change and, where it waits for a second person, has one approve it
// and sends it again.
func decideAs(t *testing.T, h *servedHarness, approver string, send func() (int, []byte), alone ...bool) (int, []byte) {
	t.Helper()
	code, body := send()
	pending := pendingDecision.FindSubmatch(body)
	if code != http.StatusForbidden || pending == nil {
		return code, body
	}
	decision := map[string]any{"intent_digest": string(pending[2]), "reason": "checked"}
	if len(alone) > 0 {
		decision["single_operator"] = true
	}
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+string(pending[1])+"/approvals", approver, "ok-"+string(pending[1]), decision); code != http.StatusOK {
		t.Fatalf("approve = %d %s", code, body)
	}
	return send()
}

// startUngated asks for a renewal as the control plane does it itself, so that a test
// about the decisions on a rollout needs none for the renewal.
func (l *rolloutLab) startUngated() {
	l.t.Helper()
	if err := l.srv.orch.Transition(l.t.Context(), l.tenant, l.identityID, orchestrator.StateRenewing, "start"); err != nil {
		l.t.Fatal(err)
	}
	for range 600 {
		if _, err := l.srv.outbox.DispatchOneScoped(l.t.Context(), l.srv.obHandler, rolloutRenewScope()); err != nil {
			l.t.Fatal(err)
		}
		if rows, err := l.store.ListOrderedRolloutRuns(l.t.Context(), l.tenant, l.rollout, true, 1); err != nil {
			l.t.Fatal(err)
		} else if len(rows) == 1 {
			return
		}
		pauseBriefly()
	}
	l.t.Fatalf("no run started; identity %s", l.status())
}

// Changing, ending and leaving a unit out are decided by a second person where two
// decide, and the person who asked cannot. Pausing, going on, retrying and taking back
// need no second person: they put nothing new anywhere.
func TestServedOrderedRolloutChangesAreDecidedByTwoPeople(t *testing.T) {
	var other string
	lab := newRolloutLabWith(t, "ordered-two.test", true, 24, func(h *servedHarness, send func() (int, []byte)) (int, []byte) {
		other = seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
		return decideAs(t, h, other, send)
	}, func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 })
	asker := seedScopedTokenSubject(t, lab.store, lab.tenant, "first-admin", "*")
	// held sends a change that has to wait, is refused to its own requester, and goes
	// through once somebody else approved it.
	held := func(method, path, key string, body any) {
		t.Helper()
		send := func() (int, []byte) { return secretsReqKey(t, lab.servedHarness, method, path, asker, key, body) }
		code, raw := send()
		pending := pendingDecision.FindSubmatch(raw)
		if code != http.StatusForbidden || pending == nil {
			t.Fatalf("%s %s before a second person decided = %d %s", method, path, code, raw)
		}
		if code, raw := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/approval-requests/"+string(pending[1])+"/approvals", asker, "self-"+key,
			map[string]any{"intent_digest": string(pending[2]), "reason": "mine"}); code != http.StatusForbidden {
			t.Fatalf("the requester approved their own change: %d %s", code, raw)
		}
		if code, raw := decideAs(t, lab.servedHarness, other, send); code != http.StatusOK {
			t.Fatalf("%s %s after the approval = %d %s", method, path, code, raw)
		}
	}
	lab.startUngated()

	// A change of the order while its run is open: the run keeps the order it has.
	order := maps.Clone(lab.order)
	order["revision"], order["reason"], order["name"] = 1, "a shorter name", "shop"
	held(http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, "change", order)
	if run := lab.run(); run.Revision != 1 || run.Step.Over() {
		t.Fatalf("the open run after a change: revision %d, %s", run.Revision, run.Step)
	}

	one := func(verb, key string, body map[string]any) {
		t.Helper()
		if code, raw := lab.act(asker, verb, key, body); code != http.StatusOK {
			t.Fatalf("%s = %d %s", verb, code, raw)
		}
	}
	one("pause", "pause", map[string]any{})
	one("resume", "resume", map[string]any{})
	lab.until(orderedrollout.StepKey, lab.refusing)
	one("retry", "retry", map[string]any{})
	lab.until(orderedrollout.StepKey, lab.refusing)
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped {
		t.Fatalf("run = %s %s", run.Step, run.Status)
	}
	held(http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/leave-out", "leave",
		map[string]any{"destination_id": lab.firewall.ID, "unit_id": lab.firewall.ID, "reason": "it is being replaced"})
	if run = lab.run(); len(run.LeftOut) != 1 || run.LeftOut[0].Reason != "it is being replaced" {
		t.Fatalf("left out: %+v", run.LeftOut)
	}
	// Somebody who read the run before that change is told to read it again.
	if code, raw := lab.act(asker, "pause", "stale", map[string]any{"sequence": 1}); code != http.StatusConflict || !strings.Contains(raw, "changed since you read it") {
		t.Fatalf("an act on a run that changed = %d %s", code, raw)
	}
	one("take-back", "back", map[string]any{"reason": "not today"})
	lab.until(orderedrollout.StepUndone, lab.agree)
	held(http.MethodPost, "/api/v1/ordered-rollouts/"+lab.rollout+"/end", "end", map[string]any{"reason": "no longer behind a firewall"})
}

// In single-operator mode one person decides, and two people who act on a run at the
// same moment do not both get their way.
func TestServedOrderedRolloutOneOperatorAndTwoAtOnce(t *testing.T) {
	var other string
	lab := newRolloutLabWith(t, "ordered-alone.test", true, 24, func(h *servedHarness, send func() (int, []byte)) (int, []byte) {
		other = seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
		return decideAs(t, h, other, send)
	}, func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 })
	if _, err := lab.srv.orch.SetSingleOperator(t.Context(), lab.tenant, true, "only-operator"); err != nil {
		t.Fatal(err)
	}
	alone := seedScopedTokenSubject(t, lab.store, lab.tenant, "only-operator", "*")
	order := maps.Clone(lab.order)
	order["revision"], order["reason"], order["name"] = 1, "a shorter name", "shop"
	code, body := decideAs(t, lab.servedHarness, alone, func() (int, []byte) {
		return secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, alone, "alone", order)
	}, true)
	if code != http.StatusOK {
		t.Fatalf("one operator changes the order = %d %s", code, body)
	}

	lab.startUngated()
	lab.until(orderedrollout.StepKey, lab.refusing)
	for round := range 3 {
		run := lab.run()
		if run.Status != orderedrollout.StatusStopped {
			t.Fatalf("round %d: run = %s %s", round, run.Step, run.Status)
		}
		codes := make([]int, 4)
		var together sync.WaitGroup
		for i := range codes {
			together.Go(func() {
				codes[i], _ = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/retry", alone,
					fmt.Sprintf("together-%d-%d", round, i), map[string]any{"sequence": run.Sequence})
			})
		}
		together.Wait()
		slices.Sort(codes)
		if codes[0] != http.StatusOK || codes[1] < http.StatusConflict {
			t.Fatalf("round %d: answers = %v, want one 200 and the rest refused", round, codes)
		}
		lab.until(orderedrollout.StepKey, lab.refusing)
	}
}

// A key that somebody else made for its subject changes nothing about a rollout or a run.
func TestServedOrderedRolloutRefusesADelegatedKey(t *testing.T) {
	lab := newRolloutLab(t, "ordered-delegated.test", false)
	delegated := seedHistoricalDelegatedToken(t, lab.srv.orch, lab.tenant, "somebody", "somebody-else", []string{"*"})
	run := "/api/v1/ordered-rollout-runs/0b6f7c1e-0000-4000-8000-000000000001/"
	rollout := "/api/v1/ordered-rollouts/" + lab.rollout
	for i, c := range [][2]string{{http.MethodPost, "/api/v1/ordered-rollouts"}, {http.MethodPut, rollout}, {http.MethodPost, rollout + "/end"},
		{http.MethodPost, rollout + "/runs"}, {http.MethodPost, run + "retry"}, {http.MethodPost, run + "leave-out"}, {http.MethodPost, run + "take-back"},
		{http.MethodPost, run + "pause"}, {http.MethodPost, run + "resume"}} {
		code, body := lab.send(c[0], c[1], delegated, fmt.Sprintf("delegated-%d", i), lab.order)
		if code != http.StatusForbidden || !strings.Contains(body, "minted") {
			t.Errorf("%s %s with a delegated key = %d %s", c[0], c[1], code, body)
		}
	}
}

// An assistant asks: its act on a run waits for a person and then happens once.
func TestServedOrderedRolloutAssistantAsksAPerson(t *testing.T) {
	lab := newRolloutLabWith(t, "ordered-asks.test", true, 24, nil, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 50 })
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.refusing)
	run := lab.run()
	assistant := seedScopedTokenSubject(t, lab.store, lab.tenant, "assistant-owner", "connectors:read", "connectors:write", "certs:read", "certs:issue")
	reviewer := seedScopedTokenSubject(t, lab.store, lab.tenant, "reviewer", "*")
	tool := "/api/v1/mcp/tools/rest_take_back_ordered_rollout_run"
	args := map[string]any{"path_params": map[string]any{"id": run.ID}, "body": map[string]any{"reason": "the firewall is locked"}}
	code, body := lab.send(http.MethodPost, tool, assistant, "ask", args)
	if code != http.StatusAccepted || lab.run().Step != run.Step {
		t.Fatalf("the assistant's call = %d %s; run %s", code, body, lab.run().Step)
	}
	code, body = lab.send(http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &queue) != nil || len(queue.Items) != 1 {
		t.Fatalf("pending = %d %s", code, body)
	}
	if code, body := lab.send(http.MethodPost, "/api/v1/approval-requests/"+queue.Items[0].ID+"/approvals", reviewer, "approve-ask",
		map[string]any{"intent_digest": queue.Items[0].IntentDigest}); code != http.StatusOK {
		t.Fatalf("approve = %d %s", code, body)
	}
	if code, body := lab.send(http.MethodPost, tool, assistant, "ask", args); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("the approved call = %d %s", code, body)
	}
	if got := lab.run(); got.Step != orderedrollout.StepUndo && got.Step != orderedrollout.StepUndone {
		t.Fatalf("after the approved call the run is at %s", got.Step)
	}
}
