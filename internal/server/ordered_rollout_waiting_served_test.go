// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// sentCheck starts a run and returns the queued check of the web server, taken
// by the agent.
func (l *rolloutLab) sentCheck() transport.ClaimedJob {
	l.t.Helper()
	l.start("first")
	l.sweep()
	claimed, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{
		Kinds: []string{orderedrollout.JobStep}, Limit: 16, LeaseSeconds: 60})
	if err != nil {
		l.t.Fatal(err)
	}
	for _, job := range claimed.Jobs {
		if strings.Contains(string(job.Payload), `"destination_id":"`+l.target.ID+`"`) {
			return job
		}
	}
	l.t.Fatalf("no check of the web server among %d jobs", len(claimed.Jobs))
	return transport.ClaimedJob{}
}

func (l *rolloutLab) webCheck() orderedrollout.Job {
	l.t.Helper()
	run := l.run()
	job := run.Jobs[orderedrollout.JobKey(l.target.ID, orderedrollout.PhaseCheck)]
	if job == nil {
		l.t.Fatalf("the run has no check of the web server: %s %q", run.Step, run.Why)
	}
	return *job
}

// A failed report that arrives while somebody else works on the certificate is
// not taken off the queue: the agent sends it again, and the run hears it.
func TestServedOrderedRolloutKeepsAFailedReportUntilTheRunHasIt(t *testing.T) {
	lab := newRolloutLab(t, "ordered-busy.test", false)
	job := lab.sentCheck()
	held, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- lab.store.WithIdentityIssuanceFence(context.Background(), lab.tenant, lab.identityID, func(context.Context) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	report := lab.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, "the profile could not be read", "")
	resp, err := lab.client.ReportJobResult(t.Context(), report)
	close(release)
	if fenceErr := <-done; fenceErr != nil {
		t.Fatal(fenceErr)
	}
	if err == nil && resp.Accepted {
		t.Fatalf("the report was accepted although the run could not take it; check is %s", lab.webCheck().State)
	}
	resp, err = lab.client.ReportJobResult(t.Context(), report)
	if err != nil || !resp.Accepted {
		t.Fatalf("the repeated report = %v, %v", resp, err)
	}
	if got := lab.webCheck(); got.Attempts != 1 || !strings.Contains(got.Why, "the profile could not be read") {
		t.Fatalf("check = %+v, want one failed attempt with the agent's reason", got)
	}
}

// A job that the queue closed without an answer reaching the run, as when the
// control plane stops between the two, is asked again and then stops the run.
func TestServedOrderedRolloutFindsAJobThatWillNeverBeAnswered(t *testing.T) {
	lab := newRolloutLab(t, "ordered-lost.test", false)
	lab.sentCheck()
	lane := orderedrollout.JobStep + ":" + lab.run().ID + ":" + lab.target.ID
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(t.Context(), `UPDATE outbox SET status = 'failed', claim_completed_at = now(),
			claimed_by_agent_id = NULL, claim_expires_at = NULL, last_error = 'job_result_not_recorded'
			WHERE tenant_id = $1 AND effect_lane = $2`, lab.tenant, lane)
		if err == nil && tag.RowsAffected() != 1 {
			t.Fatalf("closed %d jobs, want one", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lab.sweep()
	if got := lab.webCheck(); got.Attempts != 1 || !strings.Contains(got.Why, "without an answer") {
		t.Fatalf("check = %+v, want it asked again", got)
	}
}

// An agent that was removed answers nothing: the run stops and says so.
func TestServedOrderedRolloutStopsWhenItsAgentIsRemoved(t *testing.T) {
	lab := newRolloutLab(t, "ordered-removed.test", false)
	lab.start("first")
	lab.sweep()
	if _, err := lab.srv.orch.OffboardAgent(t.Context(), lab.tenant, agentRowID(lab.tenant, lab.agent), "the host was rebuilt"); err != nil {
		t.Fatal(err)
	}
	lab.sweep()
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped || !strings.Contains(run.Why, "was removed") {
		t.Fatalf("%s %s %q, want a run stopped for the removed agent", run.Step, run.Status, run.Why)
	}
}

// While nobody takes a job, the run says which agent it waits for, and its
// owner gets a notice.
func TestServedOrderedRolloutSaysWhoItWaitsFor(t *testing.T) {
	restore := orderedRolloutHeardAt
	orderedRolloutHeardAt = func(_ orderedrollout.Run, since time.Time) time.Time { return since }
	t.Cleanup(func() { orderedRolloutHeardAt = restore })
	lab := newRolloutLab(t, "ordered-wait.test", false)
	lab.start("first")
	lab.sweep()
	lab.sweep()
	run := lab.run()
	type wait struct {
		Agent  string    `json:"agent"`
		Name   string    `json:"name"`
		Since  time.Time `json:"since"`
		Why    string    `json:"why"`
		LookAt string    `json:"look_at"`
	}
	waiting := func(token string) wait {
		t.Helper()
		code, body := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/ordered-rollout-runs/"+run.ID, token, "", nil)
		var view struct {
			Waiting []wait `json:"waiting"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &view) != nil || len(view.Waiting) != 1 {
			t.Fatalf("run = %d %s", code, body)
		}
		return view.Waiting[0]
	}
	if w := waiting(seedScopedToken(t, lab.store, lab.tenant, "connectors:read", "certs:read", "agents:read")); w.Agent != lab.agent ||
		w.Name != "host/heal" || w.Since.IsZero() || !strings.Contains(w.LookAt, "--relay-claim") {
		t.Fatalf("waiting = %+v", w)
	}
	if w := waiting(seedScopedToken(t, lab.store, lab.tenant, "connectors:read", "certs:read")); w.Agent != "" || w.Name != "host/heal" ||
		strings.Contains(w.Why+w.LookAt, lab.agent) || !strings.Contains(w.LookAt, "agents:read") {
		t.Fatalf("waiting, for somebody who may not read agents = %+v", w)
	}
	var notices int
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'ordered-rollout-waiting:%'`, lab.tenant).Scan(&notices)
	}); err != nil {
		t.Fatal(err)
	}
	if notices != 1 {
		t.Fatalf("%d notices about the wait, want one", notices)
	}
}

// An agent that announced it cannot run rollout jobs is named in the preview,
// and a run stops at the check instead of waiting for it.
func TestServedOrderedRolloutNamesAnAgentThatCannot(t *testing.T) {
	lab := newRolloutLab(t, "ordered-old.test", false)
	if _, err := lab.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: lab.agent, Version: "0.7.5", Status: "active",
		Executors: &transport.ExecutorReport{Version: "0.7.5", Kinds: []transport.ExecutorKind{{Kind: agentJobKindEndpointRenew}}}}); err != nil {
		t.Fatal(err)
	}
	want := "runs version 0.7.5, which has no rollout.step jobs"
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/preview", lab.token, "preview-old",
		map[string]any{"name": "again", "identity_id": lab.identityID,
			"stages": []map[string]any{{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}})
	var preview struct {
		Statement []string `json:"statement"`
		NotReady  []string `json:"not_ready"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || !strings.Contains(strings.Join(preview.NotReady, " "), want) {
		t.Fatalf("preview = %d %s", code, body)
	}
	// What a person approves does not change with what an agent can do today.
	if strings.Contains(strings.Join(preview.Statement, " "), "Not ready") {
		t.Fatalf("the approved statement holds the readiness: %v", preview.Statement)
	}
	lab.start("first")
	lab.sweep()
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped || !strings.Contains(run.Why, want) {
		t.Fatalf("%s %s %q", run.Step, run.Status, run.Why)
	}
}

// Where a second person approves, the one who asks and the one who decides read
// what is not ready, and the request stays the same when the agent changes.
func TestServedOrderedRolloutApprovalReadsReadinessBesideTheStatement(t *testing.T) {
	lab := &rolloutLab{healingHost: newHealingHost(t, "ordered-approve.test", "720h", nil, func(d *Deps) { d.RequireApproval = true })}
	report := func(kinds ...transport.ExecutorKind) {
		if _, err := lab.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: lab.agent, Version: "1.0.0", Status: "active",
			Executors: &transport.ExecutorReport{Version: "1.0.0", Kinds: kinds}}); err != nil {
			t.Fatal(err)
		}
	}
	report(transport.ExecutorKind{Kind: agentJobKindEndpointRenew})
	decided := orchestrator.WithAuthorityDecision(t.Context(), orchestrator.MemberDecision("second@example.test"),
		orchestrator.RoleGrant("admin", authz.BuiltinRoles()["admin"].Permissions)...)
	if _, err := lab.srv.orch.UpsertTenantMember(decided, lab.tenant, store.TenantMember{
		Subject: "second@example.test", DisplayName: "Second Person", Roles: []string{"admin"}, Source: "test"}); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{"name": "approved", "identity_id": lab.identityID, "reason": "the firewall inspects this site",
		"stages": []map[string]any{{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}}
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts", lab.token, "approve-me", request)
	if code != http.StatusForbidden || !strings.Contains(string(body), "Not ready today") {
		t.Fatalf("create = %d %s", code, body)
	}
	read := func() (string, []string) {
		code, body := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=pending", lab.token, "", nil)
		var list struct {
			Items []struct {
				ID       string   `json:"id"`
				Kind     string   `json:"resource_kind"`
				NotReady []string `json:"not_ready"`
			} `json:"items"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("approvals = %d %s", code, body)
		}
		for _, item := range list.Items {
			if item.Kind == "ordered_rollout" {
				return item.ID, item.NotReady
			}
		}
		t.Fatalf("no request for the rollout: %s", body)
		return "", nil
	}
	first, gaps := read()
	if !strings.Contains(strings.Join(gaps, " "), "has no rollout.step jobs") {
		t.Fatalf("the approver reads %v", gaps)
	}
	report(transport.ExecutorKind{Kind: agentJobKindEndpointRenew}, transport.ExecutorKind{Kind: orderedrollout.JobStep},
		transport.ExecutorKind{Kind: orderedrollout.JobObserve})
	if again, gaps := read(); again != first || len(gaps) != 0 {
		t.Fatalf("after the upgrade: request %s (was %s), %v", again, first, gaps)
	}
}

// The renewal job of the key home ended for good before anything served the new
// certificate: a retry queues a new one, and the run finishes.
func TestServedOrderedRolloutRetriesWithANewRenewalJob(t *testing.T) {
	lab := newRolloutLab(t, "ordered-again.test", false)
	old := lab.served()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	claimed, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	job := claimed.Jobs[0]
	if _, err := lab.client.ReportJobResult(t.Context(), lab.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, "the disk is full", "")); err != nil {
		t.Fatal(err)
	}
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE outbox SET status = 'failed', claim_completed_at = now(), claimed_by_agent_id = NULL,
			claim_expires_at = NULL WHERE tenant_id = $1 AND destination = $2`, lab.tenant, agentJobKindEndpointRenew)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lab.sweep()
	run := lab.run()
	if run.Status != orderedrollout.StatusStopped || !strings.Contains(run.Next, "new key") || !strings.Contains(run.Why, "the disk is full") {
		t.Fatalf("%s %s %q, next %q", run.Step, run.Status, run.Why, run.Next)
	}
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/retry", lab.token, "retry-new", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("retry = %d %s", code, body)
	}
	lab.sweep()
	lab.pass("the certificate is held")
	lab.sweep()
	lab.pass("the switch")
	lab.until(orderedrollout.StepDone, lab.agree)
	if run = lab.run(); run.Step != orderedrollout.StepDone || lab.served() == old || lab.served() != run.New.Fingerprint || lab.status() != "deployed" {
		t.Fatalf("%s %s %q, identity %s", run.Step, run.Status, run.Why, lab.status())
	}
}

// The sealed copy of the key is gone, as after a restore, before anything serves
// the new certificate: the run ends and another starts by itself.
func TestServedOrderedRolloutStartsAgainWhenTheSealedCopyIsGone(t *testing.T) {
	lab := newRolloutLab(t, "ordered-restore.test", true)
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	claimed, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(claimed.Jobs[0].Payload, &intent); err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = lab.client.SignJobCSR(t.Context(), &transport.SignJobCSRRequest{JobID: claimed.Jobs[0].JobID, Attempt: claimed.Jobs[0].Attempt, CSRDER: csr,
		KeyCopies: []transport.SealedKeyCopy{{DestinationID: lab.firewall.ID, AgentID: intent.Rollout.Recipients[0].AgentID, Sealed: json.RawMessage(`{"sealed":"x"}`)}}})
	if !transport.RolloutHeld(err) {
		t.Fatalf("sign before the switch = %v, want held", err)
	}
	first := lab.run().ID
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `DELETE FROM ordered_rollout_sealed_copies WHERE tenant_id = $1`, lab.tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		lab.sweep()
		if _, err := lab.srv.outbox.DispatchOneScoped(t.Context(), lab.srv.obHandler, rolloutRenewScope()); err != nil {
			t.Fatal(err)
		}
		if run := lab.run(); run.ID != first {
			if run.Old.Fingerprint != lab.served() {
				t.Fatalf("the new run replaces %s, the server has %s", run.Old.Fingerprint, lab.served())
			}
			return
		}
		lab.answer(lab.agree)
	}
	run := lab.run()
	t.Fatalf("no new run: %s %s %q, identity %s", run.Step, run.Status, run.Why, lab.status())
}
