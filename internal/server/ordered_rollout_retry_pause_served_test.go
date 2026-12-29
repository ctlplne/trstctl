// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

var rolloutAgentSteps = []string{orderedrollout.JobOffer, orderedrollout.JobStep, orderedrollout.JobObserve}

// twoFirewallLab is a rollout with two firewalls, each with an agent of its own.
type twoFirewallLab struct {
	*rolloutLab
	second store.DeploymentTarget
	claim  func(kinds ...string) []transport.ClaimedJob
	report func(job transport.ClaimedJob, detail string)
}

func newTwoFirewallLab(t *testing.T, name string) *twoFirewallLab {
	t.Helper()
	lab := newRolloutLabWithOverlap(t, name, true, 24)
	ctx := t.Context()
	identity := enrollAgentWithRoles(t, lab.servedHarness, "edge-away", lab.serverName, []string{mtls.AgentRoleHost})
	away := presentAgent(t, lab.roleHarness, identity)
	config, err := json.Marshal(map[string]any{"executor": "agent", "cert_path": filepath.Join(lab.root, "fw2.crt"), "key_path": filepath.Join(lab.root, "fw2.key"),
		"required_agent_id": agentRowID(lab.tenant, "edge-away"), "required_agent_role": mtls.AgentRoleHost})
	if err != nil {
		t.Fatal(err)
	}
	second, err := lab.srv.orch.UpsertDeploymentTarget(ctx, lab.tenant, store.DeploymentTarget{Name: "fw/away", Type: "nginx", Config: config, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := lab.store.GetOrderedRollout(ctx, lab.tenant, lab.rollout)
	if err != nil {
		t.Fatal(err)
	}
	order := maps.Clone(lab.order)
	order["revision"], order["reason"] = saved.Revision, "a second firewall"
	order["stages"] = []map[string]any{{"mode": "beside", "destinations": []map[string]any{{"target_id": lab.firewall.ID, "copy_key": true}, {"target_id": second.ID, "copy_key": true}}},
		{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, lab.token, "two", order); code != http.StatusOK {
		t.Fatalf("save the order = %d %s", code, body)
	}
	two := &twoFirewallLab{rolloutLab: lab, second: second}
	two.claim = func(kinds ...string) []transport.ClaimedJob {
		t.Helper()
		claimed, err := away.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: kinds, Limit: 8, LeaseSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		return claimed.Jobs
	}
	two.report = func(job transport.ClaimedJob, detail string) {
		t.Helper()
		if resp, err := away.ReportJobResult(ctx, signedJobReport(t, identity, job.JobID, job.Attempt, transport.JobOutcomeExecuted, detail, "")); err != nil || !resp.Accepted {
			t.Fatalf("report = %v, %v", resp, err)
		}
	}
	return two
}

// back lets the agent of the second firewall do everything that is waiting for it, and says what it got.
func (l *twoFirewallLab) back(marker string) (got []string, withKey bool) {
	l.t.Helper()
	for _, job := range l.claim(rolloutAgentSteps...) {
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(job.Payload, &step); err != nil {
			l.t.Fatal(err)
		}
		got = append(got, job.Kind+" "+string(step.Ref.Phase))
		withKey = withKey || strings.Contains(string(step.SealedKey), marker)
		report := l.agree(job.Kind, job.Payload)
		report.Ref = step.Ref
		detail, err := json.Marshal(report)
		if err != nil {
			l.t.Fatal(err)
		}
		l.report(job, string(detail))
	}
	return got, withKey
}

// keyJob is the renewal job of the key home as its agent takes it.
func (l *twoFirewallLab) keyJob() (transport.ClaimedJob, RelayDeployIntent) {
	l.t.Helper()
	claimed, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		run := l.run()
		l.t.Fatalf("claim the renewal: %v, %v; the run is at %s %s %q", claimed, err, run.Step, run.Status, run.Why)
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(claimed.Jobs[0].Payload, &intent); err != nil {
		l.t.Fatal(err)
	}
	return claimed.Jobs[0], intent
}

// sign sends the request of the key home with a sealed copy for everybody that its job names.
func (l *twoFirewallLab) sign(marker string) (receivers []string) {
	l.t.Helper()
	job, intent := l.keyJob()
	return l.signJob(job, intent, marker)
}

func (l *twoFirewallLab) signJob(job transport.ClaimedJob, intent RelayDeployIntent, marker string) (receivers []string) {
	l.t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		l.t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		l.t.Fatal(err)
	}
	request := &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: csr}
	for _, to := range intent.Rollout.Recipients {
		name := "fw/edge"
		if to.DestinationID == l.second.ID {
			name = "fw/away"
		}
		receivers = append(receivers, name)
		request.KeyCopies = append(request.KeyCopies, transport.SealedKeyCopy{DestinationID: to.DestinationID, AgentID: to.AgentID,
			Sealed: json.RawMessage(`{"sealed":"` + marker + `-` + strings.ReplaceAll(name, "/", "-") + `"}`)})
	}
	if _, err := l.client.SignJobCSR(l.t.Context(), request); !transport.RolloutHeld(err) {
		l.t.Fatalf("sign = %v, want held", err)
	}
	return receivers
}

func (l *twoFirewallLab) toKey() {
	l.t.Helper()
	for range 30 {
		l.sweep()
		if run := l.run(); run.Step == orderedrollout.StepKey || run.Status == orderedrollout.StatusStopped {
			l.sweep()
			return
		}
		l.answer(l.agree)
		l.back("-")
	}
	run := l.run()
	l.t.Fatalf("stuck at %s %s %q", run.Step, run.Status, run.Why)
}

func (l *twoFirewallLab) say(when string) orderedrollout.Run {
	l.t.Helper()
	run := l.run()
	l.t.Logf("%s: the run is at %s %s %q, left out %d", when, run.Step, run.Status, run.Why, len(run.LeftOut))
	return run
}

// A firewall is left out, the job of the key home ends for good, and a person presses Retry: the run
// starts over and the firewall stays left out.
func TestServedOrderedRolloutRetryGivesALeftOutFirewallNothing(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab := newTwoFirewallLab(t, "retry-leftout.test")
	lab.start("first")
	lab.toKey()
	t.Logf("copies of the key are made for %v", lab.sign("first-"+marker))
	lab.sweep() // both steps are on the queue, and the agent of fw/away is away
	run := lab.say("before the decision")
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/leave-out", lab.token, "leave",
		map[string]any{"destination_id": lab.second.ID, "unit_id": lab.second.ID, "reason": "it was broken into and goes back to its vendor"}); code != http.StatusOK {
		t.Fatalf("leave out = %d %s", code, body)
	}
	lab.answer(lab.agree)
	lab.sweep()
	lab.say("fw/away is left out, fw/edge has answered")

	// The key home cannot install, and its job ends for good.
	job, _ := lab.keyJob()
	if _, err := lab.client.ReportJobResult(t.Context(), lab.rolloutLab.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, "the disk is full", "")); err != nil {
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
	run = lab.say("the job of the key home has ended")
	t.Logf("the run says: %q", run.Next)
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/retry", lab.token, "retry", map[string]any{}); code != http.StatusOK {
		t.Fatalf("retry = %d %s", code, body)
	}
	lab.say("after Retry")

	// From here nobody decides anything. The agent of fw/away is back.
	for range 30 {
		lab.sweep()
		if lab.run().Step == orderedrollout.StepKey {
			break
		}
		lab.answer(lab.agree)
		if got, _ := lab.back(marker); len(got) > 0 {
			t.Logf("the agent of fw/away does %v", got)
		}
	}
	lab.sweep()
	lab.say("the run starts over")
	t.Logf("copies of the new key are made for %v", lab.sign("second-"+marker))
	lab.sweep()
	got, withKey := lab.back("second-" + marker)
	t.Logf("the agent of fw/away is handed %v, with the copy of the new key: %t", got, withKey)
	if withKey {
		t.Errorf("the firewall that a person left out of run %s got the new private key in the same run", run.ID)
	}
}

// A run is paused while the key home has its job. The job signs, and no firewall gets the key.
func TestServedOrderedRolloutStaysPausedWhenTheKeyHomeSigns(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab := newTwoFirewallLab(t, "pause-signs.test")
	lab.start("first")
	lab.toKey()
	job, intent := lab.keyJob()
	run := lab.run()
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/pause", lab.token, "pause", map[string]any{}); code != http.StatusOK {
		t.Fatalf("pause = %d %s", code, body)
	}
	lab.say("a person has paused it")
	lab.signJob(job, intent, marker)
	run = lab.say("the key home has signed, and nobody has resumed the run")
	for range 3 {
		lab.sweep()
	}
	got, withKey := lab.back(marker)
	t.Logf("the agent of fw/away is handed %v, with the copy of the key: %t", got, withKey)
	if withKey {
		t.Errorf("run %s was paused by a person, nobody resumed it, and a firewall got the private key", run.ID)
	}
	if run := lab.run(); run.Status != orderedrollout.StatusPaused {
		t.Fatalf("the run is %s, want paused", run.Status)
	}
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/resume", lab.token, "resume", map[string]any{}); code != http.StatusOK {
		t.Fatalf("resume = %d %s", code, body)
	}
	lab.sweep()
	if got, withKey := lab.back(marker); !withKey {
		t.Errorf("after Resume the firewall is handed %v, without the key", got)
	}
}
