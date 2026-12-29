// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// A step that waits on the queue goes to its agent only while the run still
// waits for it: a decision made after it was queued counts.

// queuedStepWithKey brings a run to the point where the step with the key is on the queue and the agent
// of the firewall has not taken it, because it is away.
func queuedStepWithKey(t *testing.T, name, marker string) (*rolloutLab, orderedrollout.Run) {
	t.Helper()
	lab := newRolloutLabWithOverlap(t, name, true, 24)
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	lab.signWithSealedCopy(marker)
	lab.sweep()
	run := lab.run()
	job := run.Jobs[orderedrollout.JobKey(lab.firewall.ID, orderedrollout.PhaseAdd)]
	if run.Step != orderedrollout.StepAdd || job == nil || job.State != orderedrollout.JobSent {
		t.Fatalf("the step is not on the queue: %s %+v", run.Step, job)
	}
	return lab, run
}

// agentIsBack is the firewall's agent when it is back: what it is handed.
func agentIsBack(t *testing.T, lab *rolloutLab, marker, after string) {
	t.Helper()
	given, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{orderedrollout.JobStep}, Limit: 4, LeaseSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	run := lab.run()
	t.Logf("%s: the run is at %s %s %q, left out %d; %d steps handed out", after, run.Step, run.Status, run.Why, len(run.LeftOut), len(given.Jobs))
	for _, j := range given.Jobs {
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(j.Payload, &step); err != nil {
			t.Fatal(err)
		}
		t.Logf("handed out: %s at %s, generation %d, units %v, key %t", step.Ref.Phase, step.Target.TargetName, step.Ref.Generation, step.Request.Units, len(step.SealedKey) > 0)
		if step.Target.TargetID == lab.firewall.ID && strings.Contains(string(step.SealedKey), marker) {
			t.Errorf("%s, and its agent is handed the step %q with the sealed private key", after, step.Ref.Phase)
		}
	}
}

func TestServedOrderedRolloutTakesAQueuedStepBackAfterALeaveOut(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab, run := queuedStepWithKey(t, "queued-leave.test", marker)
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/leave-out", lab.token, "leave",
		map[string]any{"destination_id": lab.firewall.ID, "unit_id": lab.firewall.ID, "reason": "its relay does not answer and it goes back to its vendor"})
	if code != http.StatusOK {
		t.Fatalf("leave out = %d %s", code, body)
	}
	for range 3 {
		lab.sweep()
	}
	agentIsBack(t, lab, marker, "the firewall was left out while its step was queued")
}

func TestServedOrderedRolloutTakesAQueuedStepBackAfterATakeBack(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab, run := queuedStepWithKey(t, "queued-back.test", marker)
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/take-back", lab.token, "back", map[string]any{"reason": "the firewall was broken into"})
	if code != http.StatusOK {
		t.Fatalf("take back = %d %s", code, body)
	}
	for range 3 {
		lab.sweep()
	}
	agentIsBack(t, lab, marker, "the run was taken back while the step was queued")
}

func TestServedOrderedRolloutHoldsAQueuedStepWhilePaused(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab, run := queuedStepWithKey(t, "queued-pause.test", marker)
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/pause", lab.token, "pause", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("pause = %d %s", code, body)
	}
	for range 3 {
		lab.sweep()
	}
	agentIsBack(t, lab, marker, "the run is paused, and the step was still on the queue")
	observed := run.ID + "/observe-while-paused"
	if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
		_, err := lab.srv.outbox.EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: lab.tenant, Destination: orderedrollout.JobObserve,
			IdempotencyKey: observed, Payload: []byte(`{"ref":{"run_id":"` + run.ID + `"}}`)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if looked, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{orderedrollout.JobObserve}, Limit: 4, LeaseSeconds: 60}); err != nil || len(looked.Jobs) != 0 {
		t.Errorf("a paused run is looked at from the clients' side: %v, %v", looked, err)
	}
	code, body = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/resume", lab.token, "resume", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("resume = %d %s", code, body)
	}
	given, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{orderedrollout.JobStep}, Limit: 4, LeaseSeconds: 60})
	if err != nil || len(given.Jobs) != 1 || !strings.Contains(string(given.Jobs[0].Payload), marker) {
		t.Fatalf("after resume the step is not handed out with its copy: %v, %v", given, err)
	}
}

// The control plane can end between keeping the certificate and setting the job of the key home aside.
// The job is then claimed again, and it has to be handed out: the same request sets it aside.
func TestServedOrderedRolloutHandsTheKeyHomeItsJobAgainWhenItWasNotSetAside(t *testing.T) {
	lab := newRolloutLabWithOverlap(t, "queued-parked.test", true, 24)
	ctx := t.Context()
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	claim := func() *transport.ClaimJobsResponse {
		t.Helper()
		claimed, err := lab.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		return claimed
	}
	claimed := claim()
	if len(claimed.Jobs) != 1 {
		t.Fatalf("the key home is not given its job: %v", claimed)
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
	sign := &transport.SignJobCSRRequest{JobID: claimed.Jobs[0].JobID, Attempt: claimed.Jobs[0].Attempt, CSRDER: csr}
	for _, to := range intent.Rollout.Recipients {
		sign.KeyCopies = append(sign.KeyCopies, transport.SealedKeyCopy{DestinationID: to.DestinationID, AgentID: to.AgentID, Sealed: json.RawMessage(`{"sealed":"x"}`)})
	}
	if _, err := lab.client.SignJobCSR(ctx, sign); !transport.RolloutHeld(err) {
		t.Fatalf("sign = %v, want held", err)
	}
	lab.sweep()
	run := lab.run()
	var prepared struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(run.Renewal, &prepared); err != nil {
		t.Fatal(err)
	}
	if found, err := lab.store.ReleaseParkedAgentJob(ctx, lab.tenant, prepared.Key); err != nil || !found {
		t.Fatalf("release = %v, %v", found, err)
	}
	again := claim()
	if len(again.Jobs) != 1 {
		t.Fatalf("the key home is not given its job again: the run is at %s %s", run.Step, run.Status)
	}
	sign.Attempt = again.Jobs[0].Attempt
	if _, err := lab.client.SignJobCSR(ctx, sign); !transport.RolloutHeld(err) {
		t.Fatalf("the same request again = %v, want held", err)
	}
	if after := claim(); len(after.Jobs) != 0 {
		t.Fatal("the job is not set aside after it signed")
	}
}

// The same with the programs of the agents as they are shipped and the stand-in of the firewall: its
// relay is away when the step is queued, a person leaves the firewall out, and the relay comes back.
func TestServedOrderedRolloutGivesALeftOutFirewallNothingWhenItsRelayIsBack(t *testing.T) {
	defer agentrelay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	const rule, name = "inbound-web", "queued-relay.test"
	lab := newHealingHost(t, name, "720h", nil, func(d *Deps) { d.EnableSecretsAPI = true })
	lab.issueFirst()

	relayIdentity := enrollAgentWithRoles(t, lab.servedHarness, "edge-relay", lab.serverName, []string{mtls.AgentRoleNetwork})
	edge := joinPipeline(t, lab.roleHarness, relayIdentity, presentAgent(t, lab.roleHarness, relayIdentity), mtls.AgentRoleNetwork)
	var err error
	if edge.state, err = agentrelay.NewHostRollbackStore(filepath.Join(lab.root, "relay-state"), lab.tenant); err != nil {
		t.Fatal(err)
	}
	receiver, err := edge.state.ReceiverKey()
	if err != nil {
		t.Fatal(err)
	}
	pin := crypto.KeyCopyReceiverPin(receiver.Public().DER)
	receiver.Destroy()
	apiKey := []byte("pipeline-api-key")
	firewall := paloaltotest.New(apiKey)
	t.Cleanup(firewall.Close)
	profilePath := filepath.Join(t.TempDir(), "host-profile.json")
	raw, err := json.Marshal(agentrelay.HostProfile{AllowedRoots: []string{lab.root},
		Actions: []agentrelay.HostAction{{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), PassArgs: true}},
		KeyCopies: []agentrelay.KeyCopyGrant{{CertificateNames: []string{name}, Device: strings.TrimPrefix(firewall.URL(), "http://"),
			Receivers: []agentrelay.KeyCopyReceiver{{Agent: "edge-relay", Pin: pin}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	web := joinPipeline(t, lab.roleHarness, lab.identity, lab.client, mtls.AgentRoleHost)
	web.state = lab.state
	if web.profile, err = agentrelay.LoadHostProfile(profilePath); err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(lab.root, "listener.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(lab.root, "listener.key"))
	if err != nil {
		t.Fatal(err)
	}
	byHand := paloalto.New(firewall.URL(), apiKey)
	t.Cleanup(byHand.Close)
	if _, err := connector.Run(t.Context(), byHand, connector.NewHTTPOps(firewall.Client()), connector.NewDeployment("by-hand", certPEM, keyPEM)); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: rule, Destination: []string{"127.0.0.1"},
		Certificates: []string{"by-hand"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	imports := len(firewall.Imports())

	post := func(token, path, key string, body any, want int) []byte {
		t.Helper()
		code, out := secretsReqKey(t, lab.servedHarness, http.MethodPost, path, token, key, body)
		if code != want {
			t.Fatalf("POST %s = %d %s", path, code, out)
		}
		return out
	}
	secrets := seedScopedToken(t, lab.store, lab.tenant, "secrets:read", "secrets:write", "connectors:read", "connectors:write", "egress:private")
	post(secrets, "/api/v1/secrets/store", "fw-key", map[string]any{"name": "connectors/fw", "value": string(apiKey)}, http.StatusCreated)
	var target, created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(post(secrets, "/api/v1/connectors/targets", "fw-target", map[string]any{"name": "fw/edge", "connector": "paloalto",
		"config": map[string]any{"required_agent_id": agentRowID(lab.tenant, "edge-relay"), "endpoint": firewall.URL(),
			"api_key_ref": "secret://connectors/fw", "commit_admin": paloaltotest.Administrator, "inspection_rule": rule}}, http.StatusCreated), &target); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(post(lab.token, "/api/v1/ordered-rollouts", "create", map[string]any{"name": "inspected shop",
		"identity_id": lab.identityID, "overlap_hours": 24, "stages": []map[string]any{
			{"mode": "beside", "destinations": []map[string]any{{"target_id": target.ID, "copy_key": true}}},
			{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}}, http.StatusCreated), &created); err != nil {
		t.Fatal(err)
	}
	latest := func() orderedrollout.Run {
		t.Helper()
		rows, err := lab.store.ListOrderedRolloutRuns(t.Context(), lab.tenant, created.ID, false, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("runs = %d, %v", len(rows), err)
		}
		var run orderedrollout.Run
		if err := json.Unmarshal(rows[0].State, &run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	drive := func(what string, relayPresent bool, wanted func(orderedrollout.Run) bool) orderedrollout.Run {
		t.Helper()
		for range 80 {
			if err := lab.srv.RunOrderedRolloutsOnce(t.Context()); err != nil {
				t.Fatalf("sweep: %v", err)
			}
			if run := latest(); wanted(run) {
				return run
			}
			web.pass(t, http.DefaultClient)
			if relayPresent {
				edge.pass(t, firewall.Client())
			}
		}
		run := latest()
		for key, job := range run.Jobs {
			t.Logf("%s: %+v", key, *job)
		}
		t.Fatalf("%s: at %s %s %q", what, run.Step, run.Status, run.Why)
		return run
	}
	post(lab.token, "/api/v1/ordered-rollouts/"+created.ID+"/runs", "first", map[string]any{"reason": "first"}, http.StatusAccepted)
	for range 300 {
		if _, err := lab.srv.outbox.DispatchOneScoped(t.Context(), lab.srv.obHandler, rolloutRenewScope()); err != nil {
			t.Fatal(err)
		}
		if rows, err := lab.store.ListOrderedRolloutRuns(t.Context(), lab.tenant, created.ID, true, 1); err != nil {
			t.Fatal(err)
		} else if len(rows) == 1 {
			break
		}
		pauseBriefly()
	}
	queued := drive("the step is queued", true, func(run orderedrollout.Run) bool {
		job := run.Jobs[orderedrollout.JobKey(target.ID, orderedrollout.PhaseAdd)]
		return run.Step == orderedrollout.StepAdd && job != nil && job.State == orderedrollout.JobSent
	})
	units := queued.Jobs[orderedrollout.JobKey(target.ID, orderedrollout.PhaseCheck)].Units
	if len(units) != 1 {
		t.Fatalf("units = %+v", units)
	}
	// Its relay does not answer. "Leave out" is the way to go on without it.
	post(lab.token, "/api/v1/ordered-rollout-runs/"+queued.ID+"/leave-out", "leave", map[string]any{"destination_id": target.ID,
		"unit_id": units[0].ID, "reason": "the relay is gone and this firewall goes back to its vendor"}, http.StatusOK)
	if err := lab.srv.RunOrderedRolloutsOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	run := latest()
	t.Logf("the run is at %s %s; left out %d; imports at the firewall so far: %d", run.Step, run.Status, len(run.LeftOut), len(firewall.Imports())-imports)

	// The relay is back while the servers are being changed.
	for range 3 {
		edge.pass(t, firewall.Client())
		t.Logf("the relay: %s %.300q %v", edge.lastOutcome, edge.lastDetail, edge.lastReportErr)
	}
	for _, in := range firewall.Imports()[imports:] {
		t.Errorf("the firewall that was left out got an import when its relay came back: %s, category %s (certificate and private key)", in.Name, in.Category)
	}
	active := firewall.Active("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='" + rule + "']")
	if strings.Contains(active, "<member>trstctl-") {
		t.Errorf("its rule was changed: %s", active)
	}
	run = drive("the servers go on", true, func(run orderedrollout.Run) bool {
		return run.Step == orderedrollout.StepOverlap || run.Status == orderedrollout.StatusStopped || run.Step.Over()
	})
	active = firewall.Active("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='" + rule + "']")
	t.Logf("what the run says afterwards: %s %s %q %q, left out %q; the rule holds the new certificate: %t", run.Step, run.Status, run.Why, run.Next, run.LeftOut[0].Reason, strings.Contains(active, "<member>trstctl-"))
}

// One destination with two firewalls, as a pair or a Panorama has. Its relay is away when the step is
// queued, and a person leaves one of the two out. The run asks again without it, and the older step,
// which names both, is still first on the queue.
func TestServedOrderedRolloutReplacesAQueuedStepThatNamesALeftOutFirewall(t *testing.T) {
	const marker, vendor, stays = "SEALEDBYTESMARKER0123456789", "007000000000001", "007000000000002"
	lab := newRolloutLabWithOverlap(t, "queued-pair.test", true, 24)
	both := func(kind string, payload []byte) orderedrollout.Report {
		report := lab.agree(kind, payload)
		var step orderedrollout.StepPayload
		if kind == orderedrollout.JobStep && json.Unmarshal(payload, &step) == nil && step.Target.TargetID == lab.firewall.ID {
			report.Answer.Units = nil
			for _, serial := range []string{vendor, stays} {
				report.Answer.Units = append(report.Answer.Units, orderedrollout.Unit{ID: serial, Name: "fw-" + serial, Kind: "firewall", State: orderedrollout.UnitDone})
			}
		}
		return report
	}
	lab.start("first")
	lab.until(orderedrollout.StepKey, both)
	lab.sweep()
	lab.signWithSealedCopy(marker)
	lab.sweep()
	run := lab.run()
	if job := run.Jobs[orderedrollout.JobKey(lab.firewall.ID, orderedrollout.PhaseAdd)]; run.Step != orderedrollout.StepAdd || job == nil || job.State != orderedrollout.JobSent {
		t.Fatalf("the step is not on the queue: %s %+v", run.Step, job)
	}
	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/leave-out", lab.token, "leave",
		map[string]any{"destination_id": lab.firewall.ID, "unit_id": vendor, "reason": "it goes back to its vendor and must not have the new key"})
	if code != http.StatusOK {
		t.Fatalf("leave out = %d %s", code, body)
	}
	for range 3 {
		lab.sweep()
	}
	given, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{orderedrollout.JobStep}, Limit: 4, LeaseSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	job := lab.run().Jobs[orderedrollout.JobKey(lab.firewall.ID, orderedrollout.PhaseAdd)]
	t.Logf("the run waits for generation %d; %d steps handed out", job.Generation, len(given.Jobs))
	for _, j := range given.Jobs {
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(j.Payload, &step); err != nil {
			t.Fatal(err)
		}
		t.Logf("handed out: %s generation %d units %v key %t", step.Ref.Phase, step.Ref.Generation, step.Request.Units, len(step.SealedKey) > 0)
		if step.Request.Names(vendor) && strings.Contains(string(step.SealedKey), marker) {
			t.Errorf("the relay is told to put the private key on firewall %s, which a person left out (units of the step: %v)", vendor, step.Request.Units)
		}
		if !slices.Contains(step.Request.Units, stays) {
			t.Logf("the step does not name %s", stays)
		}
	}
}

// The other end of a step that stays on the queue. Two firewalls with an agent each. One agent is
// away, a person leaves its firewall out, the other firewall answers, and with that the kept copy of
// the left-out one is deleted. Then the agent is back and takes the step from before.
func TestServedOrderedRolloutKeepsGoingWhenTheAgentOfALeftOutFirewallIsBack(t *testing.T) {
	lab := newRolloutLabWithOverlap(t, "queued-lost.test", true, 24)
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
	steps := []string{orderedrollout.JobOffer, orderedrollout.JobStep, orderedrollout.JobObserve}
	answerAway := func() int {
		t.Helper()
		claimed, err := away.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: steps, Limit: 8, LeaseSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		for _, job := range claimed.Jobs {
			var queued struct {
				Ref orderedrollout.JobRef `json:"ref"`
			}
			if err := json.Unmarshal(job.Payload, &queued); err != nil {
				t.Fatal(err)
			}
			report := lab.agree(job.Kind, job.Payload)
			report.Ref = queued.Ref
			detail, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := away.ReportJobResult(ctx, signedJobReport(t, identity, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(detail), "")); err != nil || !resp.Accepted {
				t.Fatalf("report = %v, %v", resp, err)
			}
		}
		return len(claimed.Jobs)
	}
	lab.start("first")
	for range 20 {
		lab.sweep()
		if lab.run().Step == orderedrollout.StepKey {
			break
		}
		lab.answer(lab.agree)
		answerAway()
	}
	lab.sweep()
	claimed, err := lab.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim the renewal: %v, %v; the run is at %s %s %q", claimed, err, lab.run().Step, lab.run().Status, lab.run().Why)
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
	sign := &transport.SignJobCSRRequest{JobID: claimed.Jobs[0].JobID, Attempt: claimed.Jobs[0].Attempt, CSRDER: csr}
	for _, to := range intent.Rollout.Recipients {
		sign.KeyCopies = append(sign.KeyCopies, transport.SealedKeyCopy{DestinationID: to.DestinationID, AgentID: to.AgentID, Sealed: json.RawMessage(`{"sealed":"x"}`)})
	}
	if _, err := lab.client.SignJobCSR(ctx, sign); !transport.RolloutHeld(err) {
		t.Fatalf("sign = %v, want held", err)
	}
	lab.sweep() // both steps are on the queue

	run := lab.run()
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/leave-out", lab.token, "leave",
		map[string]any{"destination_id": second.ID, "unit_id": second.ID, "reason": "its agent does not answer"}); code != http.StatusOK {
		t.Fatalf("leave out = %d %s", code, body)
	}
	t.Logf("the other firewall answers: %v; copies kept: %d", lab.answer(lab.agree), lab.sealedCopiesKept())
	run = lab.run()
	t.Logf("the run is at %s %s %q", run.Step, run.Status, run.Why)
	if run.Step != orderedrollout.StepSwitch || run.Status != orderedrollout.StatusRunning {
		t.Fatal("the run does not go on without the left-out firewall")
	}

	// The agent of the left-out firewall is back.
	given, err := away.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: steps, Limit: 8, LeaseSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	after := lab.run()
	t.Logf("the agent of the left-out firewall is back and asks for work: %d jobs; the run is at %s %s %q", len(given.Jobs), after.Step, after.Status, after.Why)
	if after.ID == run.ID && (after.Step.Over() || after.Status == orderedrollout.StatusStopped) {
		t.Errorf("the run of the whole site is over because the agent of a left-out firewall asked for work: %q", after.Why)
	}
	// Nobody does anything more. The control plane renews again by itself.
	var again orderedrollout.Run
	for range 400 {
		lab.sweep()
		if _, err := lab.srv.outbox.DispatchOneScoped(ctx, lab.srv.obHandler, rolloutRenewScope()); err != nil {
			t.Fatal(err)
		}
		rows, err := lab.store.ListOrderedRolloutRuns(ctx, lab.tenant, lab.rollout, true, 5)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID != run.ID {
				if err := json.Unmarshal(row.State, &again); err != nil {
					t.Fatal(err)
				}
			}
		}
		if again.ID != "" {
			break
		}
		pauseBriefly()
	}
	if again.ID == "" {
		t.Logf("no new run; the certificate is %s", lab.status())
		return
	}
	for range 6 {
		lab.sweep()
		lab.answer(lab.agree)
		if n := answerAway(); n > 0 {
			t.Logf("the new run asked the agent of the left-out firewall for %d jobs", n)
		}
	}
	rows, err := lab.store.ListOrderedRolloutRuns(ctx, lab.tenant, lab.rollout, true, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID != again.ID {
			continue
		}
		if err := json.Unmarshal(row.State, &again); err != nil {
			t.Fatal(err)
		}
		_, offered := again.Offers[second.ID]
		t.Logf("a new run started by itself: at %s %s, left out %d, a one-time key of the firewall that was left out: %t", again.Step, again.Status, len(again.LeftOut), offered)
		if offered {
			t.Errorf("the firewall that a person left out is about to get the new key, and nobody decided that")
		}
	}
}

// A later revision of the order that drops a destination counts for a step that
// was queued before it.
func TestServedOrderedRolloutSendsNothingToADestinationTakenOutOfTheOrder(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab, _ := queuedStepWithKey(t, "queued-removed.test", marker)
	saved, err := lab.store.GetOrderedRollout(t.Context(), lab.tenant, lab.rollout)
	if err != nil {
		t.Fatal(err)
	}
	order := maps.Clone(lab.order)
	order["revision"], order["reason"] = saved.Revision, "the firewall is gone"
	order["stages"] = []map[string]any{{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, lab.token, "without", order); code != http.StatusOK {
		t.Fatalf("save the order = %d %s", code, body)
	}
	agentIsBack(t, lab, marker, "the destination was taken out of the order while its step was queued")
	lab.sweep()
	if run := lab.run(); run.Status != orderedrollout.StatusStopped || !strings.Contains(run.Why, "taken out of the order") {
		t.Fatalf("the run says %s %s %q", run.Step, run.Status, run.Why)
	}
}
