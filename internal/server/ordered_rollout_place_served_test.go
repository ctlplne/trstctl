// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// The settings of a destination change after the run started and before a key is made. The page: "A run
// that finds such a change ends before it makes a key and says what changed."
func TestServedOrderedRolloutSendsNothingToAChangedDestination(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	lab := newTwoFirewallLab(t, "third-moved.test")
	lab.start("first")
	lab.sweep()
	lab.say("the run has started")
	var config map[string]any
	if err := json.Unmarshal(lab.second.Config, &config); err != nil {
		t.Fatal(err)
	}
	config["key_path"], config["cert_path"] = filepath.Join(lab.root, "moved", "fw2.key"), filepath.Join(lab.root, "moved", "fw2.crt")
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+lab.second.ID, lab.token, "move",
		map[string]any{"name": lab.second.Name, "connector": lab.second.Type, "config": config, "enabled": true}); code != http.StatusOK {
		t.Fatalf("change the destination = %d %s", code, body)
	}
	for range 30 {
		lab.sweep()
		if run := lab.run(); run.Step == orderedrollout.StepKey || run.Step.Over() || run.Status == orderedrollout.StatusStopped {
			break
		}
		lab.answer(lab.agree)
		lab.back(marker)
	}
	lab.sweep()
	if run := lab.say("after the destination was changed"); run.Step != orderedrollout.StepKey {
		return
	}
	lab.sign(marker)
	lab.sweep()
	for _, job := range lab.claim(orderedrollout.JobStep) {
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(job.Payload, &step); err != nil {
			t.Fatal(err)
		}
		var sent map[string]any
		if err := json.Unmarshal(step.Target.Config, &sent); err != nil {
			t.Fatal(err)
		}
		old := !strings.Contains(sent["key_path"].(string), "moved")
		t.Logf("the step %s has the copy of the key: %t; it goes to the place from before the change: %t", step.Ref.Phase, strings.Contains(string(step.SealedKey), marker), old)
		if old && strings.Contains(string(step.SealedKey), marker) {
			t.Errorf("the run made a key after the change, and sends it to the place that the destination no longer names")
		}
	}
}

// The permission for a software key is asked for the destination as it is now; the job was queued for
// the device from before.
func TestServedSoftwareKeyPermissionStaysAtItsPlace(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	svc, ok := f.h.srv.agentServiceForTest()
	if !ok {
		t.Fatal("no agent service")
	}
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "alex"})
	for _, c := range []struct{ family, before, after string }{
		{"netscaler", `"endpoint":"https://adc-production.example.com","object":"shop"`, `"endpoint":"https://adc-lab.example.com","object":"shop"`},
		{"f5", `"endpoint":"https://f5.example.com","client_ssl_profile":"payroll"`, `"endpoint":"https://f5.example.com","client_ssl_profile":"lab"`},
	} {
		config := func(place string) json.RawMessage {
			return json.RawMessage(`{` + place + `,"username":"trstctl","password_ref":"secret://connectors/ns","required_agent_id":"` + agentRowID(f.h.tenant, f.h.agent) + `"}`)
		}
		name := "device-" + c.family
		old, err := f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{Name: name, Type: c.family, Config: config(c.before), Enabled: true, EnabledSet: true})
		if err != nil {
			t.Fatal(err)
		}
		// Work for it waits on the queue, or an ordered rollout started with it.
		now, err := f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{ID: old.ID, Name: name, Type: c.family, Config: config(c.after), Enabled: true, EnabledSet: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `UPDATE deployment_targets SET software_key_allowed_by = 'alex', software_key_approved_by = 'sam', software_key_reason = 'the lab',
				software_key_allowed_at = now(), software_key_address_sha256 = $3 WHERE tenant_id = $1 AND id = $2`, f.h.tenant, now.ID, store.TargetKeyAddress(now))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		object := "shop"
		if c.family == "f5" {
			object = name
		}
		deploy, err := json.Marshal(RelayDeployIntent{Connector: c.family, Target: object, TargetID: old.ID, Revision: old.RevisionID, TargetConfig: old.Config})
		if err != nil {
			t.Fatal(err)
		}
		step, err := json.Marshal(orderedrollout.StepPayload{Ref: orderedrollout.JobRef{RolloutID: "r", RunID: "u", DestinationID: old.ID, Phase: orderedrollout.PhaseSwitch, Generation: 1},
			Target: orderedrollout.JobTarget{TargetID: old.ID, TargetName: name, TargetRevision: old.RevisionID, Connector: c.family, Config: old.Config}, Request: orderedrollout.Request{Phase: orderedrollout.PhaseSwitch}})
		if err != nil {
			t.Fatal(err)
		}
		for kind, payload := range map[string][]byte{"connector.deploy": deploy, agentJobKindEndpointRenew: deploy, orderedrollout.JobStep: step} {
			out, err := svc.withSoftwareKeyPermission(t.Context(), store.AgentJob{TenantID: f.h.tenant, Destination: kind, Payload: payload}, payload)
			if err != nil {
				t.Fatal(err)
			}
			allowed := strings.Contains(string(out), `"software_key_allowed":true`)
			t.Logf("%s %s: queued for {%s}, permission given for {%s}: software key allowed: %t", c.family, kind, c.before, c.after, allowed)
			if allowed {
				t.Errorf("%s %s: the permission for one device or profile counts for work at another", c.family, kind)
			}
		}
		if d, err := f.h.srv.issuanceDispatch(); err == nil {
			delivery := deliveryPayloadTo(f.h.tenant, old, object)
			if err := d.controlPlaneDeliveryKey(t.Context(), &delivery); err != nil {
				t.Fatal(err)
			}
			if delivery.SoftwareKeyAllowed {
				t.Errorf("%s: a delivery by the control plane takes the permission of another place", c.family)
			}
		}
	}
}

// A take-back while the job of the key home waits on the queue, with a quota of one lease for an agent.
func TestServedOrderedRolloutKeptJobHoldsNoLease(t *testing.T) {
	const marker = "SEALEDBYTESMARKER0123456789"
	for _, quota := range []int{0, 1} {
		lab := newRolloutLabWith(t, map[int]string{0: "third-free.test", 1: "third-quota.test"}[quota], true, 24, nil, func(d *Deps) { d.AgentMaxLiveClaimsPerAgent = quota })
		lab.start("first")
		lab.until(orderedrollout.StepKey, lab.agree)
		lab.sweep()
		lab.signWithSealedCopy(marker)
		lab.until(orderedrollout.StepSwitch, lab.agree)
		lab.sweep()
		run := lab.run()
		if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+run.ID+"/take-back", lab.token, "back", map[string]any{}); code != http.StatusOK {
			t.Fatalf("take back = %d %s", code, body)
		}
		lab.sweep()
		handed := map[string]int{}
		for lease := range 5 {
			for range 4 { // the polls of one lease
				given, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: append([]string{agentJobKindEndpointRenew}, rolloutAgentSteps...), Limit: 1, LeaseSeconds: 60})
				if err != nil {
					t.Fatal(err)
				}
				for _, job := range given.Jobs {
					handed[job.Kind]++
				}
			}
			if len(handed) > 0 {
				t.Logf("quota %d: after %d leases the agent has %v", quota, lease, handed)
				break
			}
			if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), `UPDATE outbox SET claim_expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND claimed_by_agent_id IS NOT NULL AND claim_completed_at IS NULL`, lab.tenant)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		if len(handed) == 0 {
			t.Errorf("quota %d: in five leases the agent is handed nothing; the run waits at %s for it", quota, lab.run().Step)
		}
	}
}

func deliveryPayloadTo(tenant string, target store.DeploymentTarget, object string) connector.DeployPayload {
	return connector.DeployPayload{TenantID: tenant, TargetID: target.ID, Connector: target.Type, Target: object, TargetRevision: target.RevisionID, TargetConfig: target.Config}
}
