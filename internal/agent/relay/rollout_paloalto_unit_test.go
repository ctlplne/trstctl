// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// A relay asks a firewall that inspects through its own implementation, with the
// API key that it redeems for this attempt.
func TestRolloutStepReachesAnInspectingFirewall(t *testing.T) {
	ca := newRolloutCA(t)
	agent := newSite(t, ca, "edge-relay", "web-target", nil)
	apiKey := []byte("stand-in-api-key")
	firewall := paloaltotest.New(apiKey)
	t.Cleanup(firewall.Close)
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: "inbound-web", Destination: []string{"127.0.0.1"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]string{"endpoint": firewall.URL(), "api_key_ref": "secret://connectors/fw",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": "inbound-web"})
	if err != nil {
		t.Fatal(err)
	}
	ref := orderedrollout.JobRef{RolloutID: "rollout", RunID: "run", DestinationID: "fw-target", Phase: orderedrollout.PhaseCheck, Generation: 1}
	step := orderedrollout.StepPayload{Ref: ref,
		Target: orderedrollout.JobTarget{TargetID: "fw-target", TargetName: "fw", Connector: "paloalto", Config: config,
			CredentialRefs: []string{"secret://connectors/fw"}},
		Request: orderedrollout.Request{RolloutID: ref.RolloutID, RunID: ref.RunID, Phase: ref.Phase, TargetID: "fw-target", Config: config,
			New: &agent.old, Old: &agent.old}}
	channel := agent.channel
	channel.material = map[string][]byte{"secret://connectors/fw": apiKey}
	channel.jobs = []relay.Job{agent.job(7, orderedrollout.JobStep, 1, step)}
	if _, err := relay.RunOnceWithRoles(context.Background(), channel, firewall.Client(), connector.LocalOpsConfig{}, nil, nil,
		agent.store, []string{mtls.AgentRoleNetwork}, 1, 60); err != nil {
		t.Fatal(err)
	}
	if len(channel.reports) != 1 || channel.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports = %+v", channel.reports)
	}
	var got orderedrollout.Report
	if err := json.Unmarshal([]byte(channel.reports[0].detail), &got); err != nil {
		t.Fatal(err)
	}
	if got.Error != "" || got.Answer == nil || len(got.Answer.Units) != 1 {
		t.Fatalf("report = %+v", got)
	}
	// The unit is the firewall by its serial number, not the saved destination.
	if unit := got.Answer.Units[0]; unit.Kind != "firewall" || unit.ID == "" || unit.ID == "fw-target" || channel.redeemed != 1 {
		t.Fatalf("unit = %+v, redeemed %d", unit, channel.redeemed)
	}
}
