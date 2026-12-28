// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// The whole order against the stand-in firewall with the agents' real loop: the
// key is made at the server, its sealed copy reaches the relay, the firewall
// gets it first, then the server, and the firewall's log shows the connection.
func TestAnOrderedRolloutToAPaloAltoFirewall(t *testing.T) {
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web := newSite(t, ca, "web1", "target-web1", nil)
	fwAgent := newSite(t, ca, "fw-relay", "target-fw", nil)

	apiKey := []byte("panos-rollout-key")
	firewall := paloaltotest.New(apiKey)
	t.Cleanup(firewall.Close)
	firewall.OnKeyRead(func(xpath string) { t.Errorf("a private key left the firewall with %s", xpath) })
	oldKey, err := os.ReadFile(web.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	web.allow(allowCopy("fw-relay", strings.TrimPrefix(firewall.URL(), "http://"), receiverPin(t, fwAgent)))
	byHand := paloalto.New(firewall.URL(), apiKey)
	t.Cleanup(byHand.Close)
	if _, err := connector.Run(t.Context(), byHand, connector.NewHTTPOps(firewall.Client()), connector.NewDeployment("by-hand", web.old.ChainPEM, oldKey)); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: "inbound-web", Destination: []string{"127.0.0.1"},
		Certificates: []string{"by-hand"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	proxy, address, err := firewall.StartTraffic("127.0.0.1:0", web.address, "vsys1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)

	config, err := json.Marshal(map[string]string{"endpoint": firewall.URL(), "api_key_ref": "secret://connectors/fw",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": "inbound-web"})
	if err != nil {
		t.Fatal(err)
	}
	target := orderedrollout.JobTarget{TargetID: "target-fw", TargetName: "fw-1", Connector: "paloalto", Config: config,
		CredentialRefs: []string{"secret://connectors/fw"}}
	fwAgent.channel.material = map[string][]byte{"secret://connectors/fw": apiKey}
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web.targetID, ""),
		Recipients: []orderedrollout.Recipient{offerFrom(t, run, fwAgent, target)}}
	web.channel.held = true
	web.run(run.renewJob(1, ""))
	issued := *web.channel.issued

	step := func(phase orderedrollout.Phase, sealed json.RawMessage, probes ...orderedrollout.Probe) orderedrollout.Unit {
		t.Helper()
		got := fwAgent.answer(orderedrollout.JobStep, orderedrollout.StepPayload{Ref: run.refAt("target-fw", phase), Target: target,
			Request: orderedrollout.Request{Phase: phase, TargetID: "target-fw", Config: config, New: &issued, Old: &web.old, Probes: probes}, SealedKey: sealed})
		if got.Answer == nil || len(got.Answer.Units) != 1 {
			t.Fatalf("%s: %+v", phase, got)
		}
		unit := got.Answer.Units[0]
		if unit.State != orderedrollout.UnitDone {
			t.Fatalf("%s: %s %s %s", phase, unit.State, unit.Why, unit.Next)
		}
		return unit
	}
	step(orderedrollout.PhaseCheck, nil)
	if unit := step(orderedrollout.PhaseAdd, sealedFor(t, web, "target-fw")); len(unit.Active) != 2 {
		t.Fatalf("rule holds %v", unit.Active)
	}

	web.channel.held = false
	web.restart()
	if reports := web.run(run.renewJob(5, "")); len(reports) != 1 || reports[0].outcome != transport.OutcomeVerified {
		t.Fatalf("switch = %+v", reports)
	}
	time.Sleep(10 * time.Millisecond)
	observed := fwAgent.answer(orderedrollout.JobObserve, orderedrollout.ObservePayload{Ref: run.refAt("target-fw", orderedrollout.PhaseObserve),
		Address: address, ServerName: "localhost", Expect: issued.Fingerprint})
	if observed.Probe == nil {
		t.Fatalf("observe = %+v", observed)
	}
	if unit := step(orderedrollout.PhaseObserve, nil, *observed.Probe); unit.Proof["log_entry"] == "" {
		t.Fatalf("proof = %v", unit.Proof)
	}
	if unit := step(orderedrollout.PhaseRemove, nil); len(unit.Active) != 1 || unit.Active[0] != issued.Fingerprint {
		t.Fatalf("rule holds %v", unit.Active)
	}
}
