// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"os"
	"strings"
	"testing"
)

// The two broker policies of the guide compile and decide as the guide says.
func TestBrokerPolicyExamplesOfTheGuide(t *testing.T) {
	guide, err := os.ReadFile("../../docs/features/workload-identity.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), "#### The broker's policy")
	if !found {
		t.Fatal("the guide has no broker policy section")
	}
	section, _, _ = strings.Cut(section, "#### Broker review")
	var modules []string
	for _, block := range strings.Split(section, "```rego\n")[1:] {
		module, _, _ := strings.Cut(block, "```")
		modules = append(modules, module)
	}
	if len(modules) != 2 {
		t.Fatalf("the guide has %d broker policies, want 2", len(modules))
	}
	input := func(namespace, account, requester, scope string) Input {
		return Input{Action: ActionIssue, TenantID: "11111111-1111-1111-1111-111111111111", Subject: "researcher", Actor: requester,
			Attrs: map[string]any{"agent_id": "researcher", "scopes": []string{scope}, "attestation_method": "k8s_sat",
				"attestation_checked": true, "attested_subject": "ns/" + namespace + "/sa/" + account,
				"attested_selectors": []string{"k8s:namespace:" + namespace, "k8s:sa:" + account}, "requester": requester}}
	}
	for i, tc := range []struct{ allowed, refused Input }{
		{input("agents", "researcher", "anyone", "tool:pay"), input("agents", "helper", "anyone", "tool:pay")},
		{input("research", "x", "deploy-pipeline", "tool:search.read"), input("research", "x", "deploy-pipeline", "tool:search.write")},
	} {
		engine, err := New(Config{Module: modules[i]})
		if err != nil {
			t.Fatalf("policy %d: %v", i, err)
		}
		for want, in := range map[bool]Input{true: tc.allowed, false: tc.refused} {
			decision, err := engine.Preview(t.Context(), in)
			if err != nil || decision.Allow != want || (!want && decision.Reason == "") {
				t.Errorf("policy %d: allow=%v reason=%q err=%v, want %v", i, decision.Allow, decision.Reason, err, want)
			}
		}
	}
}
