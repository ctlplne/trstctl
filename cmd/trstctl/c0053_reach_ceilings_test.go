// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"trstctl.com/trstctl/internal/agentid/reach"
	"trstctl.com/trstctl/internal/config"
)

// agent_delegation.reach_ceilings becomes the chain-bound issuance policy: a
// configured class is held to its bound, an unlisted class uses the default,
// and with no default it is refused (C0053).
func TestAgentReachCeilingsComeFromConfigC0053(t *testing.T) {
	set := func(cardinality int, sensitivity reach.Sensitivity, labels ...string) reach.ReachableSet {
		return reach.ReachableSet{TenantID: "11111111-1111-1111-1111-111111111111",
			Cardinality: cardinality, MaxSensitivity: sensitivity, TenantSpan: 1, PresentLabels: labels}
	}
	if policy, err := agentReachCeilingPolicy(&config.Config{}); err != nil || policy != nil {
		t.Fatalf("unconfigured ceilings = %v, %v; want the worker's default", policy, err)
	}

	cfg := &config.Config{}
	cfg.AgentDelegation.ReachCeilings.Classes = map[string]config.AgentReachCeiling{
		"Reader": {MaxCardinality: 2, MaxSensitivity: "internal", ProhibitedLabels: []string{"env=prod"}},
	}
	if errs := cfg.AgentDelegation.ReachCeilings.Validate(); len(errs) != 0 {
		t.Fatalf("valid ceilings refused: %v", errs)
	}
	policy, err := agentReachCeilingPolicy(cfg)
	if err != nil || policy == nil {
		t.Fatalf("policy = %v, %v", policy, err)
	}
	for name, tc := range map[string]struct {
		set      reach.ReachableSet
		class    string
		exceeded bool
	}{
		"within every bound":      {set(2, reach.SensitivityInternal, "env=dev"), "reader", false},
		"too many assets":         {set(3, reach.SensitivityInternal), "reader", true},
		"too sensitive":           {set(1, reach.SensitivityRestricted), "reader", true},
		"prohibited label":        {set(1, reach.SensitivityPublic, "env=prod"), "reader", true},
		"class without a ceiling": {set(1, reach.SensitivityPublic), "writer", true},
	} {
		if got := reach.DetermineOrFailClosed(tc.set, tc.class, policy).Exceeded; got != tc.exceeded {
			t.Errorf("%s: exceeded = %t, want %t", name, got, tc.exceeded)
		}
	}

	cfg.AgentDelegation.ReachCeilings.Default = &config.AgentReachCeiling{MaxCardinality: 1}
	policy, err = agentReachCeilingPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if reach.DetermineOrFailClosed(set(1, reach.SensitivityRestricted), "writer", policy).Exceeded {
		t.Error("the default ceiling refused a set within its bound")
	}
	if !reach.DetermineOrFailClosed(set(2, reach.SensitivityPublic), "writer", policy).Exceeded {
		t.Error("the default ceiling did not bound an unlisted class")
	}

	bad := config.AgentReachCeilings{
		Default: &config.AgentReachCeiling{MaxCardinality: -1, MaxSensitivity: "secretish", ProhibitedLabels: []string{"prod"}},
		Classes: map[string]config.AgentReachCeiling{"reader": {}, " READER ": {}},
	}
	if errs := bad.Validate(); len(errs) != 4 {
		t.Fatalf("malformed ceilings gave %d errors, want 4: %v", len(errs), errs)
	}
}
