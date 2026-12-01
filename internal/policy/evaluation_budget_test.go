// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDryRunCapacityPreservesOtherTenant(t *testing.T) {
	release, err := dryRunBudget.acquire("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	input := map[string]any{"tenant_id": "tenant-a", "action": "revoke"}
	if _, err := DryRun(t.Context(), DryRunConfig{Input: input}); !errors.Is(err, ErrPolicyEvaluationBusy) {
		t.Fatalf("same-tenant dry-run error = %v, want capacity refusal", err)
	}
	input["tenant_id"] = "tenant-b"
	result, err := DryRun(t.Context(), DryRunConfig{Input: input})
	if err != nil || !result.Valid || !result.Allow {
		t.Fatalf("other-tenant dry-run = %+v, error=%v", result, err)
	}
}

func TestDecisionCapacityPreservesOtherTenant(t *testing.T) {
	release1, err := decisionBudget.acquire("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	defer release1()
	release2, err := decisionBudget.acquire("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	defer release2()
	engine, err := New(Config{Module: BaseModule})
	if err != nil {
		t.Fatal(err)
	}
	denied, err := engine.Evaluate(t.Context(), Input{TenantID: "tenant-a", Action: ActionRevoke})
	if !errors.Is(err, ErrPolicyEvaluationBusy) || denied.Allow {
		t.Fatalf("same-tenant decision = %+v, error=%v", denied, err)
	}
	allowed, err := engine.Evaluate(t.Context(), Input{TenantID: "tenant-b", Action: ActionRevoke})
	if err != nil || !allowed.Allow {
		t.Fatalf("other-tenant decision = %+v, error=%v", allowed, err)
	}
}

func TestPolicyWorkRejectsOversizedInputAndModule(t *testing.T) {
	input := map[string]any{"tenant_id": "tenant-a", "action": "revoke", "extra": strings.Repeat("x", policyInputMaxBytes)}
	if _, err := DryRun(context.Background(), DryRunConfig{Input: input}); err == nil {
		t.Fatal("dry-run accepted input above its size limit")
	}
	if _, err := New(Config{Module: strings.Repeat("x", policyModuleMaxBytes+1)}); err == nil {
		t.Fatal("lifecycle policy accepted module above its size limit")
	}
	if _, err := NewABAC(ABACConfig{Module: strings.Repeat("x", policyModuleMaxBytes+1)}); err == nil {
		t.Fatal("ABAC policy accepted module above its size limit")
	}
}

func TestPolicyCompilerRejectsUnboundedSequenceBuiltin(t *testing.T) {
	module := `package trstctl.policy
default allow := false
allow if { count(numbers.range(1, 10)) == 10 }`
	if _, err := New(Config{Module: module}); err == nil {
		t.Fatal("policy compiler accepted an unbounded sequence builtin")
	}
}
