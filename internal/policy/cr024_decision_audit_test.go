// SPDX-License-Identifier: BUSL-1.1

package policy_test

import (
	"errors"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/policy"
)

const policyAuditTenant = "11111111-1111-1111-1111-111111111111"

var policyDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(policyDatabases.Run(m)) }

func TestCR024PolicyDecisionFailsClosedWhenAuditAppendFails(t *testing.T) {
	log := policyDatabases.TenantLog(t, policyAuditTenant)
	engine, err := policy.New(policy.Config{Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Evaluate(t.Context(), policy.Input{TenantID: policyAuditTenant, Action: policy.ActionRevoke}); err != nil {
		t.Fatalf("evaluate revocation with available audit log: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	before := auditsink.DroppedEvents()
	d, err := engine.Evaluate(t.Context(), policy.Input{TenantID: policyAuditTenant, Action: policy.ActionRevoke})
	if !errors.Is(err, policy.ErrDecisionAuditUnavailable) || d.Allow {
		t.Fatalf("policy allowed an unaudited revocation: decision=%+v err=%v", d, err)
	}
	if auditsink.DroppedEvents() <= before {
		t.Fatal("failed policy append did not increment the audit-failure counter")
	}
}

func TestCR024ABACDecisionFailsClosedWhenAuditAppendFails(t *testing.T) {
	log := policyDatabases.TenantLog(t, policyAuditTenant)
	engine, err := policy.NewABAC(policy.ABACConfig{Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	before := auditsink.DroppedEvents()
	d, err := engine.EvaluateDeny(t.Context(), policy.ABACInput{TenantID: policyAuditTenant, Permission: "certs:issue"})
	if !errors.Is(err, policy.ErrDecisionAuditUnavailable) || !d.Deny {
		t.Fatalf("ABAC allowed an unaudited operation: decision=%+v err=%v", d, err)
	}
	if auditsink.DroppedEvents() <= before {
		t.Fatal("failed ABAC append did not increment the audit-failure counter")
	}
}
