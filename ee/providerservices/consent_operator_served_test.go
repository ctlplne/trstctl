// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Exercise a command accepted before a directory became mandatory. On
// the final request, cancel only the lookup after the vendor device GET.
func TestServedProviderConsentDirectoryAndRetry(t *testing.T) {
	ctx := t.Context()
	var checks atomic.Int32
	var interrupt atomic.Bool
	n := newNinjaHarness(t, func(d *testDeps) {
		d.AgentChannelPublicAddress, d.AgentChannelServerName = "agents.msp.example.test:8443", "agents.msp.example.test"
		d.RequireDirectory = true
		d.RMMCheckContext = func(ctx context.Context) context.Context {
			if interrupt.Load() && checks.Add(1) == 2 {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				return canceled
			}
			return ctx
		}
	})
	h := n.h
	n.inventory(t, h.tenant, time.Now().UTC().Truncate(10*time.Minute))
	setConsent(t, h, h.tenant, "enroll", "allow", "allow")
	authority := provider.NewAuthorityRuntime(h.store, h.log)
	operator := provider.OperatorIdentity{ID: "connector-operator", ExternalID: "directory-record", UserName: "member@example.test", Email: "member@example.test", Active: true, Source: "scim:test", CreatedAt: time.Now().UTC()}

	assign := func(key string, role provider.OperatorRole) {
		t.Helper()
		operator.Role = role
		operator.UpdatedAt = time.Now().UTC()
		_, err := authority.Mutations.Append(ctx, key, provider.EventOperatorUpserted, store.ZeroUUID, provider.AuthorityEvent{Operator: &operator, EffectiveAt: operator.UpdatedAt})
		if err != nil {
			t.Fatal(err)
		}
	}
	queue := func(key string, role provider.OperatorRole) string {
		t.Helper()
		attributed := events.ContextWithActor(ctx, events.Actor{Subject: "provider:" + operator.ID, Roles: []string{"provider:" + string(role)}})
		id, err := h.orch.QueueRMMAction(attributed, h.tenant, "ninja", "1003", "install", operator.Email, key)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	tokens := func() int {
		t.Helper()
		var count int
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM agent_bootstrap_tokens WHERE tenant_id=$1`, h.tenant).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	initial, _, _ := n.ninja.Counts()
	refused := func(reason string) {
		t.Helper()
		drainConsent(t, h)
		device := n.devices(t, h.tenant)["1003"]
		if calls, _, _ := n.ninja.Counts(); calls != initial || tokens() != 0 || device.ActionStatus != store.RMMActionFailed || !strings.Contains(device.ActionReason, "operator") {
			t.Fatalf("%s must stop before any vendor request or enrollment token, status=%s", reason, device.ActionStatus)
		}
	}
	queue("missing-directory", provider.OperatorAdmin)
	refused("missing mandatory directory account")
	assign("join", provider.OperatorAdmin)
	queue("role-lost", provider.OperatorAdmin)
	assign("demote", provider.OperatorOperator)
	refused("active directory member lost admin role")
	assign("restore", provider.OperatorAdmin)
	queue("role-interrupted", provider.OperatorAdmin)
	assign("demote-again", provider.OperatorOperator)
	assign("restore-again", provider.OperatorAdmin)
	refused("directory role removed and restored before dispatch")

	admin := provider.Operator{ID: "supervisor", Email: "supervisor@example.test", Role: provider.OperatorAdmin, Ceiling: provider.OperatorAdmin, MFA: true}
	service := provider.NewService(provider.Config{License: testManagedOfferingLicenseManager(t), Access: provider.NewPGAccessStore(h.store), Mutations: authority.Mutations})
	const name = "remote-tech"
	define := func(key string) {
		t.Helper()
		if _, err := service.UpsertRole(provider.ContextWithMutationKey(ctx, key), admin, name, provider.RoleDefinition{Permissions: []provider.Permission{provider.PermRMMWrite}}); err != nil {
			t.Fatal(err)
		}
	}
	define("create-role")
	assign("assign-role", name)
	queue("old-custom-role", name)
	// Provider forbids deleting a role assigned to an active employee.
	assign("detach-role", provider.OperatorOperator)
	if err := service.DeleteRole(provider.ContextWithMutationKey(ctx, "drop-role"), admin, name); err != nil {
		t.Fatal(err)
	}
	define("recreate-role")
	assign("reassign-role", name)
	refused("a deleted custom role was recreated with its prior name")

	interrupt.Store(true)
	id := queue("retry-lookup", name)
	drainConsent(t, h)
	interrupt.Store(false)
	calls, _, _ := n.ninja.Counts()
	if checks.Load() != 2 || calls != initial+1 || len(n.ninja.Runs()) != 0 || tokens() != 0 || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionRequested {
		t.Fatalf("lookup cancellation after device read must be retryable with no script or token, checks=%d calls=%d", checks.Load(), calls-initial)
	}

	changed, err := h.store.SystemPool().Exec(ctx, `UPDATE outbox SET next_attempt_at=now()
        WHERE tenant_id=$1 AND destination=$2 AND idempotency_key=$3 AND status='pending'`, h.tenant, orchestrator.DestinationRMMAction, orchestrator.RMMActionKey(id))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("missing retryable install", err)
	}
	drainConsent(t, h)
	if len(n.ninja.Runs()) != 1 || tokens() != 1 || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionDone {
		t.Fatal("a fresh lookup should allow exactly one script and one token")
	}
}
