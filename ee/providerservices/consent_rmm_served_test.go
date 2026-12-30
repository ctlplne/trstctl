// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestServedProviderConsentRMMAction(t *testing.T) {
	ctx := t.Context()
	n := newNinjaHarness(t, func(d *testDeps) {
		d.AgentChannelPublicAddress, d.AgentChannelServerName = "agents.msp.example.test:8443", "agents.msp.example.test"
	})
	h := n.h
	authority := provider.NewAuthorityRuntime(h.store, h.log)
	actor := provider.Operator{ID: "operator-one", Email: "operator@provider.example", Role: provider.OperatorAdmin, Ceiling: provider.OperatorAdmin, MFA: true}
	service := provider.NewService(provider.Config{
		License: testManagedOfferingLicenseManager(t), Delegations: provider.NewPGDelegationSource(h.store),
		TenantPermissions: provider.NewPGStore(h.store), Access: provider.NewPGAccessStore(h.store), Mutations: authority.Mutations,
		BillingTargets: []provider.BillingTarget{{ID: "ninja", RMM: true}}, RMMActions: h.orch,
	})
	change := func(tenant, event, key string) {
		t.Helper()
		when := time.Now().UTC()
		if key == "replace" {
			// A delayed grant from a slower clock still comes after revocation.
			when = when.Add(-time.Minute)
		}
		_, err := authority.Mutations.Append(ctx, key, event, tenant, provider.AuthorityEvent{
			Delegation:  &provider.DelegationMutation{OperatorID: actor.ID, CustomerID: tenant, Operation: provider.OpProvision, GrantedBy: "supervisor"},
			EffectiveAt: when,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{h.tenant, n.customerB} {
		n.inventory(t, tenant, time.Now().UTC().Truncate(10*time.Minute))
		setConsent(t, h, tenant, "enroll", "allow", "enable")
		change(tenant, provider.EventDelegationGranted, "delegate-"+tenant)
	}
	request := func(tenant, device, action, key string) {
		t.Helper()
		if id, err := service.RequestTenantRMMAction(provider.ContextWithMutationKey(ctx, key), actor, tenant, "ninja", device, action); err != nil || id == "" {
			t.Fatalf("request %s failed: %v", key, err)
		}
	}
	count := func(tenant string) int {
		t.Helper()
		var num int
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM agent_bootstrap_tokens WHERE tenant_id=$1`, tenant).Scan(&num); err != nil {
			t.Fatal(err)
		}
		return num
	}
	request(h.tenant, "1001", "upgrade", "upgrade-a")
	request(h.tenant, "1002", "remove", "remove-a")
	request(h.tenant, "1003", "install", "install-a")
	request(n.customerB, "2001", "install", "install-b")
	setConsent(t, h, h.tenant, "enroll", "refuse", "withdraw")
	drainConsent(t, h)
	runs := n.ninja.Runs()
	t.Logf("enroll withdrawn: scripts=%d bootstrap token rows A=%d B=%d", len(runs), count(h.tenant), count(n.customerB))
	if len(runs) != 1 || runs[0].DeviceID != 2001 || count(h.tenant) != 0 || count(n.customerB) != 1 {
		t.Errorf("only customer B may run a script or receive an enrollment token")
	}
	devices := n.devices(t, h.tenant)
	for _, device := range []string{"1001", "1002", "1003"} {
		if d := devices[device]; d.ActionStatus != store.RMMActionFailed || !strings.Contains(d.ActionReason, "enroll") {
			t.Errorf("device %s status=%s, want a terminal enrollment refusal", device, d.ActionStatus)
		}
	}
	setConsent(t, h, h.tenant, "enroll", "allow", "restore")
	drainConsent(t, h)
	if len(n.ninja.Runs()) != len(runs) {
		t.Fatal("restoring consent replayed refused work")
	}

	// Revoking and reauthorizing before the first drain must not revive a queued install.
	request(h.tenant, "1003", "install", "expired-consent")
	setConsent(t, h, h.tenant, "enroll", "refuse", "withdraw-again")
	setConsent(t, h, h.tenant, "enroll", "allow", "reapprove")
	oldCalls, _, _ := n.ninja.Counts()
	drainConsent(t, h)
	if calls, _, _ := n.ninja.Counts(); calls != oldCalls || count(h.tenant) != 0 || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionFailed {
		t.Error("restoring enrollment before dispatch must not revive a canceled request")
	}

	// The customer allows enrollment again but the original provider operator
	// loses this customer's grant while another install is queued.
	request(h.tenant, "1003", "install", "revoked-before-drain")
	change(h.tenant, provider.EventDelegationRevoked, "withdraw-delegation")
	if _, err := service.RequestTenantRMMAction(provider.ContextWithMutationKey(ctx, "denied"), actor, h.tenant, "ninja", "1002", "upgrade"); err == nil {
		t.Fatal("new request accepted after delegation withdrawal")
	}
	runs = n.ninja.Runs()
	before := count(h.tenant)
	requests, _, _ := n.ninja.Counts()
	drainConsent(t, h)
	device := n.devices(t, h.tenant)["1003"]
	t.Logf("delegation revoked: extra scripts=%d extra bootstrap tokens=%d delivery=%s", len(n.ninja.Runs())-len(runs), count(h.tenant)-before, device.ActionStatus)
	if len(n.ninja.Runs()) != len(runs) || count(h.tenant) != before || device.ActionStatus != store.RMMActionFailed || !strings.Contains(device.ActionReason, "operator") {
		t.Error("a withdrawn operator must not mint a token or run an agent install")
	}
	if calls, _, _ := n.ninja.Counts(); calls != requests {
		t.Fatal("operator refusal should precede even the vendor device lookup")
	}
	change(h.tenant, provider.EventDelegationGranted, "redelegate")
	request(h.tenant, "1003", "install", "old-grant")
	change(h.tenant, provider.EventDelegationRevoked, "revoke-again")
	change(h.tenant, provider.EventDelegationGranted, "replace")
	drainConsent(t, h)
	if calls, _, _ := n.ninja.Counts(); calls != requests || count(h.tenant) != before || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionFailed {
		t.Error("a new grant must not restore an old request")
	}
	request(h.tenant, "1003", "install", "new-after-restore")
	drainConsent(t, h)
	if len(n.ninja.Runs()) != len(runs)+1 || count(h.tenant) != before+1 || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionDone {
		t.Error("one new authorized install should complete after regrant")
	}

	// A custom role can lose rmm:write without any change to the grant.
	actor.Role = "remote-tech"
	now := time.Now().UTC()
	setRole := func(key string, permission provider.Permission) {
		t.Helper()
		admin := provider.Operator{ID: "supervisor", Email: "supervisor@example.test", Role: provider.OperatorAdmin, Ceiling: provider.OperatorAdmin, MFA: true}
		_, err := service.UpsertRole(provider.ContextWithMutationKey(ctx, key), admin, string(actor.Role), provider.RoleDefinition{Permissions: []provider.Permission{permission}})
		if err != nil {
			t.Fatal(err)
		}
	}
	setRole("technician-write", provider.PermRMMWrite)
	identity := provider.OperatorIdentity{ID: actor.ID, ExternalID: "directory-one", Email: actor.Email, UserName: actor.Email, Role: actor.Role, Active: true, Source: "scim:test", CreatedAt: now, UpdatedAt: now}
	if _, err := authority.Mutations.Append(ctx, "employee", provider.EventOperatorUpserted, store.ZeroUUID, provider.AuthorityEvent{Operator: &identity, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	request(h.tenant, "1003", "install", "role-shrinks")
	setRole("technician-read", provider.PermBreakGlassRequest)
	requests, _, _ = n.ninja.Counts()
	before = count(h.tenant)
	drainConsent(t, h)
	if calls, _, _ := n.ninja.Counts(); calls != requests || count(h.tenant) != before || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionFailed {
		t.Error("removing rmm:write must stop an accepted action")
	}
	setRole("technician-restored", provider.PermRMMWrite)
	request(h.tenant, "1003", "install", "interrupted-role")
	setRole("technician-restricted-again", provider.PermBreakGlassRequest)
	setRole("technician-allowed-again", provider.PermRMMWrite)
	drainConsent(t, h)
	if calls, _, _ := n.ninja.Counts(); calls != requests || count(h.tenant) != before || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionFailed {
		t.Error("restoring a role must not revive an older request")
	}
	request(h.tenant, "1003", "install", "role-restored")
	drainConsent(t, h)
	if count(h.tenant) != before+1 || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionDone {
		t.Error("a new action under the restored custom role should succeed")
	}
	requests, _, _ = n.ninja.Counts()
	before = count(h.tenant)
	if _, err := h.orch.QueueRMMAction(ctx, h.tenant, "ninja", "1003", "install", actor.Email, "legacy-no-actor"); err != nil {
		t.Fatal(err)
	}
	drainConsent(t, h)
	if calls, _, _ := n.ninja.Counts(); calls != requests || count(h.tenant) != before || n.devices(t, h.tenant)["1003"].ActionStatus != store.RMMActionFailed {
		t.Error("a display email alone must not authorize legacy queued work")
	}
}

// Connector tests queue low-level commands directly. Give their synthetic
// operator a real grant so those tests also exercise the delivery gate.
func connectorActor(ctx context.Context) context.Context {
	return events.ContextWithActor(ctx, events.Actor{Subject: "provider:connector-operator", Roles: []string{"provider:admin"}})
}

func grantConnectorOperator(t *testing.T, h *servedHarness, tenant string) {
	t.Helper()
	authority := provider.NewAuthorityRuntime(h.store, h.log)
	_, err := authority.Mutations.Append(t.Context(), "connector-"+tenant, provider.EventDelegationGranted, tenant, provider.AuthorityEvent{
		Delegation:  &provider.DelegationMutation{OperatorID: "connector-operator", CustomerID: tenant, Operation: provider.OpProvision, GrantedBy: "supervisor"},
		EffectiveAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
}
