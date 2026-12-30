// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

func TestProviderCustomRoleChangesSurviveAuthorityReplay(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	access := NewPGAccessStore(st)
	service := NewService(Config{License: providerLicense(t, 10), Access: access, Mutations: sink})
	admin := Operator{ID: "supervisor", Email: "supervisor@example.test", Role: OperatorAdmin, Ceiling: OperatorAdmin, MFA: true}
	const name = "remote-tech"
	assertRole := func(want Permission) {
		t.Helper()
		roles, err := access.ListRoles(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(roles) != 0 {
				t.Fatal("deleted Provider role reappeared")
			}
			return
		}
		if len(roles) != 1 || roles[0].Name != name || len(roles[0].Permissions) != 1 || roles[0].Permissions[0] != want {
			t.Fatalf("Provider role write succeeded but the catalog has %d roles, want %s with %s", len(roles), name, want)
		}
	}
	replay := func() {
		t.Helper()
		if err := NewAuthorityRuntime(st, log).Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, perm := range []Permission{PermRMMWrite, PermBreakGlassRequest} {
		_, err := service.UpsertRole(ContextWithMutationKey(ctx, "role-"+string(perm)), admin, name, RoleDefinition{Permissions: []Permission{perm}})
		if err != nil {
			t.Fatal(err)
		}
		assertRole(perm)
		replay()
		assertRole(perm)
	}
	if err := service.DeleteRole(ContextWithMutationKey(ctx, "role-delete"), admin, name); err != nil {
		t.Fatal(err)
	}
	assertRole("")
	replay()
	assertRole("")
}

func TestProviderRoleProjectionRequiresProviderPartition(t *testing.T) {
	for _, kind := range []string{EventRoleUpserted, EventRoleDeleted} {
		event := events.Event{Type: kind, TenantID: CustomerID("ordinary-customer")}
		if err := validateAuthorityEvent(event, AuthorityEvent{Role: &ProviderRole{Name: "remote-tech"}}); err == nil {
			t.Errorf("accepted a customer event for global role change %s", kind)
		}
	}
}

func TestProviderRoleUpgradeRestoresSkippedHistory(t *testing.T) {
	ctx := t.Context()
	st, source := isolatedProviderSource(t)
	log, _ := source.Open(t)
	runtime := NewAuthorityRuntime(st, log)
	access := NewPGAccessStore(st)
	// The old projector treated role-only changes as audit-only events.
	// Persist the complete events without creating either rows or receipts.
	capture := context.WithValue(ctx, authorityBootstrapCaptureContext{}, true)
	now := time.Now().UTC()
	retained := []string{}
	appendRole := func(key, kind, name string, perm Permission) {
		t.Helper()
		role := ProviderRole{Name: name, Permissions: []Permission{perm}, CreatedBy: "supervisor", CreatedAt: now, UpdatedAt: now}
		e, err := runtime.Mutations.Append(capture, key, kind, providerAuthorityTenant, AuthorityEvent{
			Role: &role, EffectiveAt: now, Audit: AuditEvent{OperatorID: "supervisor", Subject: name, At: now},
		})
		if err != nil {
			t.Fatal(err)
		}
		retained = append(retained, e.ID)
	}
	for _, name := range []string{"retained", "reduced", "deleted"} {
		appendRole("create-"+name, EventRoleUpserted, name, PermRMMWrite)
	}
	appendRole("reduce", EventRoleUpserted, "reduced", PermBreakGlassRequest)
	appendRole("delete", EventRoleDeleted, "deleted", PermRMMWrite)
	receipts := func(want int) {
		t.Helper()
		var count int
		if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM provider_authority_projection_receipts
            WHERE tenant_id=$1 AND event_id=ANY($2::text[])`, providerAuthorityTenant, retained).Scan(&count); err != nil || count != want {
			t.Fatalf("found %d role receipts, want %d: %v", count, want, err)
		}
	}
	if roles, err := access.ListRoles(ctx); err != nil || len(roles) != 0 {
		t.Fatal("upgrade fixture already projected roles", err)
	}
	receipts(0)
	head, err := log.LastSequence(ctx)
	if err != nil || head == 0 {
		t.Fatal("missing retained role history", err)
	}
	for boot := 1; boot <= 2; boot++ {
		if err := NewAuthorityRuntime(st, log).Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		roles, err := access.ListRoles(ctx)
		if err != nil || len(roles) != 2 {
			t.Fatalf("boot %d restored %d roles, want two: %v", boot, len(roles), err)
		}
		want := map[string]Permission{"retained": PermRMMWrite, "reduced": PermBreakGlassRequest}
		for _, role := range roles {
			if len(role.Permissions) != 1 || role.Permissions[0] != want[role.Name] {
				t.Fatalf("boot %d restored the wrong role or permission for %q", boot, role.Name)
			}
			delete(want, role.Name)
		}
		if len(want) != 0 {
			t.Fatal("missing retained role after replay")
		}
		receipts(len(retained))
		if current, err := log.LastSequence(ctx); err != nil || current != head {
			t.Fatalf("boot %d changed retained history", boot)
		}
	}
}
