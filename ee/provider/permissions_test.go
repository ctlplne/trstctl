// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	corestore "trstctl.com/trstctl/internal/store"
)

type fakePermissions struct {
	claimed  bool
	explicit map[string]string
	err      error
	calls    int
}

func (f *fakePermissions) TenantProviderPermissions(_ context.Context, _ string) (map[string]string, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return corestore.ResolveProviderPermissions(f.claimed, f.explicit), nil
}

func permissionService(t *testing.T, reader TenantPermissionReader, audit *captureAudit) *Service {
	t.Helper()
	return NewService(Config{
		License: providerLicense(t, 10), Audit: audit, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", "tenant-alpha"), TenantPermissions: reader,
	})
}

func TestCustomerPermissionsPerClassAndDefaults(t *testing.T) {
	t.Parallel()
	actor := Operator{ID: "op-1", Email: "op@provider.example", MFA: true, Role: OperatorAdmin}
	classes := []struct {
		class   PermissionClass
		op      Operation
		claimed string // default once the tenant has a member
	}{
		{ClassRead, OpRead, "allow"},
		{ClassConfigure, OpProvision, "allow"},
		{ClassBrand, OpProvision, "allow"},
		{ClassSuspend, OpSuspend, "allow"},
		{ClassExport, OpProvision, "refuse"},
		{ClassEnroll, OpProvision, "refuse"},
		{ClassOffboard, OpOffboard, "refuse"},
	}
	for _, tc := range classes {
		for _, scenario := range []struct {
			name     string
			claimed  bool
			explicit map[string]string
			refused  bool
		}{
			{"unclaimed allows everything", false, nil, false},
			{"claimed takes the class default", true, nil, tc.claimed == "refuse"},
			{"claimed explicit allow wins", true, map[string]string{string(tc.class): "allow"}, false},
			{"claimed explicit refuse wins", true, map[string]string{string(tc.class): "refuse"}, true},
		} {
			t.Run(string(tc.class)+"/"+scenario.name, func(t *testing.T) {
				audit := &captureAudit{}
				s := permissionService(t, &fakePermissions{claimed: scenario.claimed, explicit: scenario.explicit}, audit)
				err := s.authorize(context.Background(), actor, "tenant-alpha", tc.op, tc.class)
				if !scenario.refused {
					if err != nil {
						t.Fatalf("authorize = %v, want allowed", err)
					}
					return
				}
				if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), string(tc.class)) ||
					!strings.Contains(err.Error(), "provider permissions refuse") {
					t.Fatalf("authorize = %v, want ErrForbidden naming class %q", err, tc.class)
				}
				if !audit.Contains(AuditProviderActionRefused) {
					t.Fatalf("a refusal left no %s record", AuditProviderActionRefused)
				}
			})
		}
	}
}

func TestCustomerPermissionsFailClosedAndNoReader(t *testing.T) {
	t.Parallel()
	actor := Operator{ID: "op-1", Email: "op@provider.example", MFA: true, Role: OperatorAdmin}
	s := permissionService(t, &fakePermissions{err: errors.New("db down")}, &captureAudit{})
	if err := s.authorize(context.Background(), actor, "tenant-alpha", OpRead, ClassRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a reader error = %v, want fail closed", err)
	}
	// An action the customer's permissions do not govern never consults them.
	reader := &fakePermissions{err: errors.New("db down")}
	s = permissionService(t, reader, &captureAudit{})
	if err := s.authorize(context.Background(), actor, "tenant-alpha", OpProvision, ClassNone); err != nil || reader.calls != 0 {
		t.Fatalf("ClassNone = %v with %d reads, want allowed with none", err, reader.calls)
	}
	// With no reader configured, behavior is the delegation check alone.
	s = permissionService(t, nil, &captureAudit{})
	if err := s.authorize(context.Background(), actor, "tenant-alpha", OpOffboard, ClassOffboard); err != nil {
		t.Fatalf("no reader: %v", err)
	}
	// The delegation check still comes first.
	if err := s.authorize(context.Background(), actor, "tenant-beta", OpRead, ClassRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("undelegated customer = %v", err)
	}
}

func TestCustomerPermissionsRefuseSuspendAndOffboardOnTheWire(t *testing.T) {
	t.Parallel()
	store := NewMemStore()
	now := fixedClock()()
	if _, err := store.CreateTenant(context.Background(), Tenant{ID: "tenant-alpha", Slug: "alpha", Name: "alpha",
		Status: TenantActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	audit := &captureAudit{}
	h := NewHandler(Config{
		License: providerLicense(t, 10), Store: store, Audit: audit, Clock: fixedClock(),
		Authenticator: stubAuth{accept: "Bearer real-credential"}, Delegations: fullyDelegated("op-1", "tenant-alpha"),
		TenantPermissions: &fakePermissions{claimed: true},
	})
	for _, action := range []string{"offboard"} {
		rec := providerRequest(t, h, http.MethodPost, "/provider/v1/tenants/tenant-alpha/"+action, "")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "offboard") {
			t.Fatalf("%s on a claimed tenant = %d %s, want 403 naming the class", action, rec.Code, rec.Body.String())
		}
	}
	tenant, _ := store.Tenant(context.Background(), "tenant-alpha")
	if tenant.Status != TenantActive {
		t.Fatalf("status = %s after a refused offboard", tenant.Status)
	}
	// Suspend is allowed by default on a claimed tenant.
	if rec := providerRequest(t, h, http.MethodPost, "/provider/v1/tenants/tenant-alpha/suspend", ""); rec.Code == http.StatusForbidden {
		t.Fatalf("suspend refused on a claimed tenant by default: %s", rec.Body.String())
	}
}

func TestProviderReadRecordIsRateLimitedAndBounded(t *testing.T) {
	t.Parallel()
	var l readEventLimiter
	now := time.Now()
	if !l.allow("a", now) || l.allow("a", now.Add(time.Minute)) || !l.allow("a", now.Add(6*time.Minute)) {
		t.Fatal("limiter did not admit once per five minutes")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4*providerReadLimiterMax; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); l.allow(string(rune('A'+i%50))+strings.Repeat("x", i), now) }(i)
	}
	wg.Wait()
	if len(l.seen) > providerReadLimiterMax {
		t.Fatalf("limiter holds %d entries, want at most %d", len(l.seen), providerReadLimiterMax)
	}
}
