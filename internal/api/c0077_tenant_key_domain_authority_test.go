// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// C0077: migrating or rotating a tenant key domain holds a deployment-wide
// lock while the shared event history is copied. keys:write in any tenant used
// to be enough to start one, as often as the caller liked.
func TestC0077TenantKeyDomainRewriteNeedsOperatorGrantAndSpacing(t *testing.T) {
	rotatedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	domain := store.TenantKeyDomain{
		TenantID: connectorTenantA, Generation: 2, ProtectionMode: store.TenantKeyProtectionTenantDomain,
		State: store.TenantKeyDomainStateUnsealed, WrapperKind: tenantseal.WrapperKindLocalFile, WrapperID: "tenant-a-wrapper",
		OperationKind: store.TenantKeyOperationRotate, OperationStatus: store.TenantKeyOperationCompleted, RotatedAt: &rotatedAt,
	}
	tenants := 2
	now := rotatedAt.Add(10 * time.Minute)
	build := func(service *fakeTenantKeyDomainLifecycle, policy api.TenantKeyDomainPolicy) http.Handler {
		policy.TenantCountUpToTwo = func(context.Context) (int, error) { return tenants, nil }
		policy.Now = func() time.Time { return now }
		return api.New(nil, orchestrator.NewMemoryIdempotency(), nil, api.WithInsecureHeaderResolver(),
			api.WithTenantKeyDomainLifecycle(service), api.WithTenantKeyDomainPolicy(policy))
	}
	call := func(h http.Handler, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, tenantDomainRequest(http.MethodPost, "/api/v1/platform/tenant-key-domain/"+path, body,
			fmt.Sprintf("c0077-%d", time.Now().UnixNano())))
		return rec
	}
	migrateBody := []byte(`{"wrapper_kind":"local_file","wrapper_id":"tenant-a-wrapper"}`)

	// A shared deployment with no operator grant: neither operation starts.
	service := &fakeTenantKeyDomainLifecycle{domain: domain}
	shared := build(service, api.TenantKeyDomainPolicy{})
	for _, tc := range []struct {
		path string
		body []byte
	}{{"rotate", nil}, {"migrate", migrateBody}} {
		rec := call(shared, tc.path, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tenant_key_domain_tenants") {
			t.Fatalf("%s without an operator grant = %d %s, want 403 naming the setting", tc.path, rec.Code, rec.Body.String())
		}
	}
	if service.rotateCalls != 0 || service.migrateCalls != 0 {
		t.Fatalf("a refused tenant reached the lifecycle: rotate=%d migrate=%d", service.rotateCalls, service.migrateCalls)
	}

	// Another tenant's grant, or the operator tenant being someone else, is no grant.
	other := build(service, api.TenantKeyDomainPolicy{OperatorTenantID: connectorTenantB, Tenants: []string{connectorTenantB}})
	if rec := call(other, "rotate", nil); rec.Code != http.StatusForbidden || service.rotateCalls != 0 {
		t.Fatalf("rotate under another tenant's grant = %d calls=%d", rec.Code, service.rotateCalls)
	}

	// The deployment's one tenant needs no grant.
	tenants = 1
	now = rotatedAt.Add(2 * time.Hour)
	if rec := call(shared, "rotate", nil); rec.Code != http.StatusOK || service.rotateCalls != 1 {
		t.Fatalf("single-tenant rotate = %d calls=%d body=%s", rec.Code, service.rotateCalls, rec.Body.String())
	}
	tenants = 2

	// A named tenant and the operator tenant may, but not more often than the interval.
	for name, policy := range map[string]api.TenantKeyDomainPolicy{
		"named tenant":    {Tenants: []string{connectorTenantA}, MinRotationInterval: time.Hour},
		"operator tenant": {OperatorTenantID: connectorTenantA, MinRotationInterval: time.Hour},
	} {
		service := &fakeTenantKeyDomainLifecycle{domain: domain}
		granted := build(service, policy)
		now = rotatedAt.Add(10 * time.Minute)
		rec := call(granted, "rotate", nil)
		if rec.Code != http.StatusTooManyRequests || service.rotateCalls != 0 ||
			!strings.Contains(rec.Body.String(), rotatedAt.Add(time.Hour).Format(time.RFC3339)) {
			t.Fatalf("%s: rotate 10m after the last one = %d calls=%d body=%s", name, rec.Code, service.rotateCalls, rec.Body.String())
		}
		now = rotatedAt.Add(61 * time.Minute)
		if rec := call(granted, "rotate", nil); rec.Code != http.StatusOK || service.rotateCalls != 1 {
			t.Fatalf("%s: rotate after the interval = %d calls=%d body=%s", name, rec.Code, service.rotateCalls, rec.Body.String())
		}
		// An interrupted rotation is resumed whatever the interval says.
		service.domain.OperationStatus = "running"
		now = rotatedAt.Add(time.Minute)
		if rec := call(granted, "rotate", nil); rec.Code != http.StatusOK || service.rotateCalls != 2 {
			t.Fatalf("%s: resuming an unfinished rotation = %d calls=%d", name, rec.Code, service.rotateCalls)
		}
	}

	// A tenant with no key domain is answered from its own record: the
	// lifecycle, which takes the deployment-wide lock, is not called.
	absent := &fakeTenantKeyDomainLifecycle{statusErr: store.ErrTenantKeyDomainNotFound}
	if rec := call(build(absent, api.TenantKeyDomainPolicy{Tenants: []string{"*"}}), "rotate", nil); rec.Code != http.StatusConflict || absent.rotateCalls != 0 {
		t.Fatalf("rotate with no key domain = %d lifecycle calls=%d, want 409 and none", rec.Code, absent.rotateCalls)
	}
}
