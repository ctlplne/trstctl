// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

// The answer that comes back with the service fence serves the operation's next checks
// for a moment. A refusal is never served from memory, and a long operation asks again.
func TestAFenceAnswersTheServiceCheckForAMoment(t *testing.T) {
	s, tracer := tracedStore(t)
	seedTwoTenants(t, s)
	ctx, release, err := s.BeginTenantService(t.Context(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	tracer.take()
	if err := s.RequireLiveTenantService(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if sent := tracer.take(); len(sent) != 0 {
		t.Errorf("the first check under a fresh fence sent %q", sent)
	}
	if err := s.RequireLiveTenantService(ctx, tenantB); err != nil {
		t.Fatal(err)
	}
	if sent := tracer.take(); len(sent) != 1 {
		t.Errorf("another tenant's check sent %q; want its own read", sent)
	}
	// Something that waits for this fence, such as an erasure, marks the tenant first.
	if _, err := s.SystemPool().Exec(t.Context(), `INSERT INTO idempotency_keys (tenant_id, key, status, request_binding)
		VALUES ($1, $2, 'bound', 'x')`, tenantA, store.TenantOffboardReceiverKeyPrefix+"fence"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for err = nil; err == nil && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		err = s.RequireLiveTenantService(ctx, tenantA)
	}
	if !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("a long operation never saw the pending erasure: %v", err)
	}
	fresh, releaseFresh, err := s.BeginTenantService(t.Context(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseFresh()
	if err := s.RequireLiveTenantService(fresh, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("a new operation on a tenant being erased: %v", err)
	}
}
