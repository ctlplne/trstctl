// SPDX-License-Identifier: BUSL-1.1

package tenantseal

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// stubKeyWrapper only has to be non-nil: the refusal happens first.
type stubKeyWrapper struct{ seal.KeyWrapper }

// C0302: a wrapper bound to tenants is refused for every other tenant, with
// the error an unconfigured wrapper gets; an unlisted wrapper stays open.
func TestWrapperTenantsRefuseOtherTenantsC0302(t *testing.T) {
	reg, err := NewLocalWrapperRegistry([]LocalWrapper{{ID: "cust-b", Path: "/x/b"}, {ID: "shared", Path: "/x/s"}})
	if err != nil {
		t.Fatal(err)
	}
	const tenantA, tenantB = "tenant-a", "tenant-b"
	bRef := WrapperRef{Kind: WrapperKindLocalFile, ID: "cust-b"}
	l := &Lifecycle{store: nil, manager: reg}
	l.SetWrapperTenants(WrapperTenants{bRef: {tenantB}})

	if !l.wrapperTenants.Permits(tenantB, bRef) || !l.wrapperTenants.Permits(tenantA, WrapperRef{Kind: WrapperKindLocalFile, ID: "shared"}) {
		t.Fatal("an allowed tenant or an unrestricted wrapper was refused")
	}
	if l.wrapperTenants.Permits(tenantA, bRef) {
		t.Fatal("tenant A may use tenant B's wrapper")
	}
	// Both lifecycle operations refuse before touching any state.
	l = &Lifecycle{store: &store.Store{}, log: &events.Log{}, projector: &projections.Projector{}, deployment: nil, manager: reg}
	l.SetWrapperTenants(WrapperTenants{bRef: {tenantB}})
	if err := l.validateRotationPreconditions(tenantA, bRef); !errors.Is(err, ErrWrapperNotConfigured) {
		t.Fatalf("rotation to another tenant's wrapper = %v", err)
	}
	l.deployment = stubKeyWrapper{}
	if err := l.validateMigrationPreconditions(tenantA, bRef); !errors.Is(err, ErrWrapperNotConfigured) {
		t.Fatalf("migration to another tenant's wrapper = %v", err)
	}
}
