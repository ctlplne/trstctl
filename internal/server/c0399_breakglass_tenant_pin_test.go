// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/breakglass"
)

// C0399: with breakglass.tenant_id configured, the reconciler refuses every other
// tenant before it verifies or records anything (v0/v1 bundles carry no tenant).
func TestC0399BreakglassReconcilerRefusesUnpinnedTenant(t *testing.T) {
	const pinned = "10000000-0000-4000-8000-000000000001"
	const other = "20000000-0000-4000-8000-000000000002"
	r := breakglassReconciler{tenantID: pinned}
	count, err := r.ReconcileBreakglass(t.Context(), other, []breakglass.Bundle{{Version: 1}})
	if count != 0 || !errors.Is(err, api.ErrBreakglassInvalidBundle) {
		t.Fatalf("other tenant: count=%d err=%v, want ErrBreakglassInvalidBundle", count, err)
	}
	// The pinned tenant passes the fence (and then fails on the empty verifier).
	_, err = r.ReconcileBreakglass(t.Context(), pinned, []breakglass.Bundle{{Version: 1}})
	if err == nil || err.Error() == "" {
		t.Fatal("pinned tenant must reach bundle verification")
	}
}

// A deployment that pins no tenant cannot say whose a legacy bundle is, so it
// reconciles none: only a version 2 bundle, bound to its tenant by the pinned
// offline kit, is accepted without breakglass.tenant_id.
func TestC0399UnpinnedReconcilerRefusesLegacyBundles(t *testing.T) {
	const tenant = "10000000-0000-4000-8000-000000000001"
	r := breakglassReconciler{}
	for _, version := range []int{0, 1} {
		count, err := r.ReconcileBreakglass(t.Context(), tenant, []breakglass.Bundle{{Version: version}})
		if count != 0 || !errors.Is(err, api.ErrBreakglassInvalidBundle) || !strings.Contains(err.Error(), "breakglass.tenant_id") {
			t.Fatalf("version %d without a pinned tenant: count=%d err=%v", version, count, err)
		}
	}
}
