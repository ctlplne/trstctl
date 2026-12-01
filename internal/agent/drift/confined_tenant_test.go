// SPDX-License-Identifier: BUSL-1.1

package drift_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/agent/drift"
)

func TestTenantDriftRootsRequireDedicatedDirectory(t *testing.T) {
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	parent := t.TempDir()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := os.Mkdir(filepath.Join(parent, tenant), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := drift.TenantRoots([]string{parent}, tenantA)
	expected, resolveErr := filepath.EvalSymlinks(filepath.Join(parent, tenantA))
	if err != nil || resolveErr != nil || len(roots) != 1 || roots[0] != expected {
		t.Fatalf("tenant roots=%v err=%v", roots, err)
	}
	if _, err := drift.TenantRoots([]string{parent}, "urn:uuid:"+tenantA); !errors.Is(err, drift.ErrPathNotApproved) {
		t.Fatalf("noncanonical tenant root admission=%v", err)
	}
	missing := "33333333-3333-3333-3333-333333333333"
	if _, err := drift.TenantRoots([]string{parent}, missing); !errors.Is(err, drift.ErrPathNotApproved) {
		t.Fatalf("missing tenant root admission=%v", err)
	}
	if err := os.Symlink(filepath.Join(parent, tenantB), filepath.Join(parent, missing)); err != nil {
		t.Fatal(err)
	}
	if _, err := drift.TenantRoots([]string{parent}, missing); !errors.Is(err, drift.ErrPathNotApproved) {
		t.Fatalf("linked tenant root admission=%v", err)
	}
}
