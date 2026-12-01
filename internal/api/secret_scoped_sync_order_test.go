// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestScopedSyncReconcileVisitsEachTenantBeforeItsNextDefinition(t *testing.T) {
	groups := []scopedSyncTenantDefinitions{
		{tenantID: "tenant-a", definitions: []store.SecretScopedSync{{ID: "a1"}, {ID: "a2"}, {ID: "a3"}}},
		{tenantID: "tenant-b", definitions: []store.SecretScopedSync{{ID: "b1"}, {ID: "b2"}}},
	}
	var got []string
	visitScopedSyncDefinitions(groups, func(tenantID string, definition store.SecretScopedSync) {
		got = append(got, tenantID+"/"+definition.ID)
	})
	want := []string{"tenant-a/a1", "tenant-b/b1", "tenant-a/a2", "tenant-b/b2", "tenant-a/a3"}
	if !slices.Equal(got, want) {
		t.Fatalf("definition visit order = %v, want %v", got, want)
	}
}
