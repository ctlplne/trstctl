// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0356RotationCommandsHideRestrictedEnvironments proves a non-member sees
// no rotation command for a secret in a restricted environment.
func TestC0356RotationCommandsHideRestrictedEnvironments(t *testing.T) {
	f := newScopeFixture(t)
	rows := []store.SecretStaticRotationCommand{{ID: "1", Key: restrictedPrefix + "db"}, {ID: "2", Key: "shop/dev/db"}, {ID: "3", Key: "loose"}}
	got, err := f.a.readableStaticRotationCommands(f.reader(), f.tenant, rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "2" || got[1].ID != "3" {
		t.Fatalf("visible rows = %+v, want ids 2 and 3", got)
	}
}
