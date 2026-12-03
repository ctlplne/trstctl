// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/servicedependents"
)

// TestC0063QueuedRotationPlanIDMustBeRandom proves a caller cannot name a
// deterministic (name-based) id as the id of the event its queued rotation
// appends, which would pre-occupy another tenant's deterministic event id. The
// id of a sealed review the tenant opened is accepted too; the served sealed
// manifest tests cover that path.
func TestC0063QueuedRotationPlanIDMustBeRandom(t *testing.T) {
	a, tenant := &API{}, googleuuid.NewString()
	check := func(id string) error {
		return a.requireMintedRotationPlanID(t.Context(), tenant, servicedependents.RotationPlan{ID: id})
	}
	if err := check(googleuuid.NewString()); err != nil {
		t.Fatalf("a minted id was refused: %v", err)
	}
	named := googleuuid.NewSHA1(googleuuid.NameSpaceOID, []byte("tenant\x00discovery-run")).String()
	for _, id := range []string{named, "", "not-a-uuid", googleuuid.Nil.String()} {
		if err := check(id); err == nil {
			t.Errorf("plan id %q accepted", id)
		}
	}
}
