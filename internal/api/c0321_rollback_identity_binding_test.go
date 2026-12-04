// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0321RollbackRefusesIdentityNotBoundToTarget proves a re-bind rollback
// cannot take its predecessor from an identity that was never bound to the
// target.
func TestC0321RollbackRefusesIdentityNotBoundToTarget(t *testing.T) {
	target := store.DeploymentTarget{ID: "11111111-1111-4111-8111-111111111111", Type: "aws-acm"}
	other := store.Identity{Attributes: []byte(`{"deployment_target_id":"22222222-2222-4222-8222-222222222222"}`)}
	unbound := store.Identity{}
	bound := store.Identity{Attributes: []byte(`{"deployment_target_id":"11111111-1111-4111-8111-111111111111"}`)}
	for name, id := range map[string]store.Identity{"other": other, "unbound": unbound} {
		err := requireIdentityBoundForRollback(id, target)
		ae, ok := err.(*apiError)
		if !ok || ae.status != http.StatusConflict {
			t.Errorf("%s identity: err = %v, want 409", name, err)
		}
	}
	if err := requireIdentityBoundForRollback(bound, target); err != nil {
		t.Errorf("bound identity refused: %v", err)
	}
}
