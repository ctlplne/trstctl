// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0384SyncJobFollowsSecretEnvironmentScope proves a non-member can neither
// read nor reconcile the sync job of a secret in a restricted environment.
func TestC0384SyncJobFollowsSecretEnvironmentScope(t *testing.T) {
	f := newScopeFixture(t)
	for _, write := range []bool{false, true} {
		if err := f.a.requireSecretSyncJobScope(f.reader(), f.tenant, restrictedPrefix+"db", write); !errors.Is(err, store.ErrSecretNotFound) {
			t.Fatalf("write=%v restricted err = %v, want not found", write, err)
		}
		if err := f.a.requireSecretSyncJobScope(f.reader(), f.tenant, "shop/dev/db", write); err != nil {
			t.Fatalf("write=%v open environment refused: %v", write, err)
		}
	}
}
