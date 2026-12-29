// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// The leader asks every few seconds whether a deployment key rotation needs a step. A
// step keeps every other use of a key waiting; the question must not.
func TestADeploymentRotationWithNothingToDoStopsNoKeyUse(t *testing.T) {
	st := v2nd4CutoverStore(t)
	log, _, _ := v2nd4HistoryLog(t, st)
	local, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.Destroy)
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := tenantseal.NewDeploymentKeyring(local, st, registry)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := tenantseal.NewDeploymentRotation(st, log, keyring, registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(context.Context) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if done, err := rotation.Step(ctx); err != nil || !done {
			t.Errorf("while a key is in use the step returned done=%t err=%v", done, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
