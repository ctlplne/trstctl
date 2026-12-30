// SPDX-License-Identifier: LicenseRef-trstctl-EE

package gcpkms

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestGuardedAllocationFindsOriginalGCPKeyAfterLostResponse(t *testing.T) {
	for _, source := range []string{"", "old-version"} {
		t.Run("source-"+source, func(t *testing.T) {
			backend := newLifecycleDoer(t, "fixture")
			client, err := NewSecure("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("fixture")}, WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(backend))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Destroy()
			sent := false
			uncertain := errors.New("previous create was dispatched")
			checkpoint := func() error {
				if sent {
					return uncertain
				}
				sent = true
				return nil
			}
			ref := crypto.KeyRef{ID: source, Algorithm: crypto.RSA2048}
			allocate := func(tenant string) (crypto.KeyRef, error) {
				_, got, err := client.AllocateManagedKey(t.Context(), "guarded-operation", tenant, ref, checkpoint)
				return got, err
			}
			backend.loseCreateResponse = true
			if _, err := allocate("tenant-a"); err == nil || !sent || backend.createEffects != 1 {
				t.Fatal("lost create did not produce an ambiguous result")
			}
			id := backend.lastCreatedID()
			// A stale negative read is not permission for another create.
			held := backend.keys[id]
			delete(backend.keys, id)
			_, err = allocate("tenant-a")
			backend.keys[id] = held
			if !errors.Is(err, uncertain) || backend.createEffects != 1 {
				t.Fatal("replayed a create on a stale read")
			}
			if _, err = allocate("tenant-b"); err == nil {
				t.Fatal("key with the wrong tenant label was adopted")
			}
			got, err := allocate("tenant-a")
			if err != nil || got.ID != id || backend.createEffects != 1 || backend.destroyEffects != 0 {
				t.Fatalf("recovered %q, expected %q: %v", got.ID, id, err)
			}
		})
	}
}
