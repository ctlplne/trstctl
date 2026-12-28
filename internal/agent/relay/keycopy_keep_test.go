// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	trstcrypto "trstctl.com/trstctl/internal/crypto"
)

// A step that waits for weeks, such as for a firewall that is away, opens its
// copy of the key at every attempt. The one-time key of such a run stays while
// it is in use; only one that nobody used for its lifetime is swept when another
// offer is made.
func TestAOneTimeKeyInUseOutlivesItsOfferLifetime(t *testing.T) {
	store := newSite(t, newRolloutCA(t), "fw-relay", "target-fw", nil).store
	start := time.Now()
	make := func(run string, at time.Time) {
		t.Helper()
		key, err := store.OneTimeKey("rollout-"+run, run, "target-fw", at)
		if err != nil {
			t.Fatal(err)
		}
		key.Destroy()
	}
	make("run-used", start)
	make("run-idle", start)
	later := start.Add(trstcrypto.KeyCopyOfferLifetime - 24*time.Hour)
	if err := store.KeepOneTimeKey("run-used", "target-fw", later); err != nil {
		t.Fatal(err)
	}
	make("run-new", start.Add(trstcrypto.KeyCopyOfferLifetime+5*24*time.Hour))
	if key, err := store.LoadOneTimeKey("run-used", "target-fw"); err != nil {
		t.Fatalf("the key of a run that still waits was swept: %v", err)
	} else {
		key.Destroy()
	}
	if _, err := store.LoadOneTimeKey("run-idle", "target-fw"); err != relay.ErrNoOneTimeKey {
		t.Fatalf("a key that nobody used stayed: %v", err)
	}
}
