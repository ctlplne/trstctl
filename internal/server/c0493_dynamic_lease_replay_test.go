// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// TestC0493ExpiredLeaseIsNotDelivered: the first delivery and an idempotent
// replay share one rule, so a lease past its deadline is never opened.
func TestC0493ExpiredLeaseIsNotDelivered(t *testing.T) {
	now := time.Now()
	if err := dynamicLeaseDeliverable(store.DynamicSecretLease{ExpiresAt: now.Add(time.Minute)}, now); err != nil {
		t.Fatalf("a live lease was refused: %v", err)
	}
	for _, expiresAt := range []time.Time{now, now.Add(-time.Second)} {
		if err := dynamicLeaseDeliverable(store.DynamicSecretLease{ExpiresAt: expiresAt}, now); err == nil {
			t.Fatalf("a lease expiring at %s was deliverable at %s", expiresAt, now)
		}
	}
}
