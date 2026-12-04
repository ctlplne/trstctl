// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"
)

// M0021: an ephemeral key minted with a short-lived bearer never outlives it.
func TestM0021EphemeralKeyIsCappedAtCallerExpiry(t *testing.T) {
	now := time.Now().UTC()
	hour, tenMin := now.Add(time.Hour), now.Add(10*time.Minute)
	if got := capToCallerExpiry(hour, tenMin); !got.Equal(tenMin) {
		t.Fatalf("expiry = %v, want the caller's %v", got, tenMin)
	}
	if got := capToCallerExpiry(tenMin, hour); !got.Equal(tenMin) {
		t.Fatalf("a shorter key was lengthened to %v", got)
	}
	if got := capToCallerExpiry(hour, time.Time{}); !got.Equal(hour) {
		t.Fatalf("a non-expiring caller changed the expiry to %v", got)
	}
}
