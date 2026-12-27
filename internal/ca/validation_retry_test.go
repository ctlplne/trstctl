// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"testing"
	"time"
)

// Each refused domain validation makes the next attempt wait longer, so that
// no more than three fall into an hour.
func TestValidationRetryDelayGrows(t *testing.T) {
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 320 * time.Minute, 6 * time.Hour, 6 * time.Hour}
	for i, delay := range want {
		if got := validationRetryDelay(i + 1); got != delay {
			t.Errorf("after attempt %d: %s, want %s", i+1, got, delay)
		}
	}
}
