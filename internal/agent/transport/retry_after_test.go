// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
)

// The retry-after the control plane sends is read from the header or the
// trailer, bounded, and carried on the error the agent's loop inspects.
func TestRetryAfterIsReadBoundedAndCarried(t *testing.T) {
	if got := retryAfterFrom(metadata.Pairs("retry-after", "7")); got != 7*time.Second {
		t.Fatalf("header retry-after = %s, want 7s", got)
	}
	if got := retryAfterFrom(metadata.MD{}, metadata.Pairs("retry-after", "3")); got != 3*time.Second {
		t.Fatalf("trailer retry-after = %s, want 3s", got)
	}
	if got := retryAfterFrom(metadata.Pairs("retry-after", "999999")); got != maxRetryAfter {
		t.Fatalf("an excessive retry-after = %s, want the %s bound", got, maxRetryAfter)
	}
	if got := retryAfterFrom(metadata.Pairs("retry-after", "soon")); got != 0 {
		t.Fatalf("a malformed retry-after = %s, want none", got)
	}
	throttled := &ThrottledError{Err: errors.New("rate limited"), Delay: 5 * time.Second}
	if RetryAfter(throttled) != 5*time.Second || RetryAfter(errors.New("other")) != 0 {
		t.Fatal("RetryAfter did not carry the delay")
	}
}
