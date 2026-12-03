// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"testing"
	"time"
)

// N0176: the cutoff covers the session's AWS-side issue time even when the
// control plane's clock is behind AWS's.
func TestN0176CutoffCoversSessionIssueTimeDespiteClockSkew(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	issue := now.Add(90 * time.Second) // AWS clock ahead of the control plane
	ref := awsSTSRef{Expiration: issue.Add(time.Hour), DurationSeconds: 3600}
	if got := awsSTSCutoffFor(ref, now); !got.After(issue) {
		t.Fatalf("cutoff %s does not cover session issued at %s", got, issue)
	}
	if got := awsSTSCutoffFor(awsSTSRef{Expiration: now.Add(time.Hour)}, now); !got.After(now) {
		t.Fatalf("cutoff %s has no skew margin over %s", got, now)
	}
}
