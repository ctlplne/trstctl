// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"testing"
	"time"
)

// N0120: the result wait backs off instead of polling the database every 10 ms
// for the whole wait.
func TestN0120ExternalIssuePollBacksOff(t *testing.T) {
	d, polls := externalIssueResultPollInterval, 0
	for total := time.Duration(0); total < externalIssueResultWaitTimeout; polls++ {
		total += d
		d = nextExternalIssuePoll(d)
	}
	if d != externalIssueResultPollMax {
		t.Fatalf("backoff stopped at %s", d)
	}
	if polls > 50 {
		t.Fatalf("%d polls in %s; a fixed 10 ms interval would make %d", polls, externalIssueResultWaitTimeout, externalIssueResultWaitTimeout/externalIssueResultPollInterval)
	}
}
