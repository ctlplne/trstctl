// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"errors"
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

// N0120: a tenant's open result polls are capped, and the slot is returned.
func TestN0120WaitSlotsAreBoundedPerTenant(t *testing.T) {
	s := &IssuanceService{}
	var releases []func()
	for i := 0; i < maxExternalIssueWaitersPerTenant; i++ {
		release, ok := s.acquireExternalIssueWait("tenant-a")
		if !ok {
			t.Fatalf("slot %d refused below the cap", i)
		}
		releases = append(releases, release)
	}
	if _, ok := s.acquireExternalIssueWait("tenant-a"); ok {
		t.Fatal("slot granted over the cap")
	}
	if release, ok := s.acquireExternalIssueWait("tenant-b"); !ok {
		t.Fatal("another tenant was refused")
	} else {
		release()
	}
	releases[0]()
	if _, ok := s.acquireExternalIssueWait("tenant-a"); !ok {
		t.Fatal("released slot was not reusable")
	}
	if _, err := (&IssuanceService{waiting: map[string]int{"t": maxExternalIssueWaitersPerTenant}}).waitForExternalIssue(t.Context(), "t", "k", "", 1, 0); !errors.Is(err, ErrExternalIssuePending) {
		t.Fatalf("full wait = %v, want ErrExternalIssuePending", err)
	}
}
