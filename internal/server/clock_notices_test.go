// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A renewal that keeps failing is reported again at half and at a quarter of the time that
// was left at its first failure, and when the certificate ends.
func TestFailingRenewalMarksFollowTheTimeLeftAtTheFirstFailure(t *testing.T) {
	since := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	renewal := store.FailingRenewal{Name: "web.example.test", Since: since, NotAfter: since.Add(40 * time.Hour)}
	for _, tc := range []struct {
		after time.Duration
		want  string
	}{
		{time.Hour, ""},
		{19 * time.Hour, ""},
		{20 * time.Hour, failingRenewalHalf},
		{29 * time.Hour, failingRenewalHalf},
		{30 * time.Hour, failingRenewalQuarter},
		{39 * time.Hour, failingRenewalQuarter},
		{40 * time.Hour, failingRenewalEnded},
		{90 * time.Hour, failingRenewalEnded},
	} {
		if got := failingRenewalMark(renewal, since.Add(tc.after)); got != tc.want {
			t.Errorf("%s after the first failure: mark %q, want %q", tc.after, got, tc.want)
		}
	}
	renewal.Since = time.Time{}
	if got := failingRenewalMark(renewal, since.Add(10*time.Hour)); got != "" {
		t.Errorf("without a first failure the mark is %q, want none before the end", got)
	}
	notice := failingRenewalNotice("t", renewal, failingRenewalQuarter, "key", "the service on the host refuses the configuration", store.Owner{}, since.Add(31*time.Hour), since.Add(30*time.Hour))
	for _, say := range []string{"web.example.test", "still fails", "Why: the service on the host refuses the configuration", "Retry renewal", "The next try is at"} {
		if !strings.Contains(notice.Detail, say) {
			t.Errorf("the reminder %q does not say %q", notice.Detail, say)
		}
	}
	if failingRenewalNoticeKey(renewal, failingRenewalHalf) == failingRenewalNoticeKey(renewal, failingRenewalQuarter) {
		t.Error("two marks share one notice")
	}
}

// An agent is reported when it has been quiet for longer than its sites can wait, and never
// for less than an hour.
func TestOfflineAgentIsReportedAfterTheShortestLeadOfItsSites(t *testing.T) {
	short := store.OfflineAgent{ShortestLead: 10 * time.Minute}
	long := store.OfflineAgent{ShortestLead: 30 * 24 * time.Hour}
	if got := offlineAgentWait(short); got != time.Hour {
		t.Errorf("an agent with 30-minute sites waits %s, want the hour minimum", got)
	}
	if got := offlineAgentWait(long); got != 30*24*time.Hour {
		t.Errorf("an agent with 90-day sites waits %s, want the lead of 30 days", got)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	agent := store.OfflineAgent{AgentID: "a1", Name: "edge-1", LastSeen: now.Add(-3 * time.Hour), Sites: 4,
		FirstSite: "s01.example.test", FirstEnds: now.Add(2 * time.Hour)}
	notice := offlineAgentNotice("t", agent, offlineAgentNoticeKey(agent), now)
	for _, say := range []string{"edge-1", "4 sites", "s01.example.test", "Enroll again", "Start the agent"} {
		if !strings.Contains(notice.Detail, say) {
			t.Errorf("the notice %q does not say %q", notice.Detail, say)
		}
	}
	agent.FirstEnds = now.Add(-time.Minute)
	if got := offlineAgentNotice("t", agent, "k", now); !strings.Contains(got.Detail, "has ended") {
		t.Errorf("a site that ended is not said to have ended: %q", got.Detail)
	}
	returned := agent
	returned.LastSeen = now
	if offlineAgentNoticeKey(returned) == offlineAgentNoticeKey(agent) {
		t.Error("a second time offline shares the notice of the first")
	}
}

// One broken site, whose host refuses every certificate after it was signed, costs a number
// of signatures that a clock can count. With an outside CA no week holds more than four.
func TestOneBrokenSiteCostsFewSignaturesInThirtyDays(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	notBefore, notAfter := start.Add(-30*24*time.Hour), start.Add(90*24*time.Hour)
	served := store.Certificate{NotBefore: &notBefore, NotAfter: &notAfter}
	run := func(external, signs bool) []time.Time {
		var signed []time.Time
		var last time.Time
		failures, since := 0, 0
		at := start
		for at.Before(start.Add(30 * 24 * time.Hour)) {
			if signs {
				signed = append(signed, at)
				since++
			}
			failures++
			last = at
			in := retryInput{Failures: failures, LastFailure: last, External: external, Served: served, SignedSinceDeployed: since}
			// A step of a minute is the scheduler's own sweep.
			for next := at.Add(time.Minute); ; next = next.Add(time.Minute) {
				in.Now = next
				in.Signed = nil
				for _, s := range signed {
					if s.After(next.Add(-signatureWindow)) || since > 0 {
						in.Signed = append(in.Signed, s)
					}
				}
				if !next.Before(renewalRetryAt(in)) {
					at = next
					break
				}
			}
		}
		return signed
	}
	private, outside := run(false, true), run(true, true)
	t.Logf("signatures in 30 days: private CA %d, outside CA %d, signed by failures before a signature: %d", len(private), len(outside), len(run(false, false)))
	if len(private) > 3+30 {
		t.Errorf("a private CA signed %d certificates for one broken site in 30 days", len(private))
	}
	for i, at := range outside {
		inWeek := 0
		for _, other := range outside[:i+1] {
			if other.After(at.Add(-signatureWindow)) {
				inWeek++
			}
		}
		if inWeek > externalSignaturesPerWeek {
			t.Fatalf("%d signatures within a week of %s", inWeek, at)
		}
	}
	if len(outside) >= len(private) {
		t.Errorf("an outside CA was asked %d times, a private one %d: the limit does nothing", len(outside), len(private))
	}
	// Close to its end, the certificate in service is renewed whatever the CA has signed.
	soon := start.Add(40 * 24 * time.Hour)
	ending := store.Certificate{NotBefore: &notBefore, NotAfter: &soon}
	now := soon.Add(-24 * time.Hour)
	in := retryInput{Failures: 9, LastFailure: now.Add(-time.Hour), External: true, Served: ending, Now: now, SignedSinceDeployed: 4,
		Signed: []time.Time{now.Add(-6 * time.Hour), now.Add(-5 * time.Hour), now.Add(-4 * time.Hour), now.Add(-3 * time.Hour)}}
	if got := renewalRetryAt(in); got.After(now.Add(24 * time.Hour)) {
		t.Errorf("with a day left the next try is %s, after the end", got)
	}
}
