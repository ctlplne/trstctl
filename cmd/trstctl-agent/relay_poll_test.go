// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"
	"time"
)

func TestRelayPollDelayShortensOnlyForVeryShortCertificates(t *testing.T) {
	const configured = 15 * time.Second
	for _, tc := range []struct {
		name string
		life time.Duration
		want time.Duration
	}{
		{"nothing signed yet", 0, configured},
		{"ninety days", 90 * 24 * time.Hour, configured},
		{"thirty minutes", 30 * time.Minute, configured},
		{"eighteen minutes", 18 * time.Minute, configured},
		{"six minutes", 6 * time.Minute, 5 * time.Second},
		{"one minute", time.Minute, minRelayPoll},
	} {
		if got := relayPollDelay(configured, tc.life); got != tc.want {
			t.Errorf("%s: poll every %s, want %s", tc.name, got, tc.want)
		}
	}
	if got := relayPollDelay(time.Second, 6*time.Minute); got != time.Second {
		t.Errorf("a configured poll shorter than the adaptive one changed to %s", got)
	}
}
