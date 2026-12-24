// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"
)

// A queued scan says which agent it waits for and what to do, and does not cry wolf in the
// moment before an agent takes it.
func TestRelayWaitingTextSaysWhatToDo(t *testing.T) {
	for _, tc := range []struct {
		name, segment string
		online        int
		waited        time.Duration
		want, not     string
	}{
		{"nobody online", "", 0, time.Second, "none is online. Enroll one and start it with --relay-claim", ""},
		{"just queued", "plant-a", 2, time.Second, "in the segment plant-a to take it", "--relay-claim"},
		{"one agent does not take work", "", 1, 10 * time.Minute, "One agent with that role is online and does not take scan work: restart it with --relay-claim", ""},
		{"several do not", "plant-a", 3, 10 * time.Minute, "3 agents with that role are online and none takes scan work here", ""},
	} {
		got := relayWaitingText("network", tc.segment, tc.online, tc.waited)
		if !strings.Contains(got, tc.want) || (tc.not != "" && strings.Contains(got, tc.not)) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}
