// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

// An agent that asks for the same work outside its role on every poll is
// recorded once per window (a stand-in relay wrote 86 identical refusals in an
// hour); a different request, or the next window, is recorded again.
func TestRoleRefusalIsRecordedOncePerWindow(t *testing.T) {
	var w refusalWindow
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	key := roleRefusalKey("tenant", "relay-1", []string{"network"}, []string{"host.deploy", "connector.deploy"})
	if !w.first(key, now) {
		t.Fatal("the first refusal was not recorded")
	}
	for i := 1; i <= 86; i++ {
		if w.first(key, now.Add(time.Duration(i)*40*time.Second)) {
			t.Fatalf("repeat %d within the hour was recorded again", i)
		}
	}
	if w.first(roleRefusalKey("tenant", "relay-1", []string{"network"}, []string{"connector.deploy", "host.deploy"}), now) {
		t.Fatal("the same kinds in another order must be the same refusal")
	}
	if !w.first(roleRefusalKey("tenant", "relay-1", []string{"network"}, []string{"host.renew"}), now) {
		t.Fatal("a different refused set was not recorded")
	}
	if !w.first(key, now.Add(time.Hour+time.Second)) {
		t.Fatal("the refusal was not recorded again after the window")
	}
}
