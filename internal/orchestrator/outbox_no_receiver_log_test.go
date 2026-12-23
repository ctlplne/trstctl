// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"testing"
	"time"
)

// A notice without a channel asks for one again every few minutes. The log says so once an
// hour for each tenant; it had thousands of lines after an afternoon.
func TestMissingNotificationChannelIsLoggedOnceAnHour(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	o := &Outbox{now: func() time.Time { return now }}
	if !o.saysNoReceiver("a") || o.saysNoReceiver("a") || !o.saysNoReceiver("b") {
		t.Fatal("want one line for each tenant at first")
	}
	if now = now.Add(59 * time.Minute); o.saysNoReceiver("a") {
		t.Fatal("said again before an hour had passed")
	}
	if now = now.Add(time.Minute); !o.saysNoReceiver("a") {
		t.Fatal("not said again after an hour")
	}
}
