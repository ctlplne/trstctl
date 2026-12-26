// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"strings"
	"testing"
)

// The health check prints why organizations are stopped, and fails only when none can be served.
func TestReadyAnswerNamesStoppedOrganizations(t *testing.T) {
	var out bytes.Buffer
	if err := (readyAnswer{}).report(&out); err != nil || out.Len() != 0 {
		t.Fatalf("a healthy answer: %v %q", err, out.String())
	}
	if err := (readyAnswer{Stopped: 1, Newer: 1}).report(&out); err != nil || !strings.Contains(out.String(), "start the newer version again") {
		t.Fatalf("one of several stopped: %v %q", err, out.String())
	}
	err := (readyAnswer{Stopped: 1, NoneServed: true}).report(&out)
	if err == nil || !strings.Contains(err.Error(), "no organization can be served") || !strings.Contains(err.Error(), "poisoned-event-quarantine.md") {
		t.Fatalf("none served: %v", err)
	}
}
