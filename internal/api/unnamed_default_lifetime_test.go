// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"
)

func TestPreviewSaysWhichLifetimeAnUnnamedDefaultGives(t *testing.T) {
	const day = 24 * time.Hour
	note := unnamedDefaultLifetimeNote(0, 90*day, 30*day)
	if !strings.Contains(note, "gets 30 days") || !strings.Contains(note, "up to 90 days") {
		t.Fatalf("note = %q, want both lifetimes named", note)
	}
	for name, got := range map[string]string{
		"a default is named":             unnamedDefaultLifetimeNote(7*day, 90*day, 7*day),
		"the maximum is the shorter":     unnamedDefaultLifetimeNote(0, 7*day, 7*day),
		"the maximum equals the default": unnamedDefaultLifetimeNote(0, 30*day, 30*day),
		"the rule has no maximum":        unnamedDefaultLifetimeNote(0, 0, 30*day),
	} {
		if got != "" {
			t.Fatalf("%s: unexpected note %q", name, got)
		}
	}
}
