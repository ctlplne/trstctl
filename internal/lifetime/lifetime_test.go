// SPDX-License-Identifier: BUSL-1.1

package lifetime

import (
	"testing"
	"time"
)

func TestParseReadsDaysWeeksYearsAndGoDurations(t *testing.T) {
	day := 24 * time.Hour
	for text, want := range map[string]time.Duration{
		"90d": 90 * day, "90 days": 90 * day, "2w": 14 * day, "10y": 3650 * day, "1 Year": 365 * day,
		"36h": 36 * time.Hour, "1h30m": 90 * time.Minute,
	} {
		if got, err := Parse(text); err != nil || got != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", text, got, err, want)
		}
	}
	for _, text := range []string{"", "90", "d", "1.5y", "ten days", "99999999y"} {
		if _, err := Parse(text); err == nil {
			t.Errorf("Parse(%q) accepted", text)
		}
	}
	for text, want := range map[string]string{"90d": "2160h", "2160h": "2160h", "5m": "5m", "nonsense": "nonsense"} {
		if got := GoForm(text); got != want {
			t.Errorf("GoForm(%q) = %q, want %q", text, got, want)
		}
	}
}
