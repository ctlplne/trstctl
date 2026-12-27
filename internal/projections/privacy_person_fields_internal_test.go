// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// Every field of an event that holds a mail address or a display name is one that the erasure
// of that name changes. The erasure of a person covers each of their names, so a field that is
// left as it is (opaque) would keep the address or the name in the history.
func TestEveryMailAndDisplayNameFieldIsErasedWithTheName(t *testing.T) {
	// Names of things, not of people.
	notPeople := []string{
		"access.change_request.created /display_name", // the display name of the machine identity to change
	}
	checked := 0
	for key, policy := range exactProjectorPrivacyPolicies() {
		for _, rule := range policy.Rules {
			field := strings.TrimSuffix(rule.Path, "/*")
			field = field[strings.LastIndex(field, "/")+1:]
			if !strings.Contains(field, "email") && field != "display_name" && field != "user_name" {
				continue
			}
			checked++
			if rule.Mode == events.PrivacyFieldOpaqueExact && !slices.Contains(notPeople, key.EventType+" "+rule.Path) {
				t.Errorf("%s v%d %s holds a mail address or name and an erasure leaves it", key.EventType, key.Version, rule.Path)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("checked only %d fields; the walk is broken", checked)
	}
}
