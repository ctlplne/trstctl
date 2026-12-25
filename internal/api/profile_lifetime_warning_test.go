// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// A profile that no destination can use is saved with a warning that names the setting, because the
// binding of the first site would refuse it later.
func TestProfileLifetimeWarningsNameTheSetting(t *testing.T) {
	short := profileLifetimeWarnings([]byte(`{"allowed_protocols":["api"],"max_validity":"2m"}`))
	if len(short) != 1 || !strings.Contains(short[0], "lifecycle.not_before_skew") || !strings.Contains(short[0], "max_validity") {
		t.Fatalf("a 2 minute profile: warnings %q; want one that names max_validity and the backdate setting", short)
	}
	for name, spec := range map[string]string{
		"a lifetime that a destination can use": `{"max_validity":"30m"}`,
		"no ceiling":                            `{"allowed_protocols":["api"]}`,
		"a spec that is no profile":             `[`,
	} {
		if got := profileLifetimeWarnings([]byte(spec)); len(got) != 0 {
			t.Errorf("%s: warnings %q, want none", name, got)
		}
	}
}
