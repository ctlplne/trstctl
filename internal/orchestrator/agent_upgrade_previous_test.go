// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "testing"

// Going back returns to the release that the rollout takes machines away from:
// an older one, even where more machines already run something newer.
func TestCommonestReleasePrefersTheOlderOnes(t *testing.T) {
	for _, c := range []struct {
		versions     map[string]int
		target, want string
	}{
		{map[string]int{"v1.0.0": 5, "v1.2.0": 10, "v1.1.0": 2}, "v1.1.0", "v1.0.0"},
		{map[string]int{"v1.0.0": 5, "v0.9.0": 6, "v1.1.0": 9}, "v1.1.0", "v0.9.0"},
		{map[string]int{"v1.2.0": 3, "v1.3.0": 1}, "v1.1.0", "v1.2.0"},
		{map[string]int{"v1.1.0": 3, "unknown": 9}, "v1.1.0", ""},
	} {
		if got := commonestRelease(c.versions, c.target); got != c.want {
			t.Errorf("%v to %s: %q, want %q", c.versions, c.target, got, c.want)
		}
	}
}
