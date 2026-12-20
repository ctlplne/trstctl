// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package connector

import (
	"slices"
	"testing"
)

func TestLocalActionKeepsUnixEnvironment(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SENTINEL", "must not propagate")
	for _, iis := range []bool{false, true} {
		env, err := localActionEnvironment(iis)
		if err != nil || !slices.Equal(env, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) {
			t.Fatal("unexpected local environment")
		}
	}
}
