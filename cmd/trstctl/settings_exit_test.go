// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"io"
	"testing"
)

// A value that cannot be read is told apart from a failure that can pass, so that
// the service unit does not start the program again and again with it.
func TestUnreadableSettingIsASettingsError(t *testing.T) {
	getenv := func(name string) string {
		if name == "TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW" {
			return "30sec"
		}
		return ""
	}
	err := run(t.Context(), []string{"--check-config"}, getenv, io.Discard, io.Discard)
	if !errors.Is(err, errSettings) {
		t.Fatalf("got %v", err)
	}
}
