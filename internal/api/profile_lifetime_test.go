// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"
)

// A refusal for a short lifetime must name the setting that makes a shorter one
// possible, or the reader has nothing to do but pick a longer lifetime.
func TestShortLifetimeRefusalNamesTheBackdateSetting(t *testing.T) {
	err := validateUnattendedRenewalLifetime("six-minutes", 6*time.Minute, endpointIssuerPlatform)
	if err == nil {
		t.Fatal("a six-minute lifetime under the default backdate was accepted")
	}
	for _, want := range []string{"TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW", "use at least 8m15s"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q lacks %q", err.Error(), want)
		}
	}
}
