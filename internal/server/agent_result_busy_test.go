// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/store"
)

// A host job that finished while its organization was busy is reported again.
// It is not refused for good, which left the site at Issued.
func TestABusyOrganizationLeavesAHostReportUndecided(t *testing.T) {
	for _, busy := range []error{
		fmt.Errorf("events: tenant admission stayed busy for 5s: %w", eventprotect.ErrTenantAdmissionInUse),
		store.ErrTenantServiceBusy,
	} {
		if !lifecycleUndecided(busy) {
			t.Errorf("%v ends the job for good", busy)
		}
	}
}
