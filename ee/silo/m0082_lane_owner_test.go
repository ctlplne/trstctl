// SPDX-License-Identifier: LicenseRef-trstctl-EE

package silo

import "testing"

// M0082: a lane found in restored history is tied to its tenant by the id every
// lane ends in, whatever slug the tenant had when the event was published.
func TestLaneBelongsToTenantUnderAnySlugM0082(t *testing.T) {
	const a, b = "0b6f5c0e-1111-4222-8333-444455556666", "0b6f5c0e-1111-4222-8333-444455557777"
	for _, lane := range []string{SubjectLane(a, "acme"), SubjectLane(a, "renamed-co"), SubjectLane(a, "")} {
		if !LaneBelongsTo(a, lane) {
			t.Errorf("lane %q not tied to its tenant", lane)
		}
		if LaneBelongsTo(b, lane) {
			t.Errorf("lane %q tied to another tenant", lane)
		}
	}
	if LaneBelongsTo(a, "x-"+SubjectLane(a, "")[2:]) || LaneBelongsTo("", "t-") {
		t.Error("a lane outside the silo form was accepted")
	}
	var owner interface{ SubjectLaneBelongsTo(string, string) bool } = &Router{}
	if !owner.SubjectLaneBelongsTo(a, SubjectLane(a, "acme")) {
		t.Error("router does not tie the lane to its tenant")
	}
}
