// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"

	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/tenantview"
)

// shownCeremonyPurpose is the purpose text a tenant reads over REST (C0543).
//
// A managed-CA leaf release purpose carries source_sequence and, for a revoked
// leaf, revocation_sequence: positions in the event stream every tenant shares.
// (Version 4 purposes carry neither; they are shown as stored.)
// The stored purpose is compared byte for byte (the ceremony, its approvals
// and the release event all use it), so the stored text never changes. The
// response shows the same canonical text with those two positions in the
// tenant's own form, the same numbers the release_review object beside it
// shows. Every other purpose carries no stream position and is shown as stored.
//
// Nothing a tenant sends back names the purpose: custodians approve the
// ceremony by ID, and the server compares the stored text itself.
func shownCeremonyPurpose(tenantID, purpose string) string {
	const prefix = "release-managed-ca-leaf-v"
	if !strings.HasPrefix(purpose, prefix) {
		return purpose
	}
	if _, relevant, err := depstate.ParseReleasePurposeV4(purpose); err == nil && relevant {
		// Version 4 names events by ID and carries no position: nothing to mask.
		return purpose
	}
	if revoked, relevant, err := depstate.ParseReleasePurposeV3(purpose); err == nil && relevant {
		revoked.SourceSequence = tenantview.Mask(tenantID, tenantview.StreamPosition, revoked.SourceSequence)
		revoked.RevocationSequence = tenantview.Mask(tenantID, tenantview.StreamPosition, revoked.RevocationSequence)
		return depstate.ReleasePurposeV3(revoked)
	}
	if reviewed, relevant, err := depstate.ParseReleasePurposeV2(purpose); err == nil && relevant {
		reviewed.SourceSequence = tenantview.Mask(tenantID, tenantview.StreamPosition, reviewed.SourceSequence)
		return depstate.ReleasePurposeV2(reviewed)
	}
	// Not a purpose this version can read back: show the kind, not the text.
	return strings.SplitN(purpose, ":", 2)[0] + ":"
}
