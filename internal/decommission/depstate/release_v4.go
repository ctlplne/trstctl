// SPDX-License-Identifier: BUSL-1.1

package depstate

import (
	"fmt"

	"trstctl.com/trstctl/internal/eventspec"
)

// validateReferenceRelease checks a release that names its mint and revocation
// by event ID only (C0543). The fold holds the raw sequences of the events it
// replays, so the ordering the versions 2 and 3 payloads carried as numbers is
// enforced here from the retained events themselves: the revocation follows the
// mint (rememberRevocation refuses one that does not), and the release follows
// the revocation and the mint. Nothing a tenant reads names a position.
func (b *keyBuilder) validateReferenceRelease(e eventspec.Event, release DependencyReleasedV4) error {
	revoked := release.Reason == ReleaseReasonRevokedUnservedHostCustody
	if e.TenantID == "" || release.TenantID != e.TenantID || release.KeyID != b.state.KeyID ||
		release.Dependent.Class != DependentCredential || release.Dependent.ID == "" ||
		release.SourceEventID == "" || release.Serial == "" || release.CertificateSHA256 == "" ||
		release.CeremonyID == "" || release.Actor == "" || !release.RiskAccepted ||
		len(release.ApprovalEventIDs) < 1 ||
		(!revoked && release.Reason != ReleaseReasonExpiredRequesterCustody) ||
		revoked != (release.RevocationEventID != "") {
		return fmt.Errorf("reference release lacks exact identity, approval, reason, or risk evidence")
	}
	key := release.Dependent.key()
	source, registered := b.leafSources[key]
	if !registered || source.eventID != release.SourceEventID || source.serial != release.Serial ||
		source.certificateSHA256 != release.CertificateSHA256 ||
		(e.Sequence != 0 && e.Sequence <= source.sequence) {
		return fmt.Errorf("reference release does not match an earlier exact managed CA mint")
	}
	if revoked {
		revocation, found := b.revocations[key]
		if !found || revocation.eventID != release.RevocationEventID ||
			revocation.serial != release.Serial || revocation.certificateSHA256 != release.CertificateSHA256 ||
			revocation.sequence <= source.sequence ||
			(e.Sequence != 0 && e.Sequence <= revocation.sequence) {
			return fmt.Errorf("reference release differs from immutable mint or revocation")
		}
	}
	if _, already := b.accounted[key]; already {
		return fmt.Errorf("reference release repeats an accounted dependent")
	}
	ceremony := b.ceremonies[release.CeremonyID]
	if ceremony == nil || ceremony.cancelled || ceremony.purpose != ReleasePurposeV4(release) ||
		ceremony.threshold < 2 || !ceremony.met() ||
		(len(release.ApprovalEventIDs) < 2 && !ceremony.sole) ||
		len(ceremony.approvals) != len(release.ApprovalEventIDs) {
		return fmt.Errorf("reference release lacks its exact approved ceremony")
	}
	seen := make(map[string]struct{}, len(release.ApprovalEventIDs))
	for _, id := range release.ApprovalEventIDs {
		if id == "" {
			return fmt.Errorf("reference release has empty approval evidence")
		}
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("reference release repeats approval evidence")
		}
		seen[id] = struct{}{}
		found := false
		for _, approved := range ceremony.approvals {
			if approved == id {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("reference release approval differs from ceremony")
		}
	}
	return nil
}
