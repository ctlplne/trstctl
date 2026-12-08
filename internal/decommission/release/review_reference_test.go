// SPDX-License-Identifier: BUSL-1.1

package release

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/decommission/depstate"
)

func referenceReview(reason string) Review {
	r := Review{
		TenantID: "11111111-1111-4111-8111-111111111111", KeyID: "22222222-2222-4222-8222-222222222222",
		CertificateID: "33333333-3333-4333-8333-333333333333",
		SourceEventID: "mint-event", SourceSequence: 4503599627370517, Serial: "7a",
		CertificateSHA256: strings.Repeat("a", 64), Reason: reason, RiskAccepted: true,
	}
	if reason == depstate.ReleaseReasonRevokedUnservedHostCustody {
		r.RevocationEventID, r.RevocationSequence = "revocation-event", 4503599627370519
	}
	return r
}

// C0543: a ceremony keeps the purpose it was opened with. The executor asks for
// the version the stored ceremony carries, so one opened before the upgrade
// (positions in the purpose) still verifies and completes, and a new one names
// events by ID only.
func TestPurposeAtServesEveryVersionAndNeverCrossesReasons(t *testing.T) {
	for _, reason := range []string{depstate.ReleaseReasonExpiredRequesterCustody, depstate.ReleaseReasonRevokedUnservedHostCustody} {
		r := referenceReview(reason)
		revoked := reason == depstate.ReleaseReasonRevokedUnservedHostCustody
		legacyVersion, otherLegacy := PurposeV2, PurposeV3
		if revoked {
			legacyVersion, otherLegacy = PurposeV3, PurposeV2
		}
		legacy := r.PurposeAt(legacyVersion)
		if legacy == "" || PurposeVersionOf(legacy) != legacyVersion || !strings.Contains(legacy, "source_sequence") {
			t.Fatalf("%s: legacy purpose %q", reason, legacy)
		}
		if r.PurposeAt(otherLegacy) != "" {
			t.Fatalf("%s: a legacy purpose of the other reason was rendered", reason)
		}
		reference := r.PurposeAt(PurposeV4)
		if PurposeVersionOf(reference) != PurposeV4 || strings.Contains(reference, "sequence") ||
			strings.Contains(reference, "4503599627370") {
			t.Fatalf("%s: reference purpose names a position: %q", reason, reference)
		}
		if _, relevant, err := depstate.ParseReleasePurposeV4(reference); !relevant || err != nil {
			t.Fatalf("%s: reference purpose does not parse: %v", reason, err)
		}
		if r.PurposeAt(PurposeV4+1) != "" || r.PurposeAt(0) != "" {
			t.Fatalf("%s: a version that does not exist was rendered", reason)
		}
		// The raw positions the review holds server side still order the events;
		// the version 4 purpose does not depend on them.
		moved := r
		moved.SourceSequence++
		moved.RevocationSequence += 5
		if moved.PurposeAt(PurposeV4) != reference {
			t.Fatalf("%s: the reference purpose changed with a stream position", reason)
		}
		if moved.PurposeAt(legacyVersion) == legacy {
			t.Fatalf("%s: the legacy purpose lost its positions", reason)
		}
	}
	for purpose, want := range map[string]int{
		"release-managed-ca-leaf-v2:{}": PurposeV2, "release-managed-ca-leaf-v3:{}": PurposeV3,
		"release-managed-ca-leaf-v4:{}": PurposeV4, "release-managed-ca-leaf-v5:{}": 0,
		"rekey:abc": 0, "": 0,
	} {
		if got := PurposeVersionOf(purpose); got != want {
			t.Errorf("PurposeVersionOf(%q) = %d, want %d", purpose, got, want)
		}
	}
}

// The switch decides what a NEW ceremony opens with and nothing else.
func TestNewCeremoniesUseTheVersionTheSwitchSelects(t *testing.T) {
	r := referenceReview(depstate.ReleaseReasonRevokedUnservedHostCustody)
	was := ReferenceReleaseEnabled
	t.Cleanup(func() { ReferenceReleaseEnabled = was })
	ReferenceReleaseEnabled = false
	if PurposeVersionOf(r.Purpose()) != PurposeV3 {
		t.Fatalf("switch off: purpose %q", r.Purpose())
	}
	ReferenceReleaseEnabled = true
	if PurposeVersionOf(r.Purpose()) != PurposeV4 || r.Purpose() != r.PurposeAt(PurposeV4) {
		t.Fatalf("switch on: purpose %q", r.Purpose())
	}
	// A ceremony opened under the old purpose still renders it with the switch on.
	if PurposeVersionOf(r.PurposeAt(PurposeV3)) != PurposeV3 {
		t.Fatal("a ceremony opened before the switch cannot be completed after it")
	}
	if r.releaseEventAt(PurposeV4).(depstate.DependencyReleasedV4).RevocationEventID != r.RevocationEventID {
		t.Fatal("the reference release event omits the revocation event")
	}
}
