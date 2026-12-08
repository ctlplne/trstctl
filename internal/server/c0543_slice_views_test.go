// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/tenantview"
)

const (
	c0543TenantA = "11111111-1111-4111-8111-111111111111"
	c0543TenantB = "22222222-2222-4222-8222-222222222222"
)

// C0543: a PAM command decision names the agent job it came from. The listing
// shows the tenant's own form of the outbox row ID.
func TestC0543PAMCommandActionJobIDIsMasked(t *testing.T) {
	const near, far = int64(12), int64(7_000_012)
	n := shownPAMDecision(c0543TenantA, accessrules.Decision{JobID: near}).JobID
	f := shownPAMDecision(c0543TenantA, accessrules.Decision{JobID: far}).JobID
	if n == near || f == far || n <= 0 || f <= 0 || f-n == far-near {
		t.Fatalf("shown %d and %d for rows %d and %d", n, f, near, far)
	}
	if back, ok := tenantview.UnmaskID(c0543TenantA, tenantview.OutboxID, n); !ok || back != near {
		t.Fatalf("shown job does not lead back: %d %v", back, ok)
	}
	if back, ok := tenantview.UnmaskID(c0543TenantB, tenantview.OutboxID, n); ok && back == near {
		t.Fatal("another tenant reads the same row from the shown job ID")
	}
	if shownPAMDecision(c0543TenantB, accessrules.Decision{JobID: near}).JobID == n {
		t.Fatal("two tenants see the same job ID")
	}
}

// C0543: a managed-CA leaf release purpose carries two stream positions. The
// REST rendering shows them in the tenant's own form; the stored text, which
// custodians' approvals are bound to, is untouched.
func TestC0543CeremonyPurposeShowsTenantPositionsNotStreamPositions(t *testing.T) {
	const nearSource, farSource, nearRevoke, farRevoke = uint64(1001), uint64(8_000_001), uint64(1002), uint64(8_000_002)
	v2 := func(source uint64) depstate.DependencyReleasedV2 {
		return depstate.DependencyReleasedV2{TenantID: c0543TenantA, KeyID: "key-1", SourceEventID: "44444444-4444-4444-8444-444444444444",
			SourceSequence: source, Serial: "01", CertificateSHA256: strings.Repeat("a", 64), Reason: "unserved", RiskAccepted: true}
	}
	v3 := func(source, revoke uint64) depstate.DependencyReleasedV3 {
		return depstate.DependencyReleasedV3{DependencyReleasedV2: v2(source), RevocationEventID: "55555555-5555-4555-8555-555555555555", RevocationSequence: revoke}
	}
	stored3 := depstate.ReleasePurposeV3(v3(nearSource, nearRevoke))
	shown3 := shownCeremonyPurpose(c0543TenantA, stored3)
	if shown3 == stored3 || !strings.HasPrefix(shown3, "release-managed-ca-leaf-v3:") {
		t.Fatalf("v3 purpose shown as stored or unrecognizable: %q", shown3)
	}
	parsed, relevant, err := depstate.ParseReleasePurposeV3(shown3)
	if err != nil || !relevant {
		t.Fatalf("shown v3 purpose is not canonical: %v", err)
	}
	if parsed.SourceSequence == nearSource || parsed.RevocationSequence == nearRevoke || parsed.SourceSequence == 0 || parsed.RevocationSequence == 0 {
		t.Fatalf("v3 shows raw or empty positions: %+v", parsed)
	}
	if back, ok := tenantview.Unmask(c0543TenantA, tenantview.StreamPosition, parsed.SourceSequence); !ok || back != nearSource {
		t.Fatalf("source position does not lead back: %d %v", back, ok)
	}
	if back, ok := tenantview.Unmask(c0543TenantA, tenantview.StreamPosition, parsed.RevocationSequence); !ok || back != nearRevoke {
		t.Fatalf("revocation position does not lead back: %d %v", back, ok)
	}
	// Distance between the two stored purposes does not show.
	farParsed, _, _ := depstate.ParseReleasePurposeV3(shownCeremonyPurpose(c0543TenantA, depstate.ReleasePurposeV3(v3(farSource, farRevoke))))
	if d := int64(farParsed.SourceSequence) - int64(parsed.SourceSequence); d == int64(farSource-nearSource) || d == -int64(farSource-nearSource) { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
		t.Fatal("the distance between positions shows through")
	}
	if shownCeremonyPurpose(c0543TenantB, stored3) == shown3 {
		t.Fatal("two tenants read the same purpose text")
	}
	// The unrevoked (v2) form masks its one position.
	stored2 := depstate.ReleasePurposeV2(v2(nearSource))
	shown2 := shownCeremonyPurpose(c0543TenantA, stored2)
	parsed2, relevant, err := depstate.ParseReleasePurposeV2(shown2)
	if err != nil || !relevant || parsed2.SourceSequence == nearSource || parsed2.SourceSequence == 0 {
		t.Fatalf("v2 purpose: %+v %v", parsed2, err)
	}
	// Purposes without a stream position are shown as stored; an unreadable
	// release purpose shows its kind only, never its text.
	for _, plain := range []string{"create_root:abc", "ca-rekey-v2:{}", ""} {
		if shownCeremonyPurpose(c0543TenantA, plain) != plain {
			t.Fatalf("purpose %q changed", plain)
		}
	}
	if got := shownCeremonyPurpose(c0543TenantA, `release-managed-ca-leaf-v3:{"source_sequence":123456}`); strings.Contains(got, "123456") {
		t.Fatalf("an unreadable release purpose leaked: %q", got)
	}
}

// C0543: a version 4 release purpose names the mint and revocation by event ID
// and carries no position, so the REST rendering is the stored text; a v4
// purpose that does carry one is not shown at all.
func TestC0543ReferenceReleasePurposeIsShownAsStoredAndCarriesNoPosition(t *testing.T) {
	v4 := depstate.DependencyReleasedV4{TenantID: c0543TenantA, KeyID: "key-1",
		SourceEventID: "44444444-4444-4444-8444-444444444444", Serial: "01",
		CertificateSHA256: strings.Repeat("a", 64), RevocationEventID: "55555555-5555-4555-8555-555555555555",
		Reason: depstate.ReleaseReasonRevokedUnservedHostCustody, RiskAccepted: true}
	stored := depstate.ReleasePurposeV4(v4)
	if shown := shownCeremonyPurpose(c0543TenantA, stored); shown != stored {
		t.Fatalf("a version 4 purpose was changed: %q", shown)
	}
	if strings.Contains(stored, "sequence") {
		t.Fatalf("stored version 4 purpose names a position: %q", stored)
	}
	forged := `release-managed-ca-leaf-v4:{"source_event_id":"x","source_sequence":123456}`
	if got := shownCeremonyPurpose(c0543TenantA, forged); strings.Contains(got, "123456") {
		t.Fatalf("a version 4 purpose with a position leaked: %q", got)
	}
}
