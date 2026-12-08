// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: certificate.reprotection_cutover names the verified agent job
// in its receipt ID. Schema 1 carries the number the agent signed; the
// reference version carries the tenant's keyed reference. The shape follows the
// version in both directions, a binary without the version refuses the event,
// and a retained version 1 event keeps replaying.

const cutoverRefTenant = "11111111-1111-4111-8111-111111111111"

func cutoverPayload(receiptID string, signedJob int64, attempt int) CertificateReprotectionCutover {
	return CertificateReprotectionCutover{IdentityID: "id", TargetID: "target",
		OldCertificateID: "old", OldFingerprint: "old-fp", NewCertificateID: "new", NewFingerprint: "new-fp",
		OldAuthorityID: "ca-old", NewAuthorityID: "ca-new", JobID: "job-1", ReceiptID: receiptID,
		ReceiptStatement: fmt.Sprintf("trstctl-agent-job-receipt/v2\ntenant=%s\nagent=qa-host\njob=%d\nattempt=%d\noutcome=verified\nevidence=e\ndetail=d\ncredential_fingerprint=new-fp\nkey_origin=host_agent\nkey_storage=file\nkey_exportable=false\nkey_generated_by=qa\nissued_at=1\n", cutoverRefTenant, signedJob, attempt),
		ReceiptSignature: "cWEtc2lnbmF0dXJl", ReceiptSignerFingerprint: "agent-fp"}
}

func TestC0543CutoverReceiptShapeFollowsSchemaVersion(t *testing.T) {
	const row, attempt = int64(8675309), 1
	signed := tenantview.MaskID(cutoverRefTenant, tenantview.OutboxID, row)
	ref, ok := store.AgentJobVerifiedReceiptID(cutoverRefTenant, row, attempt)
	if !ok {
		t.Fatal("no reference receipt")
	}
	legacy := store.AgentJobLegacyVerifiedReceiptID(signed, attempt)
	for _, tc := range []struct {
		name    string
		version int
		receipt string
		ok      bool
	}{
		{"reference at the reference version", CertificateReprotectionCutoverRefSchemaVersion, ref, true},
		{"legacy at the reference version", CertificateReprotectionCutoverRefSchemaVersion, legacy, false},
		{"reference at version 1", 1, ref, false},
		{"legacy at version 1 (replay)", 1, legacy, true},
		{"unversioned legacy (replay)", 0, legacy, true},
		{"unversioned reference", 0, ref, false},
		{"malformed at the reference version", CertificateReprotectionCutoverRefSchemaVersion, "agent-job:v2:1:1:verified", false},
	} {
		e := events.Event{Type: EventCertificateReprotectionCutover, TenantID: cutoverRefTenant, SchemaVersion: tc.version}
		err := validateCertificateReprotectionCutoverEvent(e, cutoverPayload(tc.receipt, signed, attempt))
		if (err == nil) != tc.ok {
			t.Errorf("%s: error = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// N-1: a binary from before the version refuses the event instead of reading a
// receipt it does not understand.
func TestC0543PreviousBinaryRejectsCutoverReferenceVersion(t *testing.T) {
	old := previousKnownVersions()
	delete(old[EventCertificateReprotectionCutover], CertificateReprotectionCutoverRefSchemaVersion)
	e := events.Event{Type: EventCertificateReprotectionCutover, SchemaVersion: CertificateReprotectionCutoverRefSchemaVersion, Sequence: 7}
	if err := validateSchemaVersionAgainst(old, e); !errors.Is(err, ErrUnknownSchemaVersion) {
		t.Fatalf("previous table error = %v, want ErrUnknownSchemaVersion", err)
	}
	if err := ValidateSchemaVersion(e); err != nil {
		t.Fatalf("current table rejects its own version: %v", err)
	}
	if err := validateSchemaVersionAgainst(old, events.Event{Type: EventCertificateReprotectionCutover, SchemaVersion: 1}); err != nil {
		t.Errorf("previous table rejects version 1: %v", err)
	}
	if err := ValidateSchemaVersion(events.Event{Type: EventCertificateReprotectionCutover, SchemaVersion: 3}); !errors.Is(err, ErrUnknownSchemaVersion) {
		t.Errorf("an unknown newer version was admitted: %v", err)
	}
}

// The policy and the shape of the reference version are registered and repeat
// version 1's (the field set is unchanged).
func TestC0543CutoverReferenceVersionHasPolicyAndShape(t *testing.T) {
	key := privacyEventPolicyKey{EventType: EventCertificateReprotectionCutover, Version: CertificateReprotectionCutoverRefSchemaVersion}
	base := privacyEventPolicyKey{EventType: EventCertificateReprotectionCutover, Version: 1}
	policies, shapes := exactProjectorPrivacyPolicies(), projectorPrivacyPayloadShapes()
	if _, ok := shapes[key]; !ok {
		t.Fatal("no payload shape for the reference version")
	}
	// A policy exists at the reference version exactly when version 1 has one.
	_, baseHas := policies[base]
	_, refHas := policies[key]
	if baseHas != refHas || len(policies[key].Rules) != len(policies[base].Rules) {
		t.Fatal("the reference version's policy differs from version 1's")
	}
}
