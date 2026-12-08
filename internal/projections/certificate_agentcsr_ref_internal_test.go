// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// C0543, M0067: certificate.recorded names a host CSR's job by the tenant's
// reference from schema version 6. The key shape follows the version in both
// directions, a binary without the version refuses the event, and a key that
// is not an agent CSR key is untouched.

func agentCSRKeyPair(t *testing.T) (legacy, ref string) {
	t.Helper()
	const tenant = "11111111-1111-4111-8111-111111111111"
	key, ok := store.AgentCSRKey(tenant, 4321, 0, "0123456789abcdef")
	if !ok {
		t.Fatal("no reference key")
	}
	return store.AgentCSRLegacyKey(4321, 0, "0123456789abcdef"), key
}

func TestC0543CertificateRecordedAgentCSRKeyShapeFollowsSchemaVersion(t *testing.T) {
	legacy, ref := agentCSRKeyPair(t)
	for _, tc := range []struct {
		name    string
		version int
		key     string
		ok      bool
	}{
		{"reference key at the reference version", CertificateAgentCSRRefSchemaVersion, ref, true},
		{"legacy key at the reference version", CertificateAgentCSRRefSchemaVersion, legacy, false},
		{"unkeyed at the reference version", CertificateAgentCSRRefSchemaVersion, "", false},
		{"other key at the reference version", CertificateAgentCSRRefSchemaVersion, "issue:transition:x", false},
		{"reference key at version 1", 1, ref, false},
		{"reference key at the validity version", CertificateValidityEventSchemaVersion, ref, false},
		{"legacy key at version 1 (replay)", 1, legacy, true},
		{"legacy key at the validity version (replay)", CertificateValidityEventSchemaVersion, legacy, true},
		{"other key at version 1", 1, "issue:transition:x", true},
		{"external namespace on a reference key", CertificateAgentCSRRefSchemaVersion, ref + ":external-ca:a", true},
	} {
		e := events.Event{Type: EventCertificateRecorded, SchemaVersion: tc.version}
		err := validateCertificateAgentCSRKeySchema(e, CertificateRecorded{IssuanceIdempotencyKey: tc.key})
		if (err == nil) != tc.ok {
			t.Errorf("%s: error = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestC0543CertificateRecordingSchemaChoosesTheReferenceVersionOnlyForReferenceKeys(t *testing.T) {
	legacy, ref := agentCSRKeyPair(t)
	for _, base := range []int{1, CertificateValidityEventSchemaVersion} {
		if got := CertificateRecordingSchema(base, ref); got != CertificateAgentCSRRefSchemaVersion {
			t.Errorf("base %d with a reference key = %d", base, got)
		}
		for _, key := range []string{legacy, "", "issue:transition:x", "agentcsr:v2:5:0:d"} {
			if got := CertificateRecordingSchema(base, key); got != base {
				t.Errorf("base %d with %q = %d, want it unchanged", base, key, got)
			}
		}
	}
	if got := CertificateRecordingSchema(CertificateObservationEventSchemaVersion, ref); got != CertificateObservationEventSchemaVersion {
		t.Errorf("observation changed to %d", got)
	}
}

// N-1: a binary from before the version refuses the event, never reads the key.
func TestC0543PreviousBinaryRejectsCertificateAgentCSRRefVersion(t *testing.T) {
	old := previousKnownVersions()
	delete(old[EventCertificateRecorded], CertificateAgentCSRRefSchemaVersion)
	e := events.Event{Type: EventCertificateRecorded, SchemaVersion: CertificateAgentCSRRefSchemaVersion, Sequence: 7}
	if err := validateSchemaVersionAgainst(old, e); !errors.Is(err, ErrUnknownSchemaVersion) {
		t.Fatalf("previous table error = %v, want ErrUnknownSchemaVersion", err)
	}
	if err := ValidateSchemaVersion(e); err != nil {
		t.Fatalf("current table rejects its own version: %v", err)
	}
	for _, v := range []int{1, CertificateValidityEventSchemaVersion} {
		if err := validateSchemaVersionAgainst(old, events.Event{Type: EventCertificateRecorded, SchemaVersion: v}); err != nil {
			t.Errorf("previous table rejects v%d: %v", v, err)
		}
	}
}

// The policy and the shape of the reference version are registered and repeat
// version 4's (the field set is unchanged).
func TestC0543CertificateAgentCSRRefVersionHasPolicyAndShape(t *testing.T) {
	key := privacyEventPolicyKey{EventType: EventCertificateRecorded, Version: CertificateAgentCSRRefSchemaVersion}
	base := privacyEventPolicyKey{EventType: EventCertificateRecorded, Version: CertificateValidityEventSchemaVersion}
	policies, shapes := exactProjectorPrivacyPolicies(), exactProjectorPrivacyPayloadShapes()
	if _, ok := policies[key]; !ok {
		t.Fatal("no privacy policy for the reference version")
	}
	if _, ok := shapes[key]; !ok {
		t.Fatal("no payload shape for the reference version")
	}
	if len(policies[key].Rules) != len(policies[base].Rules) {
		t.Fatal("the reference version's policy differs from version 4's")
	}
}
