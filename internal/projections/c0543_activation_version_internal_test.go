// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
)

// N-1: a replica that predates activation version 2 knows only version 1 of
// the type. It must refuse a version 2 activation (never read it as version 1),
// and the refusal is a deterministic tenant-scoped rejection: that tenant is
// confined on the old replica, every other tenant keeps projecting.
func TestC0543PreviousBinaryRefusesActivationVersion2(t *testing.T) {
	old := make(map[string]map[int]bool, len(knownSchemaVersions))
	for typ, versions := range knownSchemaVersions {
		c := make(map[int]bool, len(versions))
		for v := range versions {
			c[v] = true
		}
		old[typ] = c
	}
	old[EventTenantEventProtectionActivated] = map[int]bool{1: true}
	const tenant = "11111111-1111-4111-8111-111111111111"
	v2 := events.Event{Type: EventTenantEventProtectionActivated, SchemaVersion: eventprivacy.ActivatedSchemaV2, TenantID: tenant, Sequence: 9}
	err := validateSchemaVersionAgainst(old, v2)
	if !errors.Is(err, ErrUnknownSchemaVersion) {
		t.Fatalf("previous table error = %v, want ErrUnknownSchemaVersion", err)
	}
	// A key-custody control is not a core projection candidate, so the old
	// replica does NOT quarantine the tenant and keep going: the error stops its
	// projection until it is upgraded (fail closed, never a misread).
	if tenantCoreProjectionCandidate(v2) || tenantConfinedApplyFailure(v2, fmt.Errorf("apply: %w", err)) {
		t.Error("an old replica confines a version 2 activation instead of stopping")
	}
	if err := ValidateSchemaVersion(v2); err != nil {
		t.Errorf("current table rejects version 2: %v", err)
	}
	if err := ValidateSchemaVersion(events.Event{Type: EventTenantEventProtectionActivated, SchemaVersion: 1, TenantID: tenant, Sequence: 3}); err != nil {
		t.Errorf("retained version 1 no longer validates: %v", err)
	}
	if err := ValidateSchemaVersion(events.Event{Type: EventTenantEventProtectionActivated, SchemaVersion: 3, TenantID: tenant, Sequence: 3}); !errors.Is(err, ErrUnknownSchemaVersion) {
		t.Errorf("version 3 error = %v", err)
	}
}

// Version 2 has its own privacy shape and policy, without the position field.
func TestC0543ActivationVersion2PrivacyPolicyOmitsPosition(t *testing.T) {
	policies := map[privacyEventPolicyKey]events.PrivacyEventPolicy{}
	addEventProtectionPrivacyPolicies(policies)
	for _, version := range []int{1, 2} {
		key := privacyEventPolicyKey{EventTenantEventProtectionActivated, version}
		policy, ok := policies[key]
		if !ok {
			t.Fatalf("no privacy policy for activation v%d", version)
		}
		has := false
		for _, rule := range policy.Rules {
			if rule.Path == "/requested_sequence" {
				has = true
			}
		}
		if has != (version == 1) {
			t.Errorf("v%d: requested_sequence rule present = %v", version, has)
		}
	}
}
