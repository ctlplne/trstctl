// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	_ "trstctl.com/trstctl/internal/agentid/delegation/eventpolicy"
	_ "trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/decommission/depstate"
	_ "trstctl.com/trstctl/internal/decommission/depstate/eventpolicy"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/decommission/retirement"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	_ "trstctl.com/trstctl/internal/kmip"
	_ "trstctl.com/trstctl/internal/orchestrator"
	_ "trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/projections"
	_ "trstctl.com/trstctl/internal/reconcile/quarantine"
	_ "trstctl.com/trstctl/internal/reconcile/rounds"
	_ "trstctl.com/trstctl/internal/reconcile/witness/eventpolicy"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	_ "trstctl.com/trstctl/internal/succession/orchestrator"
)

const releasedEventVersionsFile = "testdata/released-event-versions.txt"

var updateReleasedVersions = flag.Bool("update-released-versions", false,
	"write "+releasedEventVersionsFile+" from this build; run it right after a release, and only then")

// highestProbedVersion is far above any version of any event type.
const highestProbedVersion = 32

// An older program stops an organization at a version that it does not know of a type
// that it does know: it cannot tell what the record says. A record that the last release
// has to read therefore never gets a new version. A type that it does not know is skipped.
func TestNoEventTypeOfTheLastReleaseHasANewVersion(t *testing.T) {
	if *updateReleasedVersions {
		writeReleasedEventVersions(t)
		return
	}
	released := readReleasedEventVersions(t)
	if len(released) < 500 {
		t.Fatalf("%s lists only %d event types", releasedEventVersionsFile, len(released))
	}
	for eventType, versions := range released {
		for _, version := range presentEventVersions(eventType) {
			if !slices.Contains(versions, version) {
				t.Errorf("%s v%d is new since the last release, which stops an organization at it. "+
					"Put the new fact into an optional field of a version that the release reads (%v), "+
					"or into a new event type when it would understand the old type wrongly.", eventType, version, versions)
			}
		}
	}
}

// presentEventVersions lists the versions of a type that this build reads or writes: by
// a reader's version table, or by the privacy policy that every appended record needs.
func presentEventVersions(eventType string) []int {
	table := projections.VersionedEventTypes()[eventType]
	refuses := func(version int, read func(eventspec.Event) error) bool {
		return errors.Is(read(eventspec.Event{Type: eventType, SchemaVersion: version, Data: []byte("{}")}), eventspec.ErrUnknownSchemaVersion)
	}
	families := []func(eventspec.Event) error{
		func(e eventspec.Event) error { _, err := delegation.Decode(e); return err },
		func(e eventspec.Event) error { _, err := succession.Decode(e); return err },
		func(e eventspec.Event) error { _, err := depstate.Decode(e); return err },
	}
	ca := func(version int) error {
		return caevent.ValidateSchemaVersion(events.Event{Type: eventType, SchemaVersion: version})
	}
	var out []int
	for version := 1; version <= highestProbedVersion; version++ {
		reads := table[version] || events.HasPrivacyEventPolicy(eventType, version) ||
			(ca(highestProbedVersion+1) != nil && ca(version) == nil)
		for _, family := range families {
			reads = reads || refuses(highestProbedVersion+1, family) && !refuses(version, family)
		}
		if reads {
			out = append(out, version)
		}
	}
	return out
}

const releasedRecordValuesFile = "testdata/released-record-values.txt"

// A release also stops at a value that is not in one of its closed lists. These are the
// values that this build puts into the checked field, by list.
func recordedValues() map[string][]string {
	out := map[string][]string{"erasure-count": store.PrivacyErasureCountNames()}
	add := func(list, value string) {
		if !slices.Contains(out[list], value) {
			out[list] = append(out[list], value)
		}
	}
	for _, cause := range enrollmentdiag.Causes() {
		observed := projections.EnrollmentDiagnosticObserved{Cause: string(cause)}
		observed.RecordCause()
		add("enrollment-cause", observed.Cause)
	}
	for _, status := range projections.PAMAccountHealthStatuses() {
		recorded, _ := projections.RecordedPAMAccountHealth(status)
		add("account-health", recorded)
	}
	for _, source := range []string{"all_channels", "channel_test", "report_schedule", "named_recipient", "explicit_policy", "inherited_policy", "default_policy"} {
		recorded, _ := projections.RecordedRoutingSource(source)
		add("routing-source", recorded)
	}
	for _, permission := range authz.CustomRoleVocabulary() {
		if eventType, recorded := projections.RecordedTenantCustomRole(projections.TenantCustomRoleUpserted{Permissions: []string{string(permission)}}); eventType == projections.EventTenantCustomRoleUpserted {
			add("role-permission", recorded.Permissions[0])
		}
	}
	for role := range authz.BuiltinRoles() {
		if projections.ReleasedInvitationRole(role) {
			add("invitation-role", role)
		}
	}
	return out
}

func TestNoRecordedValueIsNewSinceTheLastRelease(t *testing.T) {
	present := recordedValues()
	if *updateReleasedVersions {
		var out strings.Builder
		out.WriteString("# Values of the closed lists that the last release accepts. Written by the test that reads it.\n")
		for _, list := range slices.Sorted(maps.Keys(present)) {
			for _, value := range slices.Sorted(slices.Values(present[list])) {
				fmt.Fprintf(&out, "%s %s\n", list, value)
			}
		}
		if err := os.WriteFile(releasedRecordValuesFile, []byte(out.String()), 0o644); err != nil { // #nosec G306 -- a checked-in test list
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(releasedRecordValuesFile)
	if err != nil {
		t.Fatal(err)
	}
	released := strings.Split(string(raw), "\n")
	for list, values := range present {
		for _, value := range values {
			if !slices.Contains(released, list+" "+value) {
				t.Errorf("%s %q is new since the last release, which stops an organization at it. Record a value "+
					"that the release takes and keep the new one in an optional field, or use a new event type.", list, value)
			}
		}
	}
}

func readReleasedEventVersions(t *testing.T) map[string][]int {
	t.Helper()
	file, err := os.Open(releasedEventVersionsFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	out := map[string][]int{}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if line := lines.Text(); line != "" && !strings.HasPrefix(line, "#") {
			eventType, number, _ := strings.Cut(line, " ")
			version, err := strconv.Atoi(number)
			if err != nil {
				t.Fatalf("%s: %q is not \"type version\"", releasedEventVersionsFile, line)
			}
			out[eventType] = append(out[eventType], version)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func writeReleasedEventVersions(t *testing.T) {
	t.Helper()
	types := []string{
		delegation.TypeRootAnchorRegistered, delegation.TypeRootAnchorUnprovisioned, delegation.TypeAttestorRegistered,
		delegation.TypeDelegationRecorded, delegation.TypeIssuanceRecorded, delegation.TypeIssuanceReserved,
		delegation.TypeRefusalRecorded, delegation.TypeRevocationDirective,
		succession.TypeGenesis, succession.TypeFinding, succession.TypeSuccession, succession.TypeRetirement,
		succession.TypeRPAck, succession.TypeRefusal, succession.TypeRewrapStage, succession.TypeRewrapCompleted,
		succession.TypeMisissuance, succession.TypeDelegationApplied, succession.TypeRecoveryPolicyConfigured,
		succession.TypeRecoverySuccessorPrepared, succession.TypeRecoveryRecorded, succession.TypeRecoveryProofIssued,
		succession.TypeKEMRewrapRecorded, succession.TypeKEMRewrapRequested, succession.TypeKEMDataKeyRegistered,
		succession.TypeKEMDataKeyRewrapped, succession.TypeKEMRewrapStageCompleted,
		succession.TypeIssuerAuthorityRegistered, succession.TypeFederationBridgeImported,
		depstate.TypeDependencyRegistered, depstate.TypeDependencyReleased, depstate.TypeDependencyErasureDesignated,
		depstate.TypeReprotectionCompleted, depstate.TypeRevocationCompleted,
		retirement.TypeRetirementRequested, retirement.TypeRetirementRetryRequested, retirement.TypeRetirementRefused,
		retirement.TypeDestructionRecorded, reprotect.TypeCredentialPlan,
		caevent.EventCAIssuedCertificate, caevent.EventCAEndEntityIssued, caevent.EventCAIntermediateCSRIssued,
	}
	for eventType := range projections.VersionedEventTypes() {
		types = append(types, eventType)
	}
	slices.Sort(types)
	var out strings.Builder
	out.WriteString("# Event types and versions of the last release. Written by the test that reads it.\n")
	for _, eventType := range slices.Compact(types) {
		for _, version := range presentEventVersions(eventType) {
			fmt.Fprintf(&out, "%s %d\n", eventType, version)
		}
	}
	if err := os.WriteFile(releasedEventVersionsFile, []byte(out.String()), 0o644); err != nil { // #nosec G306 -- a checked-in test list
		t.Fatal(err)
	}
}
