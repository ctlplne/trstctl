// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"slices"

	"trstctl.com/trstctl/internal/authz"
)

// The last release checks some fields of a record against a closed list, and stops at a
// value that it does not know. A value that came later is recorded beside a value that the
// release takes. The lists below are what that release knows; the released-values guard
// compares them with the list that was written when it was published.

// RecordCause puts a cause that the last release does not know beside "unknown", the
// cause that it takes without a remediation.
func (d *EnrollmentDiagnosticObserved) RecordCause() {
	switch d.Cause {
	case "challenge_not_visible", "challenge_wrong_value", "template_acl_denied", "eab_unauthorized",
		"client_cert_rejected", "responder_unreachable", "chain_incomplete", "name_not_permitted",
		"validity_not_permitted", "rate_limited", "capacity_full", "unknown":
		return
	}
	d.RefinedCause, d.RefinedRemediation = d.Cause, d.Remediation
	d.Cause, d.Remediation = "unknown", ""
}

// PAMAccountHealthStatuses lists what a health check of a privileged account can find.
func PAMAccountHealthStatuses() []string {
	return []string{"healthy", "rejected", "expired", "locked", "unreachable", "untrusted", "error", "not_supported", "lockout_risk"}
}

// RecordedPAMAccountHealth splits a status into the recorded one and the refinement.
func RecordedPAMAccountHealth(status string) (recorded, refined string) {
	if status == "untrusted" {
		return "error", status
	}
	return status, ""
}

// RecordedRoutingSource splits a notification's routing source. A personal email went
// past every routing policy, as a message to all channels does.
func RecordedRoutingSource(source string) (recorded, refined string) {
	if source == "named_recipient" {
		return "all_channels", source
	}
	return source, ""
}

// EventTenantCustomRoleDefined records a custom role that grants only permissions that
// the last release does not know. It refuses a role without a permission that it knows.
const EventTenantCustomRoleDefined = "access.role.defined"

// laterPermissions came after the last release.
var laterPermissions = []authz.Permission{authz.KeysSign, authz.ProviderPermissionsWrite, authz.CertsAttest,
	authz.EstateRead, authz.EstateManage, authz.EstateExport, authz.AccessReview,
	authz.PolicyFleetRead, authz.PolicyFleetManage, authz.PolicyFleetSync, authz.AgentsVerify}

// releasedPermission reports a permission that the last release lets a custom role grant.
func releasedPermission(permission string) bool {
	return !slices.Contains(laterPermissions, authz.Permission(permission))
}

// RecordedTenantCustomRole returns the type and payload that record a definition.
func RecordedTenantCustomRole(def TenantCustomRoleUpserted) (string, TenantCustomRoleUpserted) {
	released := slices.DeleteFunc(slices.Clone(def.Permissions), func(p string) bool { return !releasedPermission(p) })
	if len(released) == 0 {
		return EventTenantCustomRoleDefined, def
	}
	def.AddedPermissions = slices.DeleteFunc(slices.Clone(def.Permissions), releasedPermission)
	def.Permissions = released
	return EventTenantCustomRoleUpserted, def
}
