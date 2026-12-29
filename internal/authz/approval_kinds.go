// SPDX-License-Identifier: BUSL-1.1

package authz

import "slices"

// ApprovalKind names a kind of request that a second person decides. It is the one place that
// says which right decides each kind: the approval route admits a reviewer by it, and
// single-operator mode asks who else holds it. A kind with no entry here has no right, so
// nobody may decide it and nobody stands alone for it.
type ApprovalKind string

const (
	ApprovalCertificates       ApprovalKind = "certificates"
	ApprovalCodeSigning        ApprovalKind = "code_signing"
	ApprovalProfiles           ApprovalKind = "profiles"
	ApprovalCACeremonies       ApprovalKind = "ca_ceremonies"
	ApprovalSecrets            ApprovalKind = "secrets"
	ApprovalManagedKeys        ApprovalKind = "managed_keys"
	ApprovalPrivilegedAccess   ApprovalKind = "privileged_access"
	ApprovalAccessChanges      ApprovalKind = "access_changes"
	ApprovalAccessBundles      ApprovalKind = "access_bundles"
	ApprovalAccessReviews      ApprovalKind = "access_reviews"
	ApprovalSSHKRL             ApprovalKind = "ssh_krl"
	ApprovalUncertainDelivery  ApprovalKind = "uncertain_deliveries"
	ApprovalAssistantToolCalls ApprovalKind = "assistant_tool_calls"
	ApprovalPolicyRules        ApprovalKind = "policy_rules"
	ApprovalPrivacyErasure     ApprovalKind = "privacy_erasure"
	ApprovalEvidenceControls   ApprovalKind = "evidence_controls"
)

// approvalKindEntry is the right that decides one kind, and what to call the kind to a person.
type approvalKindEntry struct {
	kind  ApprovalKind
	right Permission
	title string
}

var approvalKindTable = []approvalKindEntry{
	{ApprovalCertificates, CertsIssue, "certificate requests, signing and revocations"},
	{ApprovalCodeSigning, CertsIssue, "code signing"},
	{ApprovalProfiles, ProfilesWrite, "certificate profile changes"},
	{ApprovalCACeremonies, IssuersWrite, "CA ceremonies"},
	{ApprovalSecrets, SecretsWrite, "changes and rotations of stored secrets"},
	{ApprovalManagedKeys, KeysApprove, "managed keys and code-signing keys"},
	{ApprovalPrivilegedAccess, AccessApprove, "privileged access and account actions"},
	{ApprovalAccessChanges, AccessWrite, "access changes"},
	{ApprovalAccessBundles, AccessWrite, "access bundles"},
	{ApprovalAccessReviews, AccessWrite, "access reviews"},
	{ApprovalSSHKRL, SSHKRLAdopt, "SSH revocation lists"},
	{ApprovalUncertainDelivery, Wildcard, "uncertain deliveries"},
	{ApprovalAssistantToolCalls, Wildcard, "assistant tool calls"},
	{ApprovalPolicyRules, PolicyWrite, "policy rule changes"},
	{ApprovalPrivacyErasure, PrivacyWrite, "erasures of a person"},
	{ApprovalEvidenceControls, Wildcard, "legal holds and the audit feed"},
}

func (k ApprovalKind) entry() (approvalKindEntry, bool) {
	for _, e := range approvalKindTable {
		if e.kind == k {
			return e, true
		}
	}
	return approvalKindEntry{}, false
}

// Right is the permission that lets a person decide a request of this kind, or "" for a kind
// with no entry.
func (k ApprovalKind) Right() Permission {
	e, _ := k.entry()
	return e.right
}

// Title says what the kind covers, for a sentence about who can decide it.
func (k ApprovalKind) Title() string {
	e, _ := k.entry()
	return e.title
}

// ApprovalKinds lists every kind, in the order a person reads them.
func ApprovalKinds() []ApprovalKind {
	out := make([]ApprovalKind, len(approvalKindTable))
	for i, e := range approvalKindTable {
		out[i] = e.kind
	}
	return out
}

// ApprovalOperation is a resource kind of the operation approval queue, with the actions it
// carries and the kind of request they are.
type ApprovalOperation struct {
	Resource string
	Actions  []string
	Kind     ApprovalKind
}

// approvalOperations is the served queue and its API contract. A resource may have different
// reviewers for different operations (for example code signing), so always look up the
// exact resource and action pair, never the two enums separately.
var approvalOperations = []ApprovalOperation{
	// Changes of how the tenant is governed (see the API's governed changes).
	{"policy_version", []string{"activate", "rollback"}, ApprovalPolicyRules},
	{"member_role", []string{"assign"}, ApprovalAccessChanges},
	{"privacy_subject", []string{"erase"}, ApprovalPrivacyErasure},
	{"legal_hold", []string{"release"}, ApprovalEvidenceControls},
	{"audit_feed", []string{"redirect"}, ApprovalEvidenceControls},
	// A standing write into another system is a change of access.
	{"cmdb_sync_instance", []string{"enable"}, ApprovalAccessChanges},
	// The order in which a renewed certificate and copies of its key reach destinations.
	{"ordered_rollout", []string{"approve"}, ApprovalCertificates},
	// Where the next certificates of a destination go, when a rule asks a second person for them.
	{"deployment_target", []string{"change"}, ApprovalCertificates},
	// Letting a renewal replace a key whose place a device does not tell.
	{"software_key_permission", []string{"allow"}, ApprovalCertificates},
	// Rules that other installations are asked to apply.
	{"policy_release", []string{"publish"}, ApprovalAccessChanges},
	{"policy_rollout", []string{"advance", "resume"}, ApprovalAccessChanges},
	{"identity", []string{"issue", "rotate", "revoke", "sign"}, ApprovalCertificates},
	// The certificate profile of an identity decides which of its changes are reviewed.
	{"identity_profile", []string{"change"}, ApprovalCertificates},
	{"ca_authority", []string{"issue"}, ApprovalCertificates},
	// One approval covers one named set of certificates or identities that a command revokes.
	{"revocation_set", []string{"revoke_certificates", "revoke_identities", "hand_over_identities"}, ApprovalCertificates},
	// A CA certificate signed for a key held outside trstctl: the CA's own work.
	{"revocation_set", []string{"revoke_ca_certificates"}, ApprovalCACeremonies},
	{"ephemeral", []string{"issue"}, ApprovalCertificates},
	{"pki_engine", []string{"issue"}, ApprovalCertificates},
	{"code_signing", []string{"sign"}, ApprovalCodeSigning},
	// C0374: changes to the key's certificate belong to key reviewers.
	{"code_signing", []string{"csr", "issue_certificate", "attach_certificate", "detach_certificate", "disable_key", "enable_key", "create_key", "exchange_key"}, ApprovalManagedKeys},
	{"ssh_trust_rollout", []string{"apply"}, ApprovalCertificates},
	// C0463: adopting a revocation is permanent.
	{"ssh_krl_adoption", []string{"adopt"}, ApprovalSSHKRL},
	// Only a tenant administrator may release an uncertain delivery.
	{"uncertain_delivery", []string{"release"}, ApprovalUncertainDelivery},
	{"mcp_tool", []string{"execute"}, ApprovalAssistantToolCalls},
	// Who may have a machine identity is a change of access; ending an agent's
	// identities is a revocation.
	{"broker_agent", []string{"register", "change", "release"}, ApprovalPrivilegedAccess},
	{"broker_agent", []string{"withdraw"}, ApprovalCertificates},
	{"adcs_request", []string{"approve", "deny"}, ApprovalCertificates},
	{"mdm_device", []string{"check_in"}, ApprovalCertificates},
	{"mdm_check_in_wave", []string{"check_in"}, ApprovalCertificates},
	{"migration_run", []string{"start"}, ApprovalCertificates},
	{"pqc_migration_run", []string{"start"}, ApprovalCertificates},
	{"secret", []string{"create", "rotate", "recover", "delete", "undelete"}, ApprovalSecrets},
	{"secret_promotion", []string{"promote"}, ApprovalSecrets},
	{"secret_scoped_sync", []string{"apply"}, ApprovalSecrets},
	{"managed_key", []string{"managedkey:rotate", "managedkey:revoke", "managedkey:zeroize"}, ApprovalManagedKeys},
	{"cloud_machine", []string{"revoke_key", "tighten_policy", "replace_key"}, ApprovalPrivilegedAccess},
	{"pam", []string{"activate"}, ApprovalPrivilegedAccess},
	{"pam_service_reconcile", []string{"reconcile"}, ApprovalPrivilegedAccess},
	{"pam_command", []string{"execute"}, ApprovalPrivilegedAccess},
	{"pam_checkout", []string{"reveal"}, ApprovalPrivilegedAccess},
	{"pam_import", []string{"import"}, ApprovalPrivilegedAccess},
	{"pam_account", []string{"reassign", "rotate_disable"}, ApprovalPrivilegedAccess},
}

// ApprovalOperations returns the queue's operations in the order the contract lists them.
func ApprovalOperations() []ApprovalOperation {
	return approvalOperations
}

// ApprovalRights returns each right that decides a request in the queue, once. Whoever holds
// one of them may open the queue, and sees there the requests that it decides.
func ApprovalRights() []Permission {
	var out []Permission
	for _, op := range approvalOperations {
		if right := op.Kind.Right(); !slices.Contains(out, right) {
			out = append(out, right)
		}
	}
	return out
}

// ApprovalKindOf says which kind of request an operation approval is. It answers "" for a pair
// that is not in the queue.
func ApprovalKindOf(resource, action string) ApprovalKind {
	for _, op := range approvalOperations {
		if op.Resource != resource {
			continue
		}
		for _, a := range op.Actions {
			if a == action {
				return op.Kind
			}
		}
	}
	return ""
}

// PermissionsGranting returns the permissions a role may carry that give it right: the right
// itself, the wildcard and any broader permission that includes it. A tenant's own role holds
// the right when it carries one of them.
func PermissionsGranting(right Permission) []string {
	var out []string
	for _, p := range KnownPermissions() {
		if (Role{Permissions: []Permission{Permission(p)}}).Allows(right) {
			out = append(out, p)
		}
	}
	return out
}

// BuiltinRolesLacking returns the built-in roles that do not hold right.
func BuiltinRolesLacking(right Permission) []string {
	var out []string
	for name, role := range BuiltinRoles() {
		if !role.Allows(right) {
			out = append(out, name)
		}
	}
	return out
}

// GoverningRights returns, of permissions, what lets a holder decide a request or
// administer who may do what: the rights that a second person has to agree to.
func GoverningRights(permissions []Permission) []Permission {
	role := Role{Permissions: permissions}
	rights := []Permission{AccessWrite, AccessRoleAssign}
	for _, kind := range ApprovalKinds() {
		rights = append(rights, kind.Right())
	}
	var out []Permission
	for _, right := range rights {
		if role.Allows(right) && !slices.Contains(out, right) {
			out = append(out, right)
		}
	}
	return out
}
