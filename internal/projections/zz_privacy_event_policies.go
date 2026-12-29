// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	ephemerallib "trstctl.com/trstctl/internal/ephemeral"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/revocationhealth"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/store"
)

// Version-one connector receipts have no per-invocation completion authority.
// Keep their import/privacy payload closed when adding that evidence in v2.
type privacyConnectorDeliveryRecordedV1 struct {
	ID               string  `json:"id"`
	OutboxID         *int64  `json:"outbox_id,omitempty"`
	IdentityID       *string `json:"identity_id,omitempty"`
	RemediationRunID string  `json:"remediation_run_id,omitempty"`
	Destination      string  `json:"destination"`
	Connector        string  `json:"connector"`
	Target           string  `json:"target"`
	Fingerprint      string  `json:"fingerprint,omitempty"`
	Status           string  `json:"status"`
	Attempts         int     `json:"attempts,omitempty"`
	Reason           string  `json:"reason,omitempty"`
	Detail           string  `json:"detail,omitempty"`
	RollbackRef      string  `json:"rollback_ref,omitempty"`
	IdempotencyKey   string  `json:"idempotency_key,omitempty"`
	// A45: the pre-trstctl pair a host agent adopted on its first deploy to
	// the target; absent on every receipt written before adoption existed.
	AdoptedPredecessorFingerprint string `json:"adopted_predecessor_fingerprint,omitempty"`
}

// Version-one agent renewals predate the renewed certificate's roles (A191).
// Keep their payload closed so schema one cannot carry a role claim.
type privacyAgentCertRenewedV1 struct {
	ID        string `json:"id"`
	Agent     string `json:"agent"`
	OldSerial string `json:"old_serial"`
	NewSerial string `json:"new_serial"`
}

type privacyAgentCertRenewedV2 struct {
	ID               string   `json:"id"`
	Agent            string   `json:"agent"`
	OldSerial        string   `json:"old_serial"`
	NewSerial        string   `json:"new_serial"`
	Roles            []string `json:"roles,omitempty"`
	RoleGrantEventID string   `json:"role_grant_event_id,omitempty"`
}

// Version-one member events predate explicit provisioning identities. Keep
// their historical payloads closed instead of silently extending schema one.
type privacyTenantMemberUpsertedV1 struct {
	Subject     string   `json:"subject"`
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Source      string   `json:"source,omitempty"`
}
type privacyTenantMemberOffboardedV1 struct {
	Subject           string `json:"subject"`
	Reason            string `json:"reason,omitempty"`
	OffboardedBy      string `json:"offboarded_by,omitempty"`
	RevokedTokenCount int    `json:"revoked_token_count"`
}

// The historical connector-only binding did not carry issuer authority. Keep
// that closed payload distinct from schema 2 during privacy export/import.
type privacyIdentityConnectorTargetBoundV1 struct {
	IdentityID string `json:"identity_id"`
	TargetID   string `json:"target_id"`
	Connector  string `json:"connector"`
	Target     string `json:"target"`
	Route      string `json:"route,omitempty"`
}

// Keep historical delivery receipts closed: newly retained routing evidence
// belongs only to schema 2, including during privacy export/import.
type privacyNotificationDeliveryRecordedV1 struct {
	ID                    string    `json:"id"`
	Destination           string    `json:"destination"`
	NotificationKeyDigest string    `json:"notification_key_digest"`
	PayloadDigest         string    `json:"payload_digest"`
	Channel               string    `json:"channel"`
	OutboxID              *int64    `json:"outbox_id,omitempty"`
	Attempts              int       `json:"attempts,omitempty"`
	DeliveredAt           time.Time `json:"delivered_at,omitempty"`
}

// privacyADCSTemplateDriftV1 is the historical append-only payload. It is
// closed here even though the projector deliberately treats it as a no-op:
// privacy import/erasure must still reject unknown fields under the old schema.
type privacyADCSTemplateDriftV1 struct {
	Domain    string                          `json:"domain"`
	Agent     string                          `json:"agent"`
	Changes   []adcsdiscovery.TemplateChange  `json:"changes"`
	Lifecycle []adcsdiscovery.LifecycleChange `json:"lifecycle"`
	Worsened  bool                            `json:"worsened"`
}

// Hierarchy issuance has always retained the public subject and, on its two
// routing paths, the exact authority decision. The responder-only serial shape
// cannot describe those payloads. Keep the producer variants closed and retain
// the existing fail-closed subject-erasure policy for certificate evidence.
type privacyHierarchySerialIssuedV1 struct {
	CAID   string `json:"ca_id"`
	Serial string `json:"serial"`
}

type privacyHierarchyLeafIssuedV1 struct {
	privacyHierarchySerialIssuedV1
	Subject string `json:"subject"`
}

type privacyHierarchyMigrationLeafIssuedV1 struct {
	privacyHierarchyLeafIssuedV1
	MigrationExactAuthority bool `json:"migration_exact_authority"`
}

type privacyHierarchyRoutedLeafIssuedV1 struct {
	privacyHierarchyLeafIssuedV1
	RequestedCAID  string `json:"requested_ca_id"`
	RotationRouted bool   `json:"rotation_routed"`
}

// Public leaf evidence is new in schema two. Do not widen the historical
// responder shape when the current decoder gains fields for the new version.
type privacyCAIssuedSerialV1 struct {
	CAID     string    `json:"ca_id"`
	Serial   string    `json:"serial"`
	IssuedAt time.Time `json:"issued_at,omitempty"`
	Source   string    `json:"source,omitempty"`
}

type privacyCAIssuedEvidenceV2 struct {
	privacyCAIssuedSerialV1
	CertificateDER []byte `json:"certificate_der"`
	Fingerprint    string `json:"fingerprint"`
}

type privacyHierarchyLeafIssuedV2 struct {
	privacyHierarchyLeafIssuedV1
	CertificateDER []byte `json:"certificate_der"`
	Fingerprint    string `json:"fingerprint"`
}

type privacyHierarchyMigrationLeafIssuedV2 struct {
	privacyHierarchyLeafIssuedV2
	MigrationExactAuthority bool `json:"migration_exact_authority"`
}

type privacyHierarchyRoutedLeafIssuedV2 struct {
	privacyHierarchyLeafIssuedV2
	RequestedCAID  string `json:"requested_ca_id"`
	RotationRouted bool   `json:"rotation_routed"`
}

// Keep the inventory-bearing event closed even if its projector type later
// grows. It contains public certificate material, never a private key or CSR.
type privacyHierarchyInventoriedLeafV3 struct {
	ID                      string     `json:"id"`
	CAID                    string     `json:"ca_id"`
	Subject                 string     `json:"subject"`
	SANs                    []string   `json:"sans"`
	Issuer                  string     `json:"issuer"`
	Serial                  string     `json:"serial"`
	Fingerprint             string     `json:"fingerprint"`
	KeyAlgorithm            string     `json:"key_algorithm"`
	NotBefore               *time.Time `json:"not_before"`
	NotAfter                *time.Time `json:"not_after"`
	CertificateDER          []byte     `json:"certificate_der"`
	CertificatePEM          []byte     `json:"certificate_pem"`
	KeyOrigin               string     `json:"key_origin"`
	RequestedCAID           string     `json:"requested_ca_id,omitempty"`
	RotationRouted          bool       `json:"rotation_routed,omitempty"`
	MigrationExactAuthority bool       `json:"migration_exact_authority,omitempty"`
}

type privacyHierarchyInventoriedLeafV4 struct {
	privacyHierarchyInventoriedLeafV3
	Approval            *store.OperationApprovalUse `json:"approval,omitempty"`
	CSRSHA256           string                      `json:"csr_sha256,omitempty"`
	RequestedTTLSeconds int64                       `json:"requested_ttl_seconds,omitempty"`
	ProfileName         string                      `json:"profile_name,omitempty"`
	ProfileID           string                      `json:"profile_id,omitempty"`
	ProfileVersion      int                         `json:"profile_version,omitempty"`
	ProfileSpecDigest   string                      `json:"profile_spec_digest,omitempty"`
}

func privacyRules(rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
	return events.PrivacyEventPolicy{Rules: rules}
}

func privacyRule(path string, mode events.PrivacyFieldMode) events.PrivacyFieldRule {
	return events.PrivacyFieldRule{Path: path, Mode: mode}
}

// exactProjectorPrivacyPolicies contains only full paths for the exact decoded
// schema. Payload structs that are byte-identical intentionally reuse a policy;
// all other known schemas receive an explicit reject-all policy below. That safe
// default can make an erasure stop, but it cannot silently preserve PII or mutate
// an authority field when a new decoder path was not classified.
func exactProjectorPrivacyPolicies() map[privacyEventPolicyKey]events.PrivacyEventPolicy {
	const (
		exact      = events.PrivacyFieldIdentityExact
		token      = events.PrivacyFieldSubjectToken
		clear      = events.PrivacyFieldFreeTextClear
		jsonID     = events.PrivacyFieldJSONIdentityValues
		nestedJSON = events.PrivacyFieldNestedJSONBytes
		opaque     = events.PrivacyFieldOpaqueExact
	)
	owner := privacyRules(
		privacyRule("/id", opaque), privacyRule("/kind", opaque),
		privacyRule("/name", token), privacyRule("/email", exact),
	)
	ownerDepth := privacyRules(
		privacyRule("/id", opaque), privacyRule("/kind", opaque),
		privacyRule("/name", token), privacyRule("/email", exact),
		privacyRule("/application_id", token), privacyRule("/service", token),
		privacyRule("/business_unit", token), privacyRule("/environment", opaque),
		privacyRule("/escalation_chain/*", exact),
	)
	ownershipAttested := privacyRules(
		privacyRule("/owner_id", opaque), privacyRule("/attested_by", exact),
		privacyRule("/attested_at", opaque), privacyRule("/model_digest", opaque),
	)
	ownershipAssigned := privacyRules(
		privacyRule("/owner_id", opaque), privacyRule("/inventory_ids/*", opaque),
		privacyRule("/reason", clear), privacyRule("/assigned_by", exact),
		privacyRule("/assigned_at", opaque),
	)
	ownerReattestationRequested := privacyRules(
		privacyRule("/owner_id", opaque), privacyRule("/verified_for", opaque),
		privacyRule("/due_at", opaque), privacyRule("/requested_at", opaque),
		privacyRule("/cadence_seconds", opaque), privacyRule("/owner_name", token),
		privacyRule("/owner_email", exact), privacyRule("/escalation_recipients/*", exact),
		privacyRule("/lapse", opaque),
	)
	ownershipExceptionGranted := privacyRules(
		privacyRule("/id", opaque), privacyRule("/identity_id", opaque),
		privacyRule("/reason", clear), privacyRule("/granted_by", exact),
		privacyRule("/granted_at", opaque), privacyRule("/expires_at", opaque),
	)
	ownershipRoleAsked := privacyRules(
		privacyRule("/owner_id", opaque), privacyRule("/role", opaque), privacyRule("/person_ref", opaque),
		privacyRule("/asked_by_ref", opaque), privacyRule("/asked_at", opaque), privacyRule("/reminder", opaque),
	)
	ownershipRoleAnswered := privacyRules(
		privacyRule("/owner_id", opaque), privacyRule("/role", opaque), privacyRule("/person_ref", opaque),
		privacyRule("/answer", opaque), privacyRule("/reason", clear), privacyRule("/answered_at", opaque),
	)
	identityProfileChanged := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/profile_name", opaque),
		privacyRule("/previous_profile_name", opaque), privacyRule("/reason", clear),
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs/*", clear),
		privacyRule("/approval/issuance", opaque),
	)
	ownershipExceptionRevoked := privacyRules(
		privacyRule("/id", opaque), privacyRule("/revoked_by", exact),
		privacyRule("/reason", clear), privacyRule("/revoked_at", opaque),
	)
	approvalRequested := privacyRules(
		privacyRule("/id", opaque), privacyRule("/intent_digest", opaque),
		privacyRule("/resource_kind", opaque), privacyRule("/resource_id", token),
		privacyRule("/resource_name", token), privacyRule("/action", opaque),
		privacyRule("/requester", exact), privacyRule("/from_state", opaque),
		privacyRule("/to_state", opaque), privacyRule("/target_version", opaque),
		privacyRule("/reason", clear), privacyRule("/evidence_refs/*", clear), privacyRule("/facts/*", clear),
		privacyRule("/required_approvals", opaque), privacyRule("/created_at", opaque),
		privacyRule("/expires_at", opaque), privacyRule("/intake_standing", opaque),
	)
	approvalDecision := privacyRules(
		privacyRule("/request_id", opaque), privacyRule("/intent_digest", opaque),
		privacyRule("/approver", exact), privacyRule("/decision", opaque),
		privacyRule("/reason", clear), privacyRule("/decided_at", opaque),
		privacyRule("/expected_resource_kind", opaque),
		privacyRule("/expected_resource_id", token),
		privacyRule("/expected_action", opaque),
	)
	approvalStatus := privacyRules(
		privacyRule("/request_id", opaque), privacyRule("/intent_digest", opaque),
		privacyRule("/status", opaque), privacyRule("/changed_at", opaque),
		privacyRule("/replacement_id", opaque), privacyRule("/ended_reason", opaque),
	)
	// Owner decision 2026-10-24: the control-plane key generation decision
	// names who made it and may carry a free-text reason.
	controlPlaneKeygen := privacyRules(
		privacyRule("/enabled", opaque), privacyRule("/source", opaque),
		privacyRule("/reason", clear), privacyRule("/set_by", exact), privacyRule("/set_at", opaque),
		privacyRule("/evidence/control_plane_certificates", opaque),
		privacyRule("/evidence/unrecorded_served_certificates", opaque),
		privacyRule("/evidence/workload_api_socket", opaque),
		privacyRule("/evidence/deprecation_events", opaque),
	)
	// M0084: the CAA issuer setting names who set it; the issuer domain is a
	// public DNS name.
	acmeCAAPolicy := privacyRules(
		privacyRule("/issuer_domain", opaque), privacyRule("/set_by", exact), privacyRule("/set_at", opaque),
	)
	// The single-operator setting names who set it; the flag is a plain boolean.
	singleOperator := privacyRules(
		privacyRule("/enabled", opaque), privacyRule("/set_by", exact), privacyRule("/set_at", opaque),
		privacyRule("/reason", clear),
	)
	// The tenant's provider permissions name who set them; classes and modes
	// are fixed vocabulary.
	providerPermissions := privacyRules(
		privacyRule("/operations", opaque), privacyRule("/set_by", exact), privacyRule("/set_at", opaque),
		privacyRule("/by_host", opaque), privacyRule("/work_roles/*", opaque), privacyRule("/max_host_token_hours", opaque),
	)
	providerWork := privacyRules(
		privacyRule("/id", opaque), privacyRule("/operator_id", exact), privacyRule("/operator", exact),
		privacyRule("/role", opaque), privacyRule("/reason", opaque), privacyRule("/at", opaque),
		privacyRule("/expires_at", opaque), privacyRule("/ended_by", exact),
		privacyRule("/action", opaque), privacyRule("/path", opaque),
	)
	providerHostAction := privacyRules(
		privacyRule("/action", opaque), privacyRule("/by", exact), privacyRule("/subject", exact), privacyRule("/scopes/*", opaque),
		privacyRule("/expires_at", opaque), privacyRule("/reason", opaque), privacyRule("/at", opaque),
	)
	// A95: the customer's Provider-access policy names who set it; a consent
	// names the deciding subject and may carry a free-text reason.
	providerAccessPolicy := privacyRules(
		privacyRule("/require_tenant_consent", opaque), privacyRule("/approvals", opaque),
		privacyRule("/set_by", exact), privacyRule("/set_at", opaque),
	)
	providerAccessConsent := privacyRules(
		privacyRule("/grant_id", opaque), privacyRule("/subject", exact),
		privacyRule("/approve", opaque), privacyRule("/reason", clear),
		privacyRule("/decided_at", opaque),
	)
	tenantMember := privacyRules(
		privacyRule("/subject", exact), privacyRule("/display_name", token),
		privacyRule("/email", exact), privacyRule("/roles", opaque),
		privacyRule("/source", opaque),
	)
	tenantMemberSCIM := privacyRules(
		privacyRule("/subject", exact), privacyRule("/display_name", token),
		privacyRule("/email", exact), privacyRule("/roles", opaque),
		privacyRule("/source", opaque), privacyRule("/scim", clear),
	)
	scimWriteback := privacyRules(
		privacyRule("/subject", exact), privacyRule("/user_name", token),
		privacyRule("/directory_user_id", opaque), privacyRule("/change", opaque),
		privacyRule("/active", opaque), privacyRule("/roles", opaque),
		privacyRule("/status", opaque), privacyRule("/detail", clear),
		privacyRule("/source_event_id", opaque),
	)
	ldapWriteback := privacyRules(
		privacyRule("/subject", exact), privacyRule("/change", opaque),
		privacyRule("/active", opaque), privacyRule("/roles", opaque),
		privacyRule("/groups_added/*", exact), privacyRule("/groups_removed/*", exact),
		privacyRule("/status", opaque), privacyRule("/detail", clear),
		privacyRule("/source_event_id", opaque),
	)
	tenantMemberOffboardSCIM := privacyRules(
		privacyRule("/subject", exact), privacyRule("/reason", clear),
		privacyRule("/offboarded_by", exact), privacyRule("/revoked_token_count", opaque),
		privacyRule("/scim", clear),
	)
	ownerDeleted := privacyRules(privacyRule("/id", opaque))
	privacyErasedV1 := privacyRules(
		privacyRule("/subject_ref", opaque), privacyRule("/requested_by_ref", opaque),
		privacyRule("/reason", clear), privacyRule("/selectors", opaque),
		privacyRule("/counts", opaque),
	)
	privacyErasedV2 := privacyRules(
		privacyRule("/operation_id", opaque), privacyRule("/request_binding", opaque),
		privacyRule("/subject_ref", opaque), privacyRule("/requested_by_ref", opaque),
		privacyRule("/reason", clear), privacyRule("/selectors", opaque),
		privacyRule("/counts", opaque),
	)
	privacyErasedV3 := privacyRules(
		privacyRule("/operation_id", opaque), privacyRule("/request_binding", opaque),
		privacyRule("/subject_ref", opaque), privacyRule("/requested_by_ref", opaque),
		privacyRule("/reason", clear), privacyRule("/selectors", opaque),
		privacyRule("/counts", opaque), privacyRule("/recovery_fences", opaque),
		privacyRule("/person_column_rows", opaque),
	)
	certificateRevoked := privacyRules(
		privacyRule("/fingerprint", opaque), privacyRule("/ca_id", opaque),
		privacyRule("/serial", opaque), privacyRule("/reason", clear),
		privacyRule("/reason_code", opaque), privacyRule("/revoked_at", opaque),
	)
	certificateSubjectKeyCompromised := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/fingerprint", opaque),
		privacyRule("/spki_sha256", opaque),
	)
	certificateRecorded := privacyRules(
		privacyRule("/id", opaque), privacyRule("/ca_id", opaque),
		privacyRule("/owner_id", opaque), privacyRule("/subject", token),
		privacyRule("/sans/*", token), privacyRule("/issuer", opaque),
		privacyRule("/serial", opaque), privacyRule("/fingerprint", opaque),
		privacyRule("/key_algorithm", opaque), privacyRule("/key_bits", opaque),
		privacyRule("/signature_algorithm", opaque), privacyRule("/not_before", opaque),
		privacyRule("/not_after", opaque), privacyRule("/deployment_location", opaque),
		privacyRule("/source", opaque), privacyRule("/replaces_id", opaque),
		privacyRule("/certificate_der", opaque), privacyRule("/certificate_pem", opaque),
		privacyRule("/issuance_response", opaque), privacyRule("/issuance_idempotency_key", opaque),
		privacyRule("/issuance_request_binding", opaque), privacyRule("/key_origin", opaque),
		privacyRule("/key_storage", opaque), privacyRule("/key_exportable", opaque),
		privacyRule("/key_generated_by", opaque), privacyRule("/enrollment_protocol", opaque), privacyRule("/issuance_profile", opaque),
		privacyRule("/broker_issuance/agent_id", token),
		privacyRule("/broker_issuance/subject", token),
		privacyRule("/broker_issuance/method", opaque),
		privacyRule("/broker_issuance/owner_id", opaque),
		privacyRule("/broker_issuance/scopes/*", token),
		privacyRule("/broker_issuance/task_envelope_digest", opaque),
		privacyRule("/broker_issuance/issuer", opaque),
		privacyRule("/broker_issuance/trust_source", opaque),
		privacyRule("/broker_issuance/requested_ttl_seconds", opaque),
		privacyRule("/broker_issuance/effective_ttl_seconds", opaque), privacyRule("/broker_issuance/requested_by", exact),
	)
	// Only the versions that an agent's signing can record carry the list of retired
	// certificates: the first, the anchored and the reference version that copies it.
	retiringCertificate := certificateRecorded
	retiringCertificate.Rules = append(append([]events.PrivacyFieldRule{}, certificateRecorded.Rules...), privacyRule("/retires_ids/*", opaque))
	anchoredCertificate := certificateRecorded
	anchoredCertificate.Rules = append(append([]events.PrivacyFieldRule{}, certificateRecorded.Rules...), privacyRule("/validity_anchor", opaque), privacyRule("/retires_ids/*", opaque))
	observedCertificate := certificateRecorded
	observedCertificate.Rules = append(append([]events.PrivacyFieldRule{}, certificateRecorded.Rules...), privacyRule("/observation_only", opaque), privacyRule("/imported", opaque), privacyRule("/retires_ids/*", opaque))
	certificateCustodyAttested := privacyRules(
		privacyRule("/fingerprint", opaque), privacyRule("/key_origin", opaque),
		privacyRule("/key_storage", opaque), privacyRule("/key_exportable", opaque),
		privacyRule("/key_generated_by", opaque), privacyRule("/agent", exact),
		privacyRule("/job_id", opaque), privacyRule("/attempt", opaque),
		privacyRule("/receipt_statement", opaque), privacyRule("/receipt_signature", opaque),
		privacyRule("/receipt_signer_fingerprint", opaque),
	)
	// The attestation and its binding are opaque evidence blobs, like the
	// certificate DER: they must stay byte-exact to re-verify.
	certificateCustodyDeviceAttested := privacyRules(
		privacyRule("/fingerprint", opaque), privacyRule("/source", opaque),
		privacyRule("/format", opaque), privacyRule("/key_generated_by", opaque),
		privacyRule("/credential", opaque), privacyRule("/binding", opaque),
		privacyRule("/public_key_sha256", opaque), privacyRule("/attestation_certificate_sha256", opaque),
		privacyRule("/trusted_roots_sha256", opaque), privacyRule("/verified_at", opaque),
	)
	approvedCertificate := certificateRecorded
	approvedCertificate.Rules = append(append([]events.PrivacyFieldRule{}, certificateRecorded.Rules...),
		privacyRule("/approval/request_id", opaque),
		privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact),
		privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque),
		privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque),
		privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque),
		privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear),
		privacyRule("/approval/evidence_refs", clear),
		privacyRule("/approval/issuance", opaque),
		privacyRule("/approval_binding", opaque),
	)
	managedLeafV3 := privacyRules(
		privacyRule("/id", opaque), privacyRule("/ca_id", opaque),
		privacyRule("/subject", token), privacyRule("/sans/*", token),
		privacyRule("/issuer", opaque), privacyRule("/serial", opaque),
		privacyRule("/fingerprint", opaque), privacyRule("/key_algorithm", opaque),
		privacyRule("/not_before", opaque), privacyRule("/not_after", opaque),
		privacyRule("/certificate_der", opaque), privacyRule("/certificate_pem", opaque),
		privacyRule("/key_origin", opaque), privacyRule("/requested_ca_id", opaque),
		privacyRule("/rotation_routed", opaque), privacyRule("/migration_exact_authority", opaque),
	)
	managedLeafV4 := managedLeafV3
	managedLeafV4.Rules = append(append([]events.PrivacyFieldRule{}, managedLeafV3.Rules...),
		privacyRule("/csr_sha256", opaque), privacyRule("/requested_ttl_seconds", opaque),
		privacyRule("/profile_name", opaque), privacyRule("/profile_id", opaque),
		privacyRule("/profile_version", opaque), privacyRule("/profile_spec_digest", opaque),
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", opaque), privacyRule("/approval/evidence_refs", opaque),
		privacyRule("/approval/issuance", opaque),
	)
	issuanceRequestOpened := privacyRules(
		privacyRule("/id", opaque), privacyRule("/subject", token),
		privacyRule("/owner_id", opaque),
		privacyRule("/profile", opaque), privacyRule("/csr_pem", opaque),
		privacyRule("/csr_identifiers", opaque),
		privacyRule("/issuer_source", opaque), privacyRule("/issuer_id", opaque),
		privacyRule("/issuer_name", token),
		privacyRule("/requester", exact), privacyRule("/justification", clear),
		privacyRule("/origin", opaque), privacyRule("/ticket_ref", opaque), privacyRule("/ticket_source", opaque),
		privacyRule("/expires_at", opaque),
	)
	issuanceRequestDecided := privacyRules(
		privacyRule("/id", opaque), privacyRule("/status", opaque),
		privacyRule("/csr_sha256", opaque),
		privacyRule("/decided_by", exact), privacyRule("/reason", clear),
		privacyRule("/identity_id", opaque), privacyRule("/decided_at", opaque),
		privacyRule("/sole_operator", opaque), privacyRule("/names/*", token),
	)
	issuanceRequestPrepared := privacyRules(
		privacyRule("/id", opaque), privacyRule("/identity_id", opaque),
		privacyRule("/prepared_by", exact), privacyRule("/prepared_at", opaque),
	)
	issuanceRequestIssued := privacyRules(
		privacyRule("/id", opaque), privacyRule("/identity_id", opaque),
		privacyRule("/issued_by", exact), privacyRule("/issued_at", opaque),
	)
	identityCreated := privacyRules(
		privacyRule("/id", opaque), privacyRule("/kind", opaque),
		privacyRule("/name", token), privacyRule("/owner_id", opaque),
		privacyRule("/issuer_id", opaque), privacyRule("/attributes", clear),
	)
	identityTransitionV1 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
	)
	identityTransitionV2 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
		privacyRule("/idempotency_key", opaque),
	)
	identityTransitionV3 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
		privacyRule("/idempotency_key", opaque), privacyRule("/subject_csr_pem", opaque),
		privacyRule("/side_effect/destination", opaque),
		privacyRule("/side_effect/idempotency_key", opaque),
		privacyRule("/side_effect/payload", nestedJSON),
		privacyRule("/side_effect/required_agent_role", opaque),
	)
	identityTransitionV4 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
		privacyRule("/idempotency_key", opaque), privacyRule("/subject_csr_pem", opaque),
		privacyRule("/side_effect/destination", opaque),
		privacyRule("/side_effect/idempotency_key", opaque),
		privacyRule("/side_effect/payload", opaque),
		privacyRule("/side_effect/required_agent_role", opaque),
		privacyRule("/approval/request_id", opaque),
		privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact),
		privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque),
		privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque),
		privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque),
		privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear),
		privacyRule("/approval/evidence_refs/*", clear),
		privacyRule("/approval/issuance/profile_name", opaque),
		privacyRule("/approval/issuance/profile_id", opaque),
		privacyRule("/approval/issuance/profile_version", opaque),
		privacyRule("/approval/issuance/profile_spec_digest", opaque),
		privacyRule("/approval/issuance/requested_ttl_seconds", opaque),
		privacyRule("/approval/issuance/effective_ttl_seconds", opaque),
	)
	identityTransitionV5 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
		privacyRule("/idempotency_key", opaque), privacyRule("/subject_csr_pem", opaque),
		privacyRule("/side_effect/destination", opaque),
		privacyRule("/side_effect/idempotency_key", opaque),
		privacyRule("/side_effect/payload", opaque),
		privacyRule("/side_effect/required_agent_role", opaque),
		privacyRule("/issuance/profile_name", opaque),
		privacyRule("/issuance/profile_id", opaque),
		privacyRule("/issuance/profile_version", opaque),
		privacyRule("/issuance/profile_spec_digest", opaque),
		privacyRule("/issuance/requested_ttl_seconds", opaque),
		privacyRule("/issuance/effective_ttl_seconds", opaque),
	)
	identityTransitionV6 := privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/from", opaque),
		privacyRule("/to", opaque), privacyRule("/reason", clear),
		privacyRule("/idempotency_key", opaque), privacyRule("/subject_csr_pem", opaque),
		privacyRule("/side_effect/destination", opaque),
		privacyRule("/side_effect/idempotency_key", opaque),
		privacyRule("/side_effect/payload", opaque),
		privacyRule("/side_effect/required_agent_role", opaque),
		privacyRule("/ownership_readiness/mode", opaque),
		privacyRule("/ownership_readiness/identity_id", opaque),
		privacyRule("/ownership_readiness/owner_id", opaque),
		privacyRule("/ownership_readiness/owner_model_digest", opaque),
		privacyRule("/ownership_readiness/attested_by", exact),
		privacyRule("/ownership_readiness/verified_at", opaque),
		privacyRule("/ownership_readiness/attestation_due_at", opaque),
		privacyRule("/ownership_readiness/exception_id", opaque),
		privacyRule("/ownership_readiness/exception_reason", clear),
		privacyRule("/ownership_readiness/exception_granted_by", exact),
		privacyRule("/ownership_readiness/exception_granted_at", opaque),
		privacyRule("/ownership_readiness/exception_expires_at", opaque),
		privacyRule("/ownership_readiness/lapse_reason", opaque),
		privacyRule("/ownership_readiness/evaluated_at", opaque),
	)
	identityTransitionV7Rules := append([]events.PrivacyFieldRule(nil), identityTransitionV6.Rules...)
	identityTransitionV7Rules = append(identityTransitionV7Rules,
		privacyRule("/side_effect/completed", opaque))
	identityTransitionV7 := privacyRules(identityTransitionV7Rules...)
	identityTransitionV8Rules := append([]events.PrivacyFieldRule(nil), identityTransitionV4.Rules...)
	identityTransitionV8Rules = append(identityTransitionV8Rules,
		privacyRule("/compromise_containment/target_id", opaque),
		privacyRule("/compromise_containment/target_revision", opaque),
		privacyRule("/compromise_containment/identity_id", opaque),
		privacyRule("/compromise_containment/expected_fingerprint", opaque),
		privacyRule("/compromise_containment/required_agent_id", opaque),
		privacyRule("/compromise_containment/connector", opaque),
		privacyRule("/compromise_containment/target", token),
		privacyRule("/compromise_containment/reason", clear),
		privacyRule("/compromise_containment/requested_by", exact),
		privacyRule("/compromise_containment/idempotency_key", opaque),
		privacyRule("/compromise_containment/outbox_id", opaque),
		privacyRule("/compromise_containment/receipt_id", opaque))
	identityTransitionV8 := privacyRules(identityTransitionV8Rules...)
	identityTransitionCovered := privacyRules(append(append([]events.PrivacyFieldRule(nil), identityTransitionV4.Rules...),
		privacyRule("/approval_covered_by/issuance_request_id", opaque),
		privacyRule("/approval_covered_by/decided_by", exact),
		privacyRule("/approval_covered_by/decided_at", opaque),
		privacyRule("/approval_covered_by/single_operator", opaque))...)
	agentHeartbeat := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/version", opaque), privacyRule("/status", opaque),
		privacyRule("/cert_serial", opaque), privacyRule("/roles", opaque),
		privacyRule("/workload_api_served", opaque),
		privacyRule("/workload_api_svids", opaque),
		privacyRule("/enrollment_proxy/serving", opaque),
		privacyRule("/enrollment_proxy/segment", opaque),
		privacyRule("/enrollment_proxy/public_url", opaque),
		privacyRule("/enrollment_proxy/healthy_upstreams", opaque),
		privacyRule("/enrollment_proxy/unhealthy_upstreams", opaque),
		privacyRule("/enrollment_proxy/unknown_upstreams", opaque),
		privacyRule("/enrollment_proxy/upstream_failures", opaque),
		privacyRule("/enrollment_proxy/forwarded_requests", opaque),
		privacyRule("/enrollment_proxy/refused_requests", opaque),
		privacyRule("/enrollment_proxy/last_forwarded_at", opaque),
		privacyRule("/enrollment_proxy/last_failover_at", opaque),
		privacyRule("/relay_plugins/plugins/*/name", opaque),
		privacyRule("/relay_plugins/plugins/*/digest", opaque),
		privacyRule("/relay_plugins/plugins/*/publisher", opaque),
		privacyRule("/relay_plugins/plugins/*/execution_context", opaque),
		privacyRule("/relay_plugins/plugins/*/grants/*/capability", opaque),
		privacyRule("/relay_plugins/plugins/*/grants/*/constraints/*", opaque),
		privacyRule("/relay_plugins/issued_at_unix", opaque),
		privacyRule("/relay_plugins/signature", opaque),
		privacyRule("/relay_plugins/statement", opaque),
		privacyRule("/relay_plugins/signer_fingerprint", opaque),
		privacyRule("/revocation_caches/entries/*/cache_id", opaque),
		privacyRule("/revocation_caches/entries/*/segment", opaque),
		privacyRule("/revocation_caches/entries/*/protocol", opaque),
		privacyRule("/revocation_caches/entries/*/issuer_fingerprint", opaque),
		privacyRule("/revocation_caches/entries/*/local_path", opaque),
		privacyRule("/revocation_caches/entries/*/status", opaque),
		privacyRule("/revocation_caches/entries/*/detail_code", opaque),
		privacyRule("/revocation_caches/entries/*/cached_responses", opaque),
		privacyRule("/revocation_caches/entries/*/fresh", opaque),
		privacyRule("/revocation_caches/entries/*/signature_verified", opaque),
		privacyRule("/revocation_caches/entries/*/this_update_unix", opaque),
		privacyRule("/revocation_caches/entries/*/next_update_unix", opaque),
		privacyRule("/revocation_caches/entries/*/last_validated_at_unix", opaque),
		privacyRule("/revocation_caches/entries/*/served_requests", opaque),
		privacyRule("/revocation_caches/entries/*/refused_requests", opaque),
		privacyRule("/revocation_caches/issued_at_unix", opaque),
		privacyRule("/revocation_caches/signature", opaque),
		privacyRule("/revocation_caches/statement", opaque),
		privacyRule("/revocation_caches/signer_fingerprint", opaque),
		privacyRule("/executors/version", opaque),
		privacyRule("/executors/kinds/*/kind", opaque),
		privacyRule("/executors/kinds/*/connectors/*", opaque),
		privacyRule("/executors/kinds/*/missing_flags/*", opaque),
		privacyRule("/executors/host_tls_probe", opaque),
		privacyRule("/executors/host_profile_error", opaque),
		privacyRule("/executors/pending_report_error", opaque),
		privacyRule("/executors/host_roots/*", opaque),
		privacyRule("/executors/relay_ca_bundle/sha256", opaque),
		privacyRule("/executors/relay_ca_bundle/loaded_at", opaque),
		privacyRule("/executors/relay_ca_bundle/error", opaque),
		privacyRule("/ssh_krl/receipt/krl_tenant_id", opaque),
		privacyRule("/ssh_krl/receipt/installed_version", opaque),
		privacyRule("/ssh_krl/receipt/installed_sha256", opaque),
		privacyRule("/ssh_krl/receipt/outcome", opaque),
		privacyRule("/ssh_krl/receipt/fetched_version", opaque),
		privacyRule("/ssh_krl/receipt/fetched_sha256", opaque),
		privacyRule("/ssh_krl/receipt/dropped_serials", opaque),
		privacyRule("/ssh_krl/receipt/dropped_key_ids", opaque),
		privacyRule("/ssh_krl/receipt/dropped_keys", opaque),
		privacyRule("/ssh_krl/receipt/dropped_key_hashes", opaque),
		privacyRule("/ssh_krl/receipt/checked_at_unix", opaque),
		privacyRule("/ssh_krl/receipt/installed_at_unix", opaque),
		privacyRule("/ssh_krl/receipt/poll_every_seconds", opaque),
		privacyRule("/ssh_krl/issued_at_unix", opaque),
		privacyRule("/ssh_krl/signature", opaque),
		privacyRule("/ssh_krl/statement", opaque),
		privacyRule("/ssh_krl/signer_fingerprint", opaque),
		privacyRule("/agent_time_unix_ms", opaque),
	)
	agentCertEnrolled := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/serial", opaque), privacyRule("/fingerprint", opaque),
		privacyRule("/not_after", opaque),
	)
	agentCertRenewed := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/old_serial", opaque), privacyRule("/new_serial", opaque),
	)
	agentCertRenewedRoles := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/old_serial", opaque), privacyRule("/new_serial", opaque),
		privacyRule("/roles", opaque), privacyRule("/role_grant_event_id", opaque),
	)
	agentCertRenewedBinding := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/old_serial", opaque), privacyRule("/new_serial", opaque),
		privacyRule("/old_fingerprint", opaque), privacyRule("/old_not_after", opaque),
		privacyRule("/new_fingerprint", opaque), privacyRule("/not_after", opaque),
		privacyRule("/roles", opaque), privacyRule("/role_grant_event_id", opaque),
	)
	agentRolesGranted := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/roles", opaque), privacyRule("/reason", clear),
		privacyRule("/granted_by", exact),
	)
	kmipClientRegistered := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", clear),
		privacyRule("/enrollment_hash", opaque), privacyRule("/enrollment_expires_at", opaque),
		privacyRule("/registered_by", exact),
	)
	kmipClientEnrollmentIssued := privacyRules(
		privacyRule("/id", opaque), privacyRule("/enrollment_hash", opaque),
		privacyRule("/enrollment_expires_at", opaque), privacyRule("/issued_by", exact),
	)
	kmipClientEnrolled := privacyRules(
		privacyRule("/id", opaque), privacyRule("/fingerprint", opaque),
		privacyRule("/subject", clear), privacyRule("/not_after", opaque),
	)
	kmipClientRemoved := privacyRules(privacyRule("/id", opaque), privacyRule("/removed_by", exact))
	agentCertRevoked := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/serial", opaque), privacyRule("/fingerprint", opaque),
		privacyRule("/reason", clear), privacyRule("/revoked_at", opaque),
	)
	agentOffboarded := privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact),
		privacyRule("/reason", clear), privacyRule("/offboarded_by", exact),
	)
	profileV2 := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", opaque),
		privacyRule("/version", opaque), privacyRule("/spec", opaque),
		privacyRule("/active", opaque), privacyRule("/created_by", exact),
		privacyRule("/approval_request_id", opaque),
	)
	discoverySource := privacyRules(
		privacyRule("/id", opaque), privacyRule("/kind", opaque),
		privacyRule("/name", opaque), privacyRule("/config", jsonID),
		privacyRule("/preparation_authorized", opaque),
	)
	discoverySegment := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", token),
		privacyRule("/ranges", opaque), privacyRule("/staleness_hours", opaque),
		privacyRule("/excluded", opaque), privacyRule("/exclusion_reason", clear),
	)
	discoveryRunQueued := privacyRules(
		privacyRule("/id", opaque), privacyRule("/source_id", opaque),
		privacyRule("/job_kind", opaque),
		privacyRule("/schedule_id", opaque), privacyRule("/dry_run", opaque),
		privacyRule("/requested_by", exact),
		privacyRule("/execution", opaque), privacyRule("/mode", opaque),
		privacyRule("/targets", opaque), privacyRule("/allow_rfc1918", opaque),
		privacyRule("/allow_loopback", opaque), privacyRule("/allow_reserved_ranges", opaque),
		privacyRule("/segment", opaque), privacyRule("/required_agent_role", opaque),
		privacyRule("/required_agent_id", opaque), privacyRule("/url", opaque),
		privacyRule("/configuration_dn", token), privacyRule("/bind_dn", token),
		privacyRule("/password_ref", token), privacyRule("/insecure_skip_verify", opaque),
	)
	apiTokenCreated := privacyRules(
		privacyRule("/id", opaque), privacyRule("/token_hash", opaque),
		privacyRule("/subject", exact), privacyRule("/scopes", opaque),
		privacyRule("/expires_at", opaque), privacyRule("/origin", opaque),
		privacyRule("/tenant_claimed", opaque),
		privacyRule("/made_on_host_by", exact), privacyRule("/made_on_host", clear),
		privacyRule("/authority_id", opaque), privacyRule("/profile_name", clear),
		privacyRule("/owner_id", opaque),
	)
	apiTokenRevoked := privacyRules(
		privacyRule("/id", opaque), privacyRule("/reason", clear),
		privacyRule("/revoked_by", exact),
	)
	honeyTokenCreated := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", clear),
		privacyRule("/placement", clear), privacyRule("/token_hash", opaque), privacyRule("/secret_name", opaque),
		privacyRule("/db_provider_id", opaque), privacyRule("/db_lease_id", opaque), privacyRule("/db_role", opaque),
		privacyRule("/file_host", clear), privacyRule("/file_path", clear), privacyRule("/file_key_fingerprint", opaque),
		privacyRule("/k8s_cluster", clear), privacyRule("/k8s_namespace", clear),
		privacyRule("/k8s_service_account", clear), privacyRule("/k8s_secret", clear),
	)
	honeyTokenTriggered := privacyRules(
		privacyRule("/id", opaque), privacyRule("/method", opaque),
		privacyRule("/path", clear), privacyRule("/reader", exact),
	)
	honeyTokenRevoked := privacyRules(privacyRule("/id", opaque))
	honeyTokenWatchGapOpened := privacyRules(privacyRule("/id", opaque), privacyRule("/reason", opaque), privacyRule("/since", opaque),
		privacyRule("/stats_reset_at", opaque))
	honeyTokenWatchGapClosed := privacyRules(privacyRule("/id", opaque))
	awsHoneyTokenCreated := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", clear),
		privacyRule("/placement", clear), privacyRule("/account_config_id", opaque),
		privacyRule("/account_id", opaque), privacyRule("/access_key_id", opaque),
		privacyRule("/lease_id", opaque), privacyRule("/regions", opaque),
		privacyRule("/poll_interval_seconds", opaque),
	)
	awsHoneyScanPage := privacyRules(
		privacyRule("/honey_id", opaque), privacyRule("/region", opaque),
		privacyRule("/cycle", opaque), privacyRule("/page", opaque),
		privacyRule("/window_start", opaque), privacyRule("/window_end", opaque),
		privacyRule("/request_token", opaque), privacyRule("/next_token", opaque),
		privacyRule("/gap_since", opaque),
		privacyRule("/uses/*/event_id", opaque),
		privacyRule("/uses/*/region", opaque),
		privacyRule("/uses/*/event_source", opaque),
		privacyRule("/uses/*/event_name", opaque),
		privacyRule("/uses/*/source_ip_address", clear),
		privacyRule("/uses/*/user_agent", clear),
		privacyRule("/uses/*/error_code", opaque),
		privacyRule("/uses/*/event_time", opaque),
		privacyRule("/uses/*/detected_at", opaque),
	)
	// N4: a trail log file the decoy monitor read and the decoy uses in it.
	awsHoneyTrailObjectScanned := privacyRules(
		privacyRule("/account_config_id", opaque), privacyRule("/object_key", opaque),
		privacyRule("/size_bytes", opaque), privacyRule("/records", opaque),
		privacyRule("/uses_total", opaque), privacyRule("/refused", opaque),
		privacyRule("/uses/*/honey_id", opaque),
		privacyRule("/uses/*/event_id", opaque),
		privacyRule("/uses/*/account_id", opaque),
		privacyRule("/uses/*/recipient_account_id", opaque),
		privacyRule("/uses/*/region", opaque),
		privacyRule("/uses/*/event_source", opaque),
		privacyRule("/uses/*/event_name", opaque),
		privacyRule("/uses/*/event_category", opaque),
		privacyRule("/uses/*/source_ip_address", clear),
		privacyRule("/uses/*/user_agent", clear),
		privacyRule("/uses/*/error_code", opaque),
		privacyRule("/uses/*/event_time", opaque),
	)
	awsHoneyTokenRearmed := privacyRules(privacyRule("/id", opaque))
	pamTemplateSaved := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", clear), privacyRule("/reason", clear),
		privacyRule("/required_approvals", opaque), privacyRule("/max_ttl_seconds", opaque), privacyRule("/revision", opaque),
		privacyRule("/require_recording", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
	)
	pamSessionStarted := privacyRules(
		privacyRule("/id", opaque), privacyRule("/target_type", opaque),
		privacyRule("/target_id", opaque), privacyRule("/role", opaque),
		privacyRule("/status", opaque), privacyRule("/subject", exact),
		privacyRule("/requested_by", exact), privacyRule("/reason", clear),
		privacyRule("/attestation_id", opaque), privacyRule("/backend_ref", opaque),
		privacyRule("/attestation", clear),
		privacyRule("/ssh_key_id", opaque), privacyRule("/ssh_serial", opaque),
		privacyRule("/idempotency_key", opaque), privacyRule("/audit", clear),
		privacyRule("/started_at", opaque), privacyRule("/expires_at", opaque), privacyRule("/approval_request_id", opaque),
		privacyRule("/delivery", opaque), privacyRule("/gateway_agent_id", opaque), privacyRule("/gateway_ticket_digest", opaque),
		privacyRule("/ssh_principal", exact),
	)
	pamSessionActivationRequested := privacyRules(
		privacyRule("/id", opaque), privacyRule("/request_id", opaque),
		privacyRule("/target_type", opaque),
		privacyRule("/command_digest", opaque), privacyRule("/idempotency_key", opaque),
		privacyRule("/ttl_seconds", opaque),
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs/*", clear),
		privacyRule("/approval/issuance", opaque),
	)
	pamSessionExpired := privacyRules(
		privacyRule("/id", opaque), privacyRule("/ended_at", opaque),
		privacyRule("/reason", clear),
	)
	pamSessionRevocationRequested := privacyRules(
		privacyRule("/id", opaque), privacyRule("/requested_by", exact),
		privacyRule("/reason", clear), privacyRule("/requested_at", opaque),
		privacyRule("/idempotency_key", opaque),
		privacyRule("/ssh_serial", opaque), privacyRule("/ssh_key_id", opaque),
	)
	pamSessionRevocationFailed := privacyRules(
		privacyRule("/id", opaque), privacyRule("/idempotency_key", opaque),
		privacyRule("/failure", opaque), privacyRule("/failed_at", opaque),
	)
	pamSessionRevoked := privacyRules(
		privacyRule("/id", opaque), privacyRule("/ended_at", opaque),
	)
	accessReviewCampaign := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", token),
		privacyRule("/scope", opaque), privacyRule("/reviewer_subject", exact),
		privacyRule("/requested_by", exact), privacyRule("/due_at", opaque),
		// An item can be about a person, name approvers, or hold them in its evidence.
		privacyRule("/items/*/item_id", opaque), privacyRule("/items/*/nhi_id", token),
		privacyRule("/items/*/nhi_kind", opaque), privacyRule("/items/*/display_name", token),
		privacyRule("/items/*/owner_ref", token), privacyRule("/items/*/resource", token),
		privacyRule("/items/*/entitlement", token), privacyRule("/items/*/risk", opaque),
		privacyRule("/items/*/evidence_refs/*", token), privacyRule("/sole_operator", opaque),
	)
	accessReviewDecision := privacyRules(
		privacyRule("/campaign_id", opaque), privacyRule("/item_id", opaque),
		privacyRule("/decision", opaque), privacyRule("/reviewer_subject", exact),
		privacyRule("/reason", clear), privacyRule("/decision_evidence_refs/*", clear),
		privacyRule("/decided_at", opaque), privacyRule("/next_review_at", opaque),
		privacyRule("/sole_operator", opaque),
	)
	accessChangeRequest := privacyRules(
		privacyRule("/id", opaque), privacyRule("/requested_action", opaque),
		privacyRule("/requester_subject", exact), privacyRule("/nhi_id", opaque),
		privacyRule("/nhi_kind", opaque), privacyRule("/display_name", opaque),
		privacyRule("/owner_ref", opaque), privacyRule("/resource", opaque),
		privacyRule("/entitlement", opaque), privacyRule("/change_ref", opaque),
		privacyRule("/change_system", opaque), privacyRule("/change_url", opaque),
		privacyRule("/risk", opaque), privacyRule("/reason", clear),
		privacyRule("/evidence_refs/*", clear), privacyRule("/required_approvals", opaque),
	)
	accessChangeDecision := privacyRules(
		privacyRule("/request_id", opaque), privacyRule("/decision", opaque),
		privacyRule("/approver_subject", exact), privacyRule("/reason", clear),
		privacyRule("/decision_evidence_refs/*", clear), privacyRule("/decided_at", opaque),
		privacyRule("/sole_operator", opaque),
	)
	complianceSchedule := privacyRules(
		privacyRule("/id", opaque), privacyRule("/framework", opaque),
		privacyRule("/name", opaque), privacyRule("/report_type", opaque),
		privacyRule("/interval_seconds", opaque), privacyRule("/enabled", opaque),
		privacyRule("/delivery", opaque), privacyRule("/recipient_ref", exact),
		privacyRule("/dispatch/channels/*", opaque), privacyRule("/dispatch/ticket/provider", opaque),
		privacyRule("/dispatch/ticket/instance_url", opaque), privacyRule("/dispatch/ticket/table", opaque),
		privacyRule("/dispatch/ticket/token_ref", opaque), privacyRule("/run_now", opaque),
	)
	complianceRun := privacyRules(
		privacyRule("/id", opaque), privacyRule("/schedule_id", opaque),
		privacyRule("/due_at", opaque), privacyRule("/framework", opaque),
		privacyRule("/report_type", opaque), privacyRule("/status", opaque),
		privacyRule("/retry_generation", opaque), privacyRule("/attempt", opaque),
		privacyRule("/next_attempt_at", opaque),
		privacyRule("/error_code", opaque), privacyRule("/artifact_ref", opaque),
		privacyRule("/artifact_digest", opaque), privacyRule("/completed_at", opaque),
		privacyRule("/created_at", opaque),
		privacyRule("/dispatch/schedule_name", opaque), privacyRule("/dispatch/channels/*", opaque),
		privacyRule("/dispatch/ticket/provider", opaque), privacyRule("/dispatch/ticket/instance_url", opaque),
		privacyRule("/dispatch/ticket/table", opaque), privacyRule("/dispatch/ticket/token_ref", opaque),
		privacyRule("/dispatch/ticket_skipped", opaque),
	)
	secretRotationRunV1 := privacyRules(
		privacyRule("/schedule_id", opaque), privacyRule("/run_id", opaque),
		privacyRule("/status", opaque), privacyRule("/new_ref", opaque),
		privacyRule("/error", clear),
	)
	secretRotationRunV2 := privacyRules(
		privacyRule("/schedule_id", opaque), privacyRule("/run_id", opaque),
		privacyRule("/due_at", opaque), privacyRule("/provider", token),
		privacyRule("/key", token), privacyRule("/old_ref", opaque),
		privacyRule("/interval_seconds", opaque),
		privacyRule("/config_event_sequence", opaque),
		privacyRule("/command_key", opaque), privacyRule("/request_binding", opaque),
		privacyRule("/status", opaque), privacyRule("/new_ref", opaque),
		privacyRule("/error", clear),
	)
	secretRotationRunV3 := secretRotationRunV2
	secretRotationRunV3.Rules = append(append([]events.PrivacyFieldRule{}, secretRotationRunV2.Rules...),
		privacyRule("/tenant_registration_event_id", opaque),
		privacyRule("/tenant_registration_event_sequence", opaque),
		privacyRule("/missed_edges", opaque),
	)
	notificationThreshold := privacyRules(
		privacyRule("/subject", exact), privacyRule("/threshold_days", opaque),
		privacyRule("/channel", exact), privacyRule("/sent_at", opaque),
	)
	notificationRouting := privacyRules(
		privacyRule("/id", opaque), privacyRule("/name", opaque),
		privacyRule("/scope_kind", opaque), privacyRule("/scope_ref", exact),
		privacyRule("/channels_by_severity", opaque), privacyRule("/default_channels", opaque),
		privacyRule("/owner_ref", exact), privacyRule("/owner_email", clear),
		privacyRule("/digest_interval_seconds", opaque),
		privacyRule("/digest_timezone", opaque),
	)
	incidentExecution := privacyRules(
		privacyRule("/id", opaque), privacyRule("/compromised_identity_id", opaque),
		privacyRule("/replacement_identity_id", opaque),
		privacyRule("/connector_delivery_id", opaque), privacyRule("/status", opaque),
		privacyRule("/phase", opaque), privacyRule("/reason", clear),
		privacyRule("/blast_radius", opaque), privacyRule("/revocation_status", opaque),
		privacyRule("/evidence_bundle_format", opaque),
		privacyRule("/evidence_bundle", clear), privacyRule("/failed_targets/*", clear),
		privacyRule("/rollback_refs/*", clear), privacyRule("/idempotency_key", opaque),
		privacyRule("/created_by", exact),
	)
	incidentFleet := privacyRules(
		privacyRule("/id", opaque), privacyRule("/issuer_id", opaque),
		privacyRule("/migration_run_id", opaque), privacyRule("/replacement_authority_id", opaque),
		privacyRule("/mode", opaque), privacyRule("/plan_digest", opaque),
		privacyRule("/exact_trust_store_ids/*", opaque), privacyRule("/exact_trust_hosts/*", token),
		privacyRule("/candidate_trust_store_ids/*", opaque), privacyRule("/candidate_trust_hosts/*", token),
		privacyRule("/status", opaque), privacyRule("/phase", opaque),
		privacyRule("/reason", clear), privacyRule("/batch_size", opaque),
		privacyRule("/next_batch_index", opaque), privacyRule("/halted_reason", clear),
		privacyRule("/connector", opaque), privacyRule("/target", opaque),
		privacyRule("/graph_impact", opaque), privacyRule("/affected_identity_ids", opaque),
		privacyRule("/replacement_identity_ids", opaque),
		privacyRule("/revoked_identity_ids", opaque),
		privacyRule("/connector_delivery_ids", opaque), privacyRule("/batches", opaque),
		privacyRule("/health_gates", opaque), privacyRule("/failed_targets/*", clear),
		privacyRule("/rollback_refs/*", clear),
		privacyRule("/evidence_bundle_format", opaque),
		privacyRule("/evidence_bundle", clear), privacyRule("/idempotency_key", opaque),
		privacyRule("/created_by", exact),
	)
	remediationRun := privacyRules(
		privacyRule("/id", opaque), privacyRule("/playbook_id", opaque),
		privacyRule("/target_identity_id", opaque), privacyRule("/inventory_id", opaque),
		privacyRule("/status", opaque), privacyRule("/phase", opaque),
		privacyRule("/action", opaque), privacyRule("/reason", clear),
		privacyRule("/connector", opaque), privacyRule("/target", opaque),
		privacyRule("/outbox_id", opaque), privacyRule("/connector_delivery_id", opaque),
		privacyRule("/scope_delta", opaque), privacyRule("/evidence_refs/*", clear),
		privacyRule("/rollback_refs/*", clear), privacyRule("/idempotency_key", opaque),
		privacyRule("/request_binding", opaque), privacyRule("/initial_http_status", opaque),
		privacyRule("/initial_response", clear), privacyRule("/terminal_reason", clear),
		privacyRule("/outbox_idempotency_key", opaque), privacyRule("/created_by", exact),
	)
	revocationTargets := []events.PrivacyFieldRule{
		privacyRule("/targets/*/key", opaque), privacyRule("/targets/*/protocol", opaque),
		privacyRule("/targets/*/endpoint", opaque), privacyRule("/targets/*/issuer_subject", token),
		privacyRule("/targets/*/issuer_fingerprint", opaque), privacyRule("/targets/*/issuer_der", opaque),
		privacyRule("/targets/*/certificate_id", opaque), privacyRule("/targets/*/certificate_subject", token),
		privacyRule("/targets/*/certificate_fingerprint", opaque), privacyRule("/targets/*/certificate_serial", opaque),
		privacyRule("/targets/*/certificate_der", opaque),
	}
	revocationProbe := privacyRules(
		privacyRule("/id", opaque), privacyRule("/bucket", opaque),
		privacyRule("/batch_index", opaque), privacyRule("/batch_count", opaque),
		privacyRule("/stale_within_seconds", opaque), privacyRule("/required_agent_role", opaque),
		privacyRule("/required_agent_id", opaque), privacyRule("/endpoints/*", opaque),
		// A107: the AD CS directory binding of an LDAP batch; password_ref
		// is a reference name, never credential material.
		privacyRule("/ldap_binding/source_id", opaque), privacyRule("/ldap_binding/url", opaque),
		privacyRule("/ldap_binding/configuration_dn", opaque), privacyRule("/ldap_binding/bind_dn", token),
		privacyRule("/ldap_binding/password_ref", opaque), privacyRule("/ldap_binding/insecure_skip_verify", opaque),
		privacyRule("/issuer_der", opaque),
	)
	revocationProbe.Rules = append(revocationProbe.Rules, revocationTargets...)
	revocationObserved := privacyRules(
		privacyRule("/probe_id", opaque), privacyRule("/bucket", opaque),
		privacyRule("/batch_index", opaque), privacyRule("/batch_count", opaque),
		privacyRule("/agent_id", opaque), privacyRule("/agent_name", token),
		privacyRule("/evidence_digest", opaque),
		privacyRule("/findings/*/target_key", opaque), privacyRule("/findings/*/protocol", opaque),
		privacyRule("/findings/*/endpoint", opaque), privacyRule("/findings/*/status", opaque),
		privacyRule("/findings/*/detail_code", opaque), privacyRule("/findings/*/detail", clear),
		privacyRule("/findings/*/latency_ms", opaque), privacyRule("/findings/*/this_update", opaque),
		privacyRule("/findings/*/next_update", opaque), privacyRule("/findings/*/signature_verified", opaque),
		privacyRule("/findings/*/revoked_count", opaque), privacyRule("/findings/*/response_status", opaque),
		privacyRule("/findings/*/responder_subject", token),
	)
	revocationObserved.Rules = append(revocationObserved.Rules, revocationTargets...)
	policies := map[privacyEventPolicyKey]events.PrivacyEventPolicy{
		{EventRestoreDrillRecorded, 1}: privacyRules(
			privacyRule("/attestation_id", opaque),
			privacyRule("/evidence/schema_version", opaque),
			privacyRule("/evidence/drill_id", opaque),
			privacyRule("/evidence/scope", opaque),
			privacyRule("/evidence/attestation/outcome", opaque),
			privacyRule("/evidence/attestation/started_at", opaque),
			privacyRule("/evidence/attestation/completed_at", opaque),
			privacyRule("/evidence/attestation/backup_created_at", opaque),
			privacyRule("/evidence/attestation/postgres_tables_restored", opaque),
			privacyRule("/evidence/attestation/artifacts_restored/*", opaque),
			privacyRule("/evidence/attestation/detail", opaque),
			privacyRule("/evidence/attestation/limitations/*", opaque),
			privacyRule("/evidence/alert_reason", opaque),
			privacyRule("/evidence/signer_key_id", opaque),
			privacyRule("/evidence/signer_algorithm", opaque),
			privacyRule("/evidence/verification_jwks", opaque),
			privacyRule("/evidence/signature", opaque),
		),
		{EventOwnerCreated, 1}:                            owner,
		{EventOwnerUpdated, 1}:                            owner,
		{EventOwnerCreated, OwnerDepthEventSchemaVersion}: ownerDepth,
		{EventOwnerUpdated, OwnerDepthEventSchemaVersion}: ownerDepth,
		{EventOwnerDeleted, 1}:                            ownerDeleted,
		{EventOwnershipAttested, 1}:                       ownershipAttested,
		{EventOwnershipAssigned, 1}:                       ownershipAssigned,
		{EventOwnerReattestationRequested, 1}:             ownerReattestationRequested,
		{EventOwnershipExceptionGranted, 1}:               ownershipExceptionGranted,
		{EventOwnershipExceptionRevoked, 1}:               ownershipExceptionRevoked,
		{EventIdentityProfileChanged, 1}:                  identityProfileChanged,
		{EventOwnershipRoleAsked, 1}:                      ownershipRoleAsked,
		{EventOwnershipRoleAnswered, 1}:                   ownershipRoleAnswered,
		{EventApprovalRequested, 1}:                       approvalRequested,
		{EventPAMCommandApprovalRequested, 1}:             pamCommandApprovalPrivacy(approvalRequested),
		{EventApprovalDecisionRecorded, 1}:                approvalDecision,
		{EventApprovalStatusChanged, 1}:                   approvalStatus,
		{EventApprovalCSRAttached, 1}:                     privacyRules(privacyRule("/request_id", opaque), privacyRule("/subject_csr_pem", clear)),
		{EventApprovalSelfRefused, 1}:                     privacyRules(privacyRule("/approver", exact), privacyRule("/gate", clear), privacyRule("/names/*", token)),
		{EventIssuanceRequestOpened, 1}:                   issuanceRequestOpened,
		{EventIssuanceRequestDecided, 1}:                  issuanceRequestDecided,
		{EventIssuanceRequestPrepared, 1}:                 issuanceRequestPrepared,
		{EventIssuanceRequestIssued, 1}:                   issuanceRequestIssued,
		{EventFirstIssuanceRetryRequested, 1}: privacyRules(
			privacyRule("/vault/outbox_id", opaque), privacyRule("/vault/attempts", opaque),
			privacyRule("/vault/payload_sha256", opaque), privacyRule("/vault/evidence_sha256", opaque),
			privacyRule("/event_id", opaque), privacyRule("/identity_id", opaque),
			privacyRule("/request_key", opaque), privacyRule("/outbox_id", opaque),
			privacyRule("/original_payload_sha256", opaque), privacyRule("/attempts", opaque),
			privacyRule("/proof_kind", opaque), privacyRule("/reason", clear),
			privacyRule("/requested_at", opaque),
		),
		{EventIdentityCreated, 1}:         identityCreated,
		{EventTenantMemberUpserted, 1}:    tenantMember,
		{EventProviderAccessPolicySet, 1}: providerAccessPolicy,
		{EventProviderAccessConsented, 1}: providerAccessConsent,
		{EventControlPlaneKeygenSet, 1}:   controlPlaneKeygen,
		{EventPersonalKeysSet, 1}: privacyRules(privacyRule("/enabled", opaque), privacyRule("/max_lifetime_seconds", opaque),
			privacyRule("/sign_in_max_age_seconds", opaque), privacyRule("/assistant_keys", opaque), privacyRule("/set_by", exact), privacyRule("/set_at", opaque)),
		{EventACMECAAPolicySet, 1}:                                   acmeCAAPolicy,
		{EventSingleOperatorSet, 1}:                                  singleOperator,
		{EventProviderPermissionsSet, 1}:                             providerPermissions,
		{EventProviderWorkOpened, 1}:                                 providerWork,
		{EventProviderWorkEnded, 1}:                                  providerWork,
		{EventProviderWorkAction, 1}:                                 providerWork,
		{EventProviderHostAction, 1}:                                 providerHostAction,
		{EventSCIMWritebackRecorded, 1}:                              scimWriteback,
		{EventLDAPWritebackRecorded, 1}:                              ldapWriteback,
		{EventTenantMemberUpserted, TenantMemberSCIMSchemaVersion}:   tenantMemberSCIM,
		{EventTenantMemberOffboarded, TenantMemberSCIMSchemaVersion}: tenantMemberOffboardSCIM,
		{EventTenantMemberLoginSourceBound, 1}: privacyRules(
			privacyRule("/subject", exact), privacyRule("/source", opaque), privacyRule("/previous", opaque),
		),
		{EventTenantMemberOffboarded, 1}: privacyRules(
			privacyRule("/subject", exact), privacyRule("/reason", clear),
			privacyRule("/offboarded_by", exact), privacyRule("/revoked_token_count", opaque),
		),
		{EventAPITokenCreated, 1}:                                      apiTokenCreated,
		{EventAPITokenRevoked, 1}:                                      apiTokenRevoked,
		{EventHoneyTokenCreated, 1}:                                    honeyTokenCreated,
		{EventHoneyTokenTriggered, 1}:                                  honeyTokenTriggered,
		{EventHoneyTokenRevoked, 1}:                                    honeyTokenRevoked,
		{EventHoneyTokenWatchGapOpened, 1}:                             honeyTokenWatchGapOpened,
		{EventHoneyTokenWatchGapClosed, 1}:                             honeyTokenWatchGapClosed,
		{EventAWSHoneyTokenCreated, 1}:                                 awsHoneyTokenCreated,
		{EventAWSHoneyScanPage, 1}:                                     awsHoneyScanPage,
		{EventAWSHoneyTrailObjectScanned, 1}:                           awsHoneyTrailObjectScanned,
		{EventAWSHoneyTokenRearmed, 1}:                                 awsHoneyTokenRearmed,
		{EventPAMSessionStarted, 1}:                                    pamSessionStarted,
		{EventPAMSessionStarted, PAMCommandRulesEventSchemaVersion}:    pamCommandSessionPrivacy(pamSessionStarted),
		{EventPAMSessionStarted, PAMDatabaseGatewayStartSchemaVersion}: pamDatabaseGatewayPrivacy(pamSessionStarted),
		{EventPAMTargetRegistered, 1}: privacyRules(
			privacyRule("/allow_personal_sessions", opaque),
			privacyRule("/target_type", opaque), privacyRule("/id", opaque),
			privacyRule("/provider_id", opaque), privacyRule("/allowed_roles", opaque),
			privacyRule("/host", opaque), privacyRule("/port", opaque),
			privacyRule("/principals", opaque), privacyRule("/registered_by", exact),
			privacyRule("/gateway_agent_id", opaque), privacyRule("/gateway_address", opaque),
			privacyRule("/host_key_fingerprints", opaque), privacyRule("/account_secret", opaque),
			privacyRule("/folder", opaque),
			// A273: a web console's route, public facts.
			privacyRule("/web/url", opaque), privacyRule("/web/ca_pem", opaque), privacyRule("/web/server_name", opaque),
		),
		{EventPAMTargetUpdated, 1}: privacyRules(
			privacyRule("/allow_personal_sessions", opaque),
			privacyRule("/target_type", opaque), privacyRule("/id", opaque),
			privacyRule("/provider_id", opaque), privacyRule("/allowed_roles", opaque),
			privacyRule("/host", opaque), privacyRule("/port", opaque),
			privacyRule("/principals", opaque), privacyRule("/updated_by", exact), privacyRule("/revision", opaque),
			privacyRule("/gateway_agent_id", opaque), privacyRule("/gateway_address", opaque),
			privacyRule("/host_key_fingerprints", opaque), privacyRule("/account_secret", opaque),
			privacyRule("/folder", opaque),
			// A273: a web console's route, public facts.
			privacyRule("/web/url", opaque), privacyRule("/web/ca_pem", opaque), privacyRule("/web/server_name", opaque),
		),
		{EventPAMRecordingChunkStored, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/gateway_agent_id", opaque), privacyRule("/ord", opaque),
			privacyRule("/attempt", opaque), privacyRule("/seq", opaque), privacyRule("/object_ref", opaque),
			privacyRule("/sha256", opaque), privacyRule("/sealed_sha256", opaque), privacyRule("/chain", opaque),
			privacyRule("/size", opaque), privacyRule("/final", opaque), privacyRule("/stored_at", opaque),
		),
		{EventPAMRecordingChunkRewrapped, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/ord", opaque),
			privacyRule("/object_sha256", opaque), privacyRule("/header_hex", opaque),
			privacyRule("/operation_id", opaque),
		),
		{EventPAMRecordingSealed, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/manifest_ref", opaque), privacyRule("/manifest_sha256", opaque),
			privacyRule("/manifest_signature", opaque), privacyRule("/sealed_at", opaque), privacyRule("/final_received", opaque),
		),
		{EventPAMSessionGatewayEnded, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/ended", opaque), privacyRule("/connections", opaque),
			privacyRule("/attempt", opaque), privacyRule("/ended_at", opaque),
		),
		{EventPAMSessionAccountRotationQueued, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/provider", opaque), privacyRule("/rotation_command_id", opaque),
			privacyRule("/at", opaque),
		),
		{EventPAMRecordingLegalHold, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/hold", opaque), privacyRule("/reason", clear),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMRecordingHoldAdded, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/case_id", opaque), privacyRule("/subject", exact), privacyRule("/reason", clear),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMRecordingHoldRemoved, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/case_id", opaque), privacyRule("/subject", exact),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMRecordingDeleted, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/objects", opaque), privacyRule("/deleted_at", opaque),
		),
		// A274: a sign-in's account is an identity; everything else is a
		// protocol value.
		{EventPAMSignInsCollected, 1}: privacyRules(
			privacyRule("/source_id", opaque), privacyRule("/run_id", opaque), privacyRule("/provider_id", opaque),
			privacyRule("/collector", opaque), privacyRule("/collected_at", opaque), privacyRule("/truncated", opaque),
			privacyRule("/sign_ins/*/fingerprint", opaque), privacyRule("/sign_ins/*/account", exact),
			privacyRule("/sign_ins/*/at", opaque), privacyRule("/sign_ins/*/earliest", opaque),
			privacyRule("/sign_ins/*/source", opaque), privacyRule("/sign_ins/*/method", opaque),
			privacyRule("/sign_ins/*/key_id", opaque), privacyRule("/sign_ins/*/ref", opaque),
			privacyRule("/sign_ins/*/explained_by", opaque), privacyRule("/sign_ins/*/explained_ref", opaque),
		),
		{EventPAMSignInsPurged, 1}: privacyRules(privacyRule("/before", opaque), privacyRule("/at", opaque)),
		{EventPAMAccountHealthChecked, 1}: privacyRules(
			privacyRule("/target_type", opaque), privacyRule("/target_id", opaque), privacyRule("/provider_id", opaque),
			privacyRule("/status", opaque), privacyRule("/attempts", opaque), privacyRule("/checked_at", opaque),
			privacyRule("/refined_status", opaque),
		),
		{EventPAMTemplateSaved, 1}:                                 pamTemplateSaved,
		{EventPAMCommandBlocked, 1}:                                pamCommandDecisionPrivacy(),
		{EventPAMCommandAlerted, 1}:                                pamCommandAlertPrivacy(),
		{EventPAMCommandReviewRequested, 1}:                        pamCommandDecisionPrivacy(),
		{EventPAMCommandReviewDecided, 1}:                          pamCommandReviewPrivacy(),
		{EventPAMTemplateSaved, PAMCommandRulesEventSchemaVersion}: pamCommandTemplatePrivacy(pamTemplateSaved),

		{EventPAMAutoApprovalEvaluated, 1}: privacyRules(
			privacyRule("/request_id", opaque), privacyRule("/kind", opaque), privacyRule("/requester", exact),
			privacyRule("/base_digest", opaque), privacyRule("/target_type", opaque), privacyRule("/target_id", opaque),
			privacyRule("/folder", clear), privacyRule("/at", opaque), privacyRule("/expires_at", opaque),
			privacyRule("/facts/target", opaque), privacyRule("/facts/folder", clear), privacyRule("/facts/roles/*", exact),
			privacyRule("/facts/window", opaque), privacyRule("/facts/ticket", clear),

			privacyRule("/rule/id", opaque), privacyRule("/rule/name", clear),
			privacyRule("/rule/applies_to/*", opaque), privacyRule("/rule/target_types/*", opaque),
			privacyRule("/rule/target_ids/*", opaque), privacyRule("/rule/folders/*", clear),
			privacyRule("/rule/requester_roles/*", exact), privacyRule("/rule/window_days/*", opaque),
			privacyRule("/rule/window_start", opaque), privacyRule("/rule/window_end", opaque),
			privacyRule("/rule/time_zone", opaque), privacyRule("/rule/ticket_pattern", clear),
			privacyRule("/rule/max_ttl_seconds", opaque), privacyRule("/rule/enabled", opaque),
			privacyRule("/rule/revision", opaque), privacyRule("/rule/saved_by", exact),
			privacyRule("/rule/saved_at", opaque), privacyRule("/rule/deleted_at", opaque),

			privacyRule("/standing/approval_id", opaque), privacyRule("/standing/bundle_id", opaque),
			privacyRule("/standing/run_id", opaque), privacyRule("/standing/principal", exact),
			privacyRule("/standing/role", opaque), privacyRule("/standing/expires_at", opaque),
		),
		{EventCloudMachineChangeProposed, 1}:   privacyRules(privacyRule("/record/id", opaque), privacyRule("/record/tenant_id", opaque), privacyRule("/record/state", opaque), privacyRule("/record/approval_request_id", opaque), privacyRule("/record/intent_digest", opaque), privacyRule("/record/created_at", opaque), privacyRule("/record/updated_at", opaque), privacyRule("/record/expires_at", opaque), privacyRule("/record/requested_by", exact), privacyRule("/record/adoption/consumer", opaque), privacyRule("/record/adoption/name", opaque), privacyRule("/record/adoption/version", opaque), privacyRule("/record/adoption/event_id", opaque), privacyRule("/record/adoption/sequence", opaque), privacyRule("/record/adoption/verified_at", opaque), privacyRule("/record/adoption/subject", exact), privacyRule("/record/intent/required_approvals", opaque), privacyRule("/record/intent/replacement_role_allow_private", opaque), privacyRule("/record/intent/replacement_provider_id", opaque), privacyRule("/record/intent/replacement_provider_revision", opaque), privacyRule("/record/intent/replacement_role", opaque), privacyRule("/record/intent/replacement_role_arn", opaque), privacyRule("/record/intent/replacement_role_id", opaque), privacyRule("/record/intent/replacement_role_finding_id", opaque), privacyRule("/record/intent/replacement_role_finding_fingerprint", opaque), privacyRule("/record/intent/replacement_role_source_id", opaque), privacyRule("/record/intent/replacement_role_source_fingerprint", opaque), privacyRule("/record/intent/replacement_role_authority_fingerprint", opaque), privacyRule("/record/intent/replacement_expected_version", opaque), privacyRule("/record/intent/replacement_ttl_seconds", opaque), privacyRule("/record/intent/consumer", opaque), privacyRule("/record/intent/consumer_subject", exact), privacyRule("/record/intent/action", opaque), privacyRule("/record/intent/source_id", opaque), privacyRule("/record/intent/finding_id", opaque), privacyRule("/record/intent/finding_fingerprint", opaque), privacyRule("/record/intent/source_fingerprint", opaque), privacyRule("/record/intent/principal_arn", opaque), privacyRule("/record/intent/principal_id", opaque), privacyRule("/record/intent/principal_kind", opaque), privacyRule("/record/intent/region", opaque), privacyRule("/record/intent/ca_pem", opaque), privacyRule("/record/intent/allow_private_endpoint", opaque), privacyRule("/record/intent/access_key_id", opaque), privacyRule("/record/intent/policy_name", opaque), privacyRule("/record/intent/policy_sha256", opaque), privacyRule("/record/intent/principal_name", clear), privacyRule("/record/intent/endpoint", clear), privacyRule("/record/intent/private_egress_cidrs/*", clear), privacyRule("/record/intent/writer_session_file_ref", clear), privacyRule("/record/intent/reason", clear), privacyRule("/record/intent/policy_document", nestedJSON), privacyRule("/record/result/effect_uncertain", opaque), privacyRule("/record/result/replacement_command_id", opaque), privacyRule("/record/result/replacement_lease_id", opaque), privacyRule("/record/result/replacement_version", opaque), privacyRule("/record/result/replacement_expires_at", opaque), privacyRule("/record/result/replacement_native_role_id", opaque), privacyRule("/record/result/preparation_phase", opaque), privacyRule("/record/result/key_absent", opaque), privacyRule("/record/result/policy_matches", opaque), privacyRule("/record/result/postcondition", opaque), privacyRule("/record/result/checked_at", opaque), privacyRule("/record/result/error", clear)),
		{EventCloudMachineChangeProgressed, 1}: privacyRules(privacyRule("/id", opaque), privacyRule("/state", opaque), privacyRule("/at", opaque), privacyRule("/result/effect_uncertain", opaque), privacyRule("/result/replacement_command_id", opaque), privacyRule("/result/replacement_lease_id", opaque), privacyRule("/result/replacement_version", opaque), privacyRule("/result/replacement_expires_at", opaque), privacyRule("/result/replacement_native_role_id", opaque), privacyRule("/result/preparation_phase", opaque), privacyRule("/result/key_absent", opaque), privacyRule("/result/policy_matches", opaque), privacyRule("/result/postcondition", opaque), privacyRule("/result/checked_at", opaque), privacyRule("/result/error", clear), privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque), privacyRule("/approval/resource_kind", opaque), privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque), privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque), privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque), privacyRule("/approval/issuance", opaque), privacyRule("/approval/requester", exact), privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs", clear)),
		{EventPAMAutoApprovalRuleSaved, 1}: privacyRules(
			privacyRule("/rule/id", opaque), privacyRule("/rule/name", clear),
			privacyRule("/rule/applies_to/*", opaque), privacyRule("/rule/target_types/*", opaque),
			privacyRule("/rule/target_ids/*", opaque), privacyRule("/rule/folders/*", clear),
			privacyRule("/rule/requester_roles/*", exact), privacyRule("/rule/window_days/*", opaque),
			privacyRule("/rule/window_start", opaque), privacyRule("/rule/window_end", opaque),
			privacyRule("/rule/time_zone", opaque), privacyRule("/rule/ticket_pattern", clear),
			privacyRule("/rule/max_ttl_seconds", opaque), privacyRule("/rule/enabled", opaque),
			privacyRule("/rule/revision", opaque), privacyRule("/rule/saved_by", exact),
			privacyRule("/rule/saved_at", opaque), privacyRule("/rule/deleted_at", opaque),
		),
		{EventPAMAutoApprovalRuleDeleted, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/revision", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMAutoApprovalApplied, 1}: privacyRules(
			privacyRule("/rule_id", opaque), privacyRule("/rule_name", clear), privacyRule("/rule_revision", opaque),
			privacyRule("/approval_request_id", opaque), privacyRule("/intent_digest", opaque), privacyRule("/kind", opaque),
			privacyRule("/target_type", opaque), privacyRule("/target_id", opaque), privacyRule("/folder", clear),
			privacyRule("/requester", exact), privacyRule("/matched_roles/*", exact), privacyRule("/window", opaque),
			privacyRule("/ticket", clear), privacyRule("/at", opaque),
		),
		{EventPAMFolderSaved, 1}: privacyRules(
			privacyRule("/name", clear), privacyRule("/template_id", opaque), privacyRule("/description", clear),
			privacyRule("/revision", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMFolderDeleted, 1}: privacyRules(
			privacyRule("/name", clear), privacyRule("/revision", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		// A278: gateway pools name gateway agents and their addresses.
		{EventPAMGatewayPoolSaved, 1}: privacyRules(
			privacyRule("/name", clear), privacyRule("/members/*/agent_id", opaque), privacyRule("/members/*/address", opaque),
			privacyRule("/members/*/draining", opaque), privacyRule("/revision", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMGatewayPoolDeleted, 1}: privacyRules(
			privacyRule("/name", clear), privacyRule("/revision", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMTargetFolderSet, 1}: privacyRules(
			privacyRule("/target_type", opaque), privacyRule("/id", opaque), privacyRule("/folder", clear), privacyRule("/previous", clear),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMTemplateDeleted, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMEmergencyRespondersSet, 1}: privacyRules(
			privacyRule("/subjects/*", exact), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMEmergencyResponderRemoved, 1}: privacyRules(
			privacyRule("/subject", exact), privacyRule("/actor", exact), privacyRule("/reason", clear), privacyRule("/at", opaque),
		),
		{EventPAMEmergencyFailed, 1}: privacyRules(
			privacyRule("/session_id", opaque), privacyRule("/failure", clear), privacyRule("/at", opaque),
		),
		{EventPAMEmergencyOpened, 1}: privacyRules(
			privacyRule("/session_id", opaque), privacyRule("/responder", exact), privacyRule("/reason", clear),
			privacyRule("/target_type", opaque), privacyRule("/target_id", opaque), privacyRule("/role", opaque),
			privacyRule("/opened_at", opaque), privacyRule("/expires_at", opaque), privacyRule("/notified_approvers/*", exact),
		),
		{EventPAMEmergencyReviewed, 1}: privacyRules(
			privacyRule("/session_id", opaque), privacyRule("/reviewer", exact), privacyRule("/outcome", opaque),
			privacyRule("/notes", clear), privacyRule("/at", opaque),
		),
		{EventPAMDiscoverySourceSaved, 1}: privacyRules(
			privacyRule("/provider_id", opaque), privacyRule("/provider_type", opaque), privacyRule("/interval_seconds", opaque),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMDiscoverySourceDeleted, 1}: privacyRules(
			privacyRule("/provider_id", opaque), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		// The accounts are the target's own (local users, database roles),
		// not trstctl principals: their names are opaque values here.
		{EventPAMDiscoveryImported, 1}: privacyRules(
			privacyRule("/request_id", opaque), privacyRule("/folder", clear), privacyRule("/template_id", opaque),
			privacyRule("/reason", clear), privacyRule("/accounts/*/id", opaque), privacyRule("/accounts/*/provider_id", opaque),
			privacyRule("/accounts/*/key", opaque), privacyRule("/accounts/*/name", opaque), privacyRule("/accounts/*/kind", opaque),
			privacyRule("/accounts/*/privileges/*", opaque),
			privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
			privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
			privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
			privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
			privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
			privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs/*", clear),
			privacyRule("/approval/issuance", opaque),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMCheckoutRevealed, 1}: privacyRules(
			privacyRule("/request_id", opaque), privacyRule("/target_type", opaque), privacyRule("/target_id", opaque),
			privacyRule("/provider_id", opaque), privacyRule("/account_secret", opaque), privacyRule("/secret_version", opaque),
			privacyRule("/reason", clear),
			privacyRule("/expires_at", opaque),
			privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
			privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
			privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
			privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
			privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
			privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs/*", clear),
			privacyRule("/approval/issuance", opaque),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMCheckoutEmergencyReleased, 1}: privacyRules(
			privacyRule("/request_id", opaque), privacyRule("/target_type", opaque), privacyRule("/target_id", opaque),
			privacyRule("/provider_id", opaque), privacyRule("/account_secret", opaque), privacyRule("/secret_version", opaque),
			privacyRule("/reason", clear), privacyRule("/expires_at", opaque),
			privacyRule("/responder", exact), privacyRule("/at", opaque),
		),
		{EventPAMCheckoutEnded, 1}: privacyRules(
			privacyRule("/request_id", opaque), privacyRule("/status", opaque), privacyRule("/rotation_command_id", opaque),
			privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMDiscoveryDismissed, 1}: privacyRules(
			privacyRule("/account_id", opaque), privacyRule("/provider_id", opaque), privacyRule("/key", opaque),
			privacyRule("/reason", clear), privacyRule("/actor", exact), privacyRule("/at", opaque),
		),
		{EventPAMDiscoveryRunCompleted, 1}: privacyRules(
			privacyRule("/run_id", opaque), privacyRule("/provider_id", opaque), privacyRule("/status", opaque),
			privacyRule("/failure", opaque), privacyRule("/requested_by", exact), privacyRule("/started_at", opaque),
			privacyRule("/finished_at", opaque), privacyRule("/accounts/*/key", opaque), privacyRule("/accounts/*/name", opaque),
			privacyRule("/accounts/*/kind", opaque), privacyRule("/accounts/*/privileges/*", opaque),
			privacyRule("/accounts/*/disabled", opaque), privacyRule("/accounts/*/details/*", opaque),
		),
		{EventPAMRecordingRead, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/actor", exact), privacyRule("/mode", opaque), privacyRule("/at", opaque),
		),
		{EventPAMAccountFlagged, 1}: privacyRules(
			privacyRule("/target_type", opaque), privacyRule("/target_id", opaque), privacyRule("/reasons/*", opaque),
			privacyRule("/detail", clear), privacyRule("/owner_id", opaque), privacyRule("/last_used_at", opaque), privacyRule("/at", opaque),
		),
		{EventPAMAccountFlagCleared, 1}: privacyRules(
			privacyRule("/target_type", opaque), privacyRule("/target_id", opaque), privacyRule("/at", opaque),
		),
		{EventPAMAccountFlagActioned, 1}: pamAccountFlagActionedPrivacy(),
		{EventPAMRecordingSearched, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/actor", exact), privacyRule("/query", clear), privacyRule("/since", opaque),
			privacyRule("/until", opaque), privacyRule("/target_type", opaque), privacyRule("/target_id", opaque),
			privacyRule("/sessions_searched", opaque), privacyRule("/matches", opaque), privacyRule("/matched_sessions/*", opaque),
			privacyRule("/truncated", opaque), privacyRule("/at", opaque),
		),
		{EventPAMTargetDisabled, 1}: privacyRules(
			privacyRule("/target_type", opaque), privacyRule("/id", opaque),
			privacyRule("/disabled_by", exact), privacyRule("/reason", clear),
		),
		{EventPAMSessionActivationRequested, 1}: pamSessionActivationRequested,
		{EventPAMSessionActivationRepeated, 1}:  pamSessionActivationRequested,
		{EventPAMSSHSigningRecoveryRequested, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/key_id", opaque),
			privacyRule("/reason", clear),
		),
		{EventPAMSessionActivationReleased, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/request_id", opaque),
			privacyRule("/activation_event_id", opaque), privacyRule("/approval_request_id", opaque),
			privacyRule("/cause", clear),
		),
		{EventPAMSessionTargetCleanup, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/lease_id", opaque), privacyRule("/status", clear),
		),
		{EventPAMSSHSigningRecovered, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/key_id", opaque),
			privacyRule("/reason", clear),
		),
		{EventPAMSessionExpired, 1}:                                       pamSessionExpired,
		{EventPAMSessionRevocationRequested, 1}:                           pamSessionRevocationRequested,
		{EventPAMSessionRevocationFailed, 1}:                              pamSessionRevocationFailed,
		{EventPAMSessionRevoked, 1}:                                       pamSessionRevoked,
		{EventAgentHeartbeat, 1}:                                          agentHeartbeat,
		{EventAgentHeartbeat, AgentHeartbeatPluginCensusSchemaVersion}:    agentHeartbeat,
		{EventAgentHeartbeat, AgentHeartbeatRevocationCacheSchemaVersion}: agentHeartbeat,
		{EventAgentHeartbeat, AgentHeartbeatExecutorCensusSchemaVersion}:  agentHeartbeat,
		{EventAgentHeartbeat, AgentHeartbeatSSHKRLSchemaVersion}:          agentHeartbeat,
		{EventAgentHeartbeat, AgentHeartbeatClockSchemaVersion}:           agentHeartbeat,
		{EventAgentCertEnrolled, 1}:                                       agentCertEnrolled,
		{EventAgentCertEnrolled, AgentCertEnrolledPublicIDsSchemaVersion}: agentCertEnrolled,
		{EventAgentCertLegacyBound, 1}:                                    agentCertEnrolled,
		{EventAgentCertRenewed, 1}:                                        agentCertRenewed,
		{EventAgentCertRenewed, AgentCertRenewedRolesSchemaVersion}:       agentCertRenewedRoles,
		{EventAgentCertRenewed, AgentCertRenewedBindingSchemaVersion}:     agentCertRenewedBinding,
		{EventAgentRolesGranted, 1}:                                       agentRolesGranted,
		{EventKMIPClientRegistered, 1}:                                    kmipClientRegistered,
		{EventKMIPClientEnrollmentIssued, 1}:                              kmipClientEnrollmentIssued,
		{EventKMIPClientEnrolled, 1}:                                      kmipClientEnrolled,
		{EventKMIPClientRemoved, 1}:                                       kmipClientRemoved,
		{EventAgentCertRevoked, 1}:                                        agentCertRevoked,
		{EventAgentOffboarded, 1}:                                         agentOffboarded,
		{EventProfileCreated, 1}: privacyRules(
			privacyRule("/name", opaque), privacyRule("/version", opaque),
		),
		{EventProfileUpdated, 1}: privacyRules(
			privacyRule("/name", opaque), privacyRule("/version", opaque),
		),
		{EventProfileCreated, ProfileEventSchemaVersion}: profileV2,
		{EventProfileUpdated, ProfileEventSchemaVersion}: profileV2,
		{EventDiscoverySegmentUpserted, 1}:               discoverySegment,
		{EventDiscoverySourceUpserted, 1}:                discoverySource,
		{EventInspectionDiscoveryQueued, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/source_id", opaque), privacyRule("/job_kind", opaque), privacyRule("/schedule_id", opaque), privacyRule("/retry_of_run_id", opaque), privacyRule("/requested_by", exact), privacyRule("/execution", opaque), privacyRule("/required_agent_role", opaque), privacyRule("/required_agent_id", opaque), privacyRule("/endpoint", opaque), privacyRule("/api_key_ref", token), privacyRule("/expiry_warning_days", opaque)),
		{EventSSHTrustCollectionQueued, 1}: privacyRules(
			privacyRule("/id", opaque), privacyRule("/source_id", opaque), privacyRule("/job_kind", opaque), privacyRule("/schedule_id", opaque), privacyRule("/retry_of_run_id", opaque), privacyRule("/requested_by", exact), privacyRule("/execution", opaque), privacyRule("/required_agent_role", opaque), privacyRule("/required_agent_id", opaque), privacyRule("/segment", opaque), privacyRule("/allow_rfc1918", opaque), privacyRule("/allow_loopback", opaque), privacyRule("/hosts", opaque)),
		{EventDiscoveryRunQueued, 1}: discoveryRunQueued,
		{EventDiscoveryRunQueued, DiscoveryEnrollmentGroupsQueuedSchemaVersion}:              privacyRules(append(append([]events.PrivacyFieldRule(nil), discoveryRunQueued.Rules...), privacyRule("/nested_groups_enabled", opaque), privacyRule("/membership_domain_dn", token))...),
		{EventDiscoveryRunQueued, DiscoveryEndpointProbeQueuedSchemaVersion}:                 privacyRules(append(append([]events.PrivacyFieldRule(nil), discoveryRunQueued.Rules...), privacyRule("/nested_groups_enabled", opaque), privacyRule("/membership_domain_dn", token), privacyRule("/endpoint_probe", opaque), privacyRule("/previous_probe_page", opaque))...),
		{EventDiscoveryRunQueued, DiscoveryDirectoryTLSQueuedSchemaVersion}:                  privacyRules(append(append([]events.PrivacyFieldRule(nil), discoveryRunQueued.Rules...), privacyRule("/nested_groups_enabled", opaque), privacyRule("/membership_domain_dn", token), privacyRule("/endpoint_probe", opaque), privacyRule("/previous_probe_page", opaque), privacyRule("/tls_ca_ref", token), privacyRule("/tls_server_name", token))...),
		{EventRevocationProbeQueued, 1}:                                                      revocationProbe,
		{EventRevocationProbeQueued, RevocationDirectoryTLSQueuedSchemaVersion}:              privacyRules(append(append([]events.PrivacyFieldRule(nil), revocationProbe.Rules...), privacyRule("/ldap_binding/tls_ca_ref", token), privacyRule("/ldap_binding/tls_server_name", token))...),
		{EventRevocationHealthObserved, 1}:                                                   revocationObserved,
		{EventMigrationRunRecorded, 1}:                                                       migrationRunPrivacyPolicy(),
		{EventMigrationLedRunStarted, 1}:                                                     migrationRunPrivacyPolicy(),
		{EventMigrationLedRunAdvanced, 1}:                                                    migrationRunPrivacyPolicy(),
		{EventDiscoveryFindingRecorded, 1}:                                                   discoveryFindingPrivacyPolicy(),
		{EventDiscoveryFindingRecorded, DiscoveryAttackPathFindingSchemaVersion}:             discoveryAttackPathFindingPrivacyPolicy(),
		{EventDiscoveryRunCompleted, DiscoveryDiagnosticsSchemaVersion}:                      discoveryRunDiagnosticsPrivacyPolicy(),
		{EventDiscoveryFindingTriageChanged, 1}:                                              discoveryTriagePrivacyPolicy(),
		{EventDiscoveryFindingProviderAction, 1}:                                             discoveryProviderActionPrivacyPolicy(),
		{EventComplianceReportScheduleUpserted, 1}:                                           complianceSchedule,
		{EventComplianceReportRunRecorded, 1}:                                                complianceRun,
		{EventSecretRotationScheduleRan, 1}:                                                  secretRotationRunV1,
		{EventSecretRotationScheduleRan, 2}:                                                  secretRotationRunV2,
		{EventSecretRotationScheduleRan, 3}:                                                  secretRotationRunV3,
		{EventNotificationRoutingPolicyUpserted, 1}:                                          notificationRouting,
		{EventNotificationThresholdDelivered, 1}:                                             notificationThreshold,
		{EventIncidentExecutionRecorded, 1}:                                                  incidentExecution,
		{EventIncidentFleetReissuanceRecorded, 1}:                                            incidentFleet,
		{EventRemediationPlaybookRunRecorded, 1}:                                             remediationRun,
		{EventNHIAccessReviewCampaignStarted, 1}:                                             accessReviewCampaign,
		{EventNHIAccessReviewItemDecided, 1}:                                                 accessReviewDecision,
		{EventNHIAccessReviewItemRevocationRecorded, 1}:                                      nhiReviewRevocationRecordedPrivacyPolicy(),
		{EventNHIAccessReviewItemClosed, 1}:                                                  nhiReviewItemClosedPrivacyPolicy(),
		{EventAccessChangeRequestCreated, 1}:                                                 accessChangeRequest,
		{EventAccessChangeRequestDecided, 1}:                                                 accessChangeDecision,
		{EventCertificateRevoked, 1}:                                                         certificateRevoked,
		{EventCertificateSubjectKeyCompromised, 1}:                                           certificateSubjectKeyCompromised,
		{EventKeyCompromiseCAEffectCompleted, 1}:                                             keyCompromiseCAEffectPrivacyPolicy(),
		{EventKeyCompromiseEffectRetried, 1}:                                                 keyCompromiseEffectRetriedPrivacyPolicy(),
		{EventCertificateRevocationBatchApplied, 1}:                                          revocationBatchPrivacyPolicy(),
		{EventCertificateRevocationBatchApplied, CertificateExternalRevocationSchemaVersion}: revocationBatchPrivacyPolicy(),
		{EventCertificateRecorded, 1}:                                                        retiringCertificate,
		{EventCAEndEntityIssued, CAEndEntityInventorySchemaVersion}:                          managedLeafV3,
		{EventCAEndEntityIssued, CAEndEntityApprovedInventorySchemaVersion}:                  managedLeafV4,
		{EventCertificateRecorded, CertificateApprovalEventSchemaVersion}:                    approvedCertificate,
		{EventCertificateRecorded, CertificateValidityEventSchemaVersion}:                    anchoredCertificate,
		{EventCertificateRecorded, CertificateObservationEventSchemaVersion}:                 observedCertificate,
		{EventCertificateCustodyAttested, 1}:                                                 certificateCustodyAttested,
		{EventCertificateCustodyDeviceAttested, 1}:                                           certificateCustodyDeviceAttested,
		{EventPrivacySubjectErased, 1}:                                                       privacyErasedV1,
		{EventPrivacySubjectErased, PrivacySubjectErasedOperationEventSchemaVersion}:         privacyErasedV2,
		{EventPrivacySubjectErased, PrivacySubjectErasedEventSchemaVersion}:                  privacyErasedV3,
		{EventPrivacyRetentionEnforced, 1}: privacyRules(
			privacyRule("/run_id", opaque), privacyRule("/requested_by_ref", opaque),
			privacyRule("/cutoffs", opaque), privacyRule("/counts", opaque),
		),
		{EventPrivacyArchiveErasureAttested, 1}: privacyRules(
			privacyRule("/attestation_id", opaque), privacyRule("/subject_ref", opaque),
			privacyRule("/requested_by_ref", opaque), privacyRule("/artifact_type", opaque),
			privacyRule("/artifact_uri", token), privacyRule("/action", opaque),
			privacyRule("/reason", clear), privacyRule("/evidence_refs", clear),
			privacyRule("/held_until", opaque),
		),
	}
	for key, policy := range machineAuthMethodPrivacyPolicies() {
		policies[key] = policy
	}
	addCredentialActivityPrivacyPolicies(policies)
	addInstallSetupPrivacyPolicies(policies)
	addLocalSignInPrivacyPolicies(policies)
	addSecretProjectPrivacyPolicies(policies)
	addRehearsalPrivacyPolicies(policies)
	addAccessBundlePrivacyPolicies(policies)
	addSwitchingImportPrivacyPolicies(policies)
	addSwitchingWavePrivacyPolicies(policies)
	addIssuerMovePrivacyPolicies(policies)
	addITSMTicketPrivacyPolicies(policies)
	addBrokerAgentPrivacyPolicies(policies)
	addWorkloadIdentityPrivacyPolicies(policies)
	policies[privacyEventPolicyKey{EventApplicationCatalogReviewed, 1}] = applicationCatalogPolicy()
	policies[privacyEventPolicyKey{EventApplicationRecheckRequested, 1}] = privacyRules(
		privacyRule("/identity_id", events.PrivacyFieldOpaqueExact), privacyRule("/review_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/receipt_id", events.PrivacyFieldOpaqueExact), privacyRule("/expected_fingerprint", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventApplicationBackendsReviewed, 1}] = privacyRules(
		privacyRule("/identity_id", events.PrivacyFieldOpaqueExact), privacyRule("/previous_review_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/backends/*/target_id", events.PrivacyFieldOpaqueExact), privacyRule("/backends/*/revision", events.PrivacyFieldOpaqueExact))
	for _, eventType := range []string{EventIdentityDeployed, EventIdentityRenewed, EventIdentityRenewalRecovered} {
		policies[privacyEventPolicyKey{EventType: eventType, Version: LifecycleOwnershipReadinessEventSchemaVersion}] = identityTransitionV6
	}
	for _, eventType := range []string{EventIdentityIssued, EventIdentityDeployed, EventIdentityRenewed, EventIdentityUndeployed} {
		policies[privacyEventPolicyKey{EventType: eventType, Version: LifecycleCompletedSideEffectEventSchemaVersion}] = identityTransitionV7
	}
	for _, eventType := range []string{
		EventIdentityIssued, EventIdentityDeployed, EventIdentityRevoked,
		EventIdentityRenewing, EventIdentityRenewed, EventIdentityRetired, EventIdentityHandedOver,
		EventIdentityRenewalFailed, EventIdentityRenewalRecovered,
	} {
		policies[privacyEventPolicyKey{EventType: eventType, Version: 1}] = identityTransitionV1
		policies[privacyEventPolicyKey{EventType: eventType, Version: LifecycleEventSchemaVersion}] = identityTransitionV2
		policies[privacyEventPolicyKey{EventType: eventType, Version: LifecycleSideEffectEventSchemaVersion}] = identityTransitionV3
		policies[privacyEventPolicyKey{EventType: eventType, Version: LifecycleApprovalEventSchemaVersion}] = identityTransitionCovered
	}
	policies[privacyEventPolicyKey{EventType: EventIdentityTakenBack, Version: 1}] = identityTransitionV1
	selectedRenewalRules := append([]events.PrivacyFieldRule(nil), identityTransitionV4.Rules...)
	for _, path := range []string{"certificate_id", "fingerprint", "owner_id", "certificate_owner_id", "target_id", "target_revision", "issuer_source", "issuer_id", "identity_digest", "approval_required", "profile/profile_name", "profile/profile_id", "profile/profile_version", "profile/profile_spec_digest", "profile/requested_ttl_seconds", "profile/effective_ttl_seconds"} {
		selectedRenewalRules = append(selectedRenewalRules, privacyRule("/origin/"+path, opaque))
	}
	policies[privacyEventPolicyKey{EventType: EventIdentityRenewing, Version: LifecycleSelectedRenewalEventSchemaVersion}] = privacyRules(selectedRenewalRules...)
	policies[privacyEventPolicyKey{EventType: EventIdentityIssued, Version: LifecycleIssuanceEventSchemaVersion}] = identityTransitionV5
	policies[privacyEventPolicyKey{EventType: EventIdentityRevoked, Version: LifecycleKeyCompromiseEventSchemaVersion}] = identityTransitionV8
	addCACeremonyPrivacyPolicies(policies)
	addEventProtectionPrivacyPolicies(policies)
	addSSHTrustFleetPrivacyPolicies(policies)
	addSSHKRLAdoptionPrivacyPolicies(policies)
	addHostFilePrivacyPolicies(policies)
	addUncertainDeliveryPrivacyPolicies(policies)
	policies[privacyEventPolicyKey{EventGovernanceChangeAuthorized, 1}] = privacyRules(
		privacyRule("/change", events.PrivacyFieldOpaqueExact), privacyRule("/resource_id", events.PrivacyFieldSubjectToken),
		privacyRule("/reason", events.PrivacyFieldSubjectToken), privacyRule("/statement/*", events.PrivacyFieldSubjectToken),
		privacyRule("/command_digest", events.PrivacyFieldOpaqueExact), privacyRule("/request_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/intent_digest", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventMCPToolAuthorized, 1}] = privacyRules(privacyRule("/request_id", events.PrivacyFieldOpaqueExact), privacyRule("/intent_digest", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventPKIEngineRequestAuthorized, 1}] = privacyRules(privacyRule("/request_id", events.PrivacyFieldOpaqueExact), privacyRule("/intent_digest", events.PrivacyFieldOpaqueExact))
	addServiceDependentPrivacyPolicies(policies)
	addWindowsLocalAccountPrivacyPolicies(policies)
	addWindowsLocalRotationPrivacyPolicies(policies)
	addPAMDiscoveryOutboxPrivacyPolicies(policies)
	addADCSDecisionPrivacyPolicies(policies)
	addListenerSessionsPrivacyPolicies(policies)
	addADCSDatabasePrivacyPolicies(policies)
	addExternalCAHeldPrivacyPolicies(policies)
	addExternalCAAnswerPrivacyPolicies(policies)
	addDestinationCertificatePrivacyPolicies(policies)
	addKeyStoragePrivacyPolicies(policies)
	addInstallationRetryPrivacyPolicies(policies)
	addMDMCheckInPrivacyPolicies(policies)
	addMDMCheckInWavePrivacyPolicies(policies)
	addFactoryPrivacyPolicies(policies)
	addExpiryResponsePrivacyPolicies(policies)
	policies[privacyEventPolicyKey{EventNotificationRetryRequested, 1}] = privacyRules(
		privacyRule("/notification_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/previous_attempts", events.PrivacyFieldOpaqueExact),
		privacyRule("/failure_class", events.PrivacyFieldOpaqueExact),
		privacyRule("/delivery_digest", events.PrivacyFieldOpaqueExact),
		privacyRule("/previous_retry", events.PrivacyFieldOpaqueExact),
	)
	addIncidentClosedPrivacyPolicies(policies)
	addIncidentDeclarationPrivacyPolicies(policies)
	addOrderedRolloutPrivacyPolicies(policies)
	addBreakglassOfflinePrivacyPolicies(policies)
	addKeyVaultDisablePrivacyPolicies(policies)
	addCertificatePresencePrivacyPolicies(policies)
	addSlackAppPrivacyPolicies(policies)
	current := agentHeartbeat
	current.Rules = append(append([]events.PrivacyFieldRule{}, agentHeartbeat.Rules...), privacyRule("/executors/ssh_trust/enabled", opaque), privacyRule("/executors/ssh_trust/confirmed", opaque), privacyRule("/executors/ssh_trust/ca_fingerprint", opaque), privacyRule("/executors/ssh_trust/policy_digest", opaque), privacyRule("/executors/ssh_trust/issue_code", opaque))
	policies[privacyEventPolicyKey{EventAgentHeartbeat, AgentHeartbeatSSHTrustSchemaVersion}] = current
	relayEgress := current
	relayEgress.Rules = append(append([]events.PrivacyFieldRule{}, current.Rules...), privacyRule("/executors/relay_egress/restricted", opaque), privacyRule("/executors/relay_egress/allow/*", opaque), privacyRule("/executors/relay_egress/truncated", opaque))
	policies[privacyEventPolicyKey{EventAgentHeartbeat, AgentHeartbeatRelayEgressSchemaVersion}] = relayEgress
	copyOutboxRefPolicies(policies)
	copyCertificateAgentCSRPolicies(policies)
	copyCertificateReprotectionCutoverPolicies(policies)
	copyStreamRefPolicies(policies)
	return policies
}

type privacyEventPolicyKey struct {
	EventType string
	Version   int
}

type privacyProfileV1 struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

type privacySecretRotationRunV1 struct {
	ScheduleID string `json:"schedule_id"`
	RunID      string `json:"run_id"`
	Status     string `json:"status"`
	NewRef     string `json:"new_ref,omitempty"`
	Error      string `json:"error,omitempty"`
}

type privacySecretRotationRunV2 struct {
	ScheduleID          string    `json:"schedule_id"`
	RunID               string    `json:"run_id"`
	DueAt               time.Time `json:"due_at"`
	Provider            string    `json:"provider"`
	Key                 string    `json:"key"`
	OldRef              string    `json:"old_ref"`
	IntervalSeconds     int       `json:"interval_seconds"`
	ConfigEventSequence uint64    `json:"config_event_sequence"`
	CommandKey          string    `json:"command_key"`
	RequestBinding      string    `json:"request_binding"`
	Status              string    `json:"status"`
	NewRef              string    `json:"new_ref,omitempty"`
	Error               string    `json:"error,omitempty"`
}

type privacyCertificateRecordedV3 struct {
	ID                     string                `json:"id"`
	CAID                   string                `json:"ca_id,omitempty"`
	OwnerID                *string               `json:"owner_id"`
	Subject                string                `json:"subject"`
	SANs                   []string              `json:"sans"`
	Issuer                 string                `json:"issuer"`
	Serial                 string                `json:"serial"`
	Fingerprint            string                `json:"fingerprint"`
	KeyAlgorithm           string                `json:"key_algorithm"`
	KeyBits                int                   `json:"key_bits,omitempty"`
	SignatureAlgorithm     string                `json:"signature_algorithm,omitempty"`
	NotBefore              *time.Time            `json:"not_before"`
	NotAfter               *time.Time            `json:"not_after"`
	DeploymentLocation     string                `json:"deployment_location"`
	Source                 string                `json:"source"`
	ReplacesID             *string               `json:"replaces_id,omitempty"`
	CertificateDER         []byte                `json:"certificate_der,omitempty"`
	CertificatePEM         []byte                `json:"certificate_pem,omitempty"`
	IssuanceResponse       []byte                `json:"issuance_response,omitempty"`
	IssuanceIdempotencyKey string                `json:"issuance_idempotency_key,omitempty"`
	IssuanceRequestBinding string                `json:"issuance_request_binding,omitempty"`
	BrokerIssuance         *store.BrokerIssuance `json:"broker_issuance,omitempty"`
	// Approval and ApprovalBinding are present only on schema v3. The projector
	// recomputes the binding from the public certificate before consuming the
	// exact request/digest in the same PostgreSQL transaction as the row.
	Approval        *store.OperationApprovalUse   `json:"approval,omitempty"`
	ApprovalBinding *ephemerallib.ApprovalBinding `json:"approval_binding,omitempty"`
	// KeyOrigin records whose process generated this certificate's private key
	// (epic B5's vocabulary, internal/custody).
	//
	// It travels in the EVENT, not merely on the struct the issuing code built.
	// It was previously absent here, so every issuing path that set
	// Certificate.KeyOrigin — the CSR-first mint, and B2's host-generated
	// renewal — had the value silently dropped at the projection boundary and
	// wrote an empty column. The custody claim existed in the code and in the
	// documentation and nowhere an auditor could read it.
	//
	// Event-sourced state means a Rebuild() must reproduce it too, which is the
	// other reason it belongs on the event rather than being written directly.
	KeyOrigin string `json:"key_origin,omitempty"`
	// KeyStorage, KeyExportable and KeyGeneratedBy are the rest of the custody
	// record (B5).
	//
	// They were added to the schema and to the issuing code and to the served
	// API, and never to this event — so every one of them projected as empty
	// while three layers of the system agreed they had been recorded. The
	// key_origin half of the same bug was found while implementing B2; these
	// three were found by going back and looking, which is the only way this
	// class of defect ever is.
	KeyStorage         string `json:"key_storage,omitempty"`
	KeyExportable      string `json:"key_exportable,omitempty"`
	KeyGeneratedBy     string `json:"key_generated_by,omitempty"`
	EnrollmentProtocol string `json:"enrollment_protocol,omitempty"`
	IssuanceProfile    string `json:"issuance_profile,omitempty"`
}

type privacyCertificateRecordedV1 struct {
	ID                     string                `json:"id"`
	CAID                   string                `json:"ca_id,omitempty"`
	OwnerID                *string               `json:"owner_id"`
	Subject                string                `json:"subject"`
	SANs                   []string              `json:"sans"`
	Issuer                 string                `json:"issuer"`
	Serial                 string                `json:"serial"`
	Fingerprint            string                `json:"fingerprint"`
	KeyAlgorithm           string                `json:"key_algorithm"`
	KeyBits                int                   `json:"key_bits,omitempty"`
	SignatureAlgorithm     string                `json:"signature_algorithm,omitempty"`
	NotBefore              *time.Time            `json:"not_before"`
	NotAfter               *time.Time            `json:"not_after"`
	DeploymentLocation     string                `json:"deployment_location"`
	Source                 string                `json:"source"`
	ReplacesID             *string               `json:"replaces_id,omitempty"`
	RetiresIDs             []string              `json:"retires_ids,omitempty"`
	CertificateDER         []byte                `json:"certificate_der,omitempty"`
	CertificatePEM         []byte                `json:"certificate_pem,omitempty"`
	IssuanceResponse       []byte                `json:"issuance_response,omitempty"`
	IssuanceIdempotencyKey string                `json:"issuance_idempotency_key,omitempty"`
	IssuanceRequestBinding string                `json:"issuance_request_binding,omitempty"`
	BrokerIssuance         *store.BrokerIssuance `json:"broker_issuance,omitempty"`
	KeyOrigin              string                `json:"key_origin,omitempty"`
	KeyStorage             string                `json:"key_storage,omitempty"`
	KeyExportable          string                `json:"key_exportable,omitempty"`
	KeyGeneratedBy         string                `json:"key_generated_by,omitempty"`
	EnrollmentProtocol     string                `json:"enrollment_protocol,omitempty"`
	IssuanceProfile        string                `json:"issuance_profile,omitempty"`
}

type privacyCertificateRecordedV4 struct {
	ID                     string                `json:"id"`
	CAID                   string                `json:"ca_id,omitempty"`
	OwnerID                *string               `json:"owner_id"`
	Subject                string                `json:"subject"`
	SANs                   []string              `json:"sans"`
	Issuer                 string                `json:"issuer"`
	Serial                 string                `json:"serial"`
	Fingerprint            string                `json:"fingerprint"`
	KeyAlgorithm           string                `json:"key_algorithm"`
	KeyBits                int                   `json:"key_bits,omitempty"`
	SignatureAlgorithm     string                `json:"signature_algorithm,omitempty"`
	NotBefore              *time.Time            `json:"not_before"`
	NotAfter               *time.Time            `json:"not_after"`
	ValidityAnchor         *time.Time            `json:"validity_anchor,omitempty"`
	DeploymentLocation     string                `json:"deployment_location"`
	Source                 string                `json:"source"`
	ReplacesID             *string               `json:"replaces_id,omitempty"`
	RetiresIDs             []string              `json:"retires_ids,omitempty"`
	CertificateDER         []byte                `json:"certificate_der,omitempty"`
	CertificatePEM         []byte                `json:"certificate_pem,omitempty"`
	IssuanceResponse       []byte                `json:"issuance_response,omitempty"`
	IssuanceIdempotencyKey string                `json:"issuance_idempotency_key,omitempty"`
	IssuanceRequestBinding string                `json:"issuance_request_binding,omitempty"`
	BrokerIssuance         *store.BrokerIssuance `json:"broker_issuance,omitempty"`
	KeyOrigin              string                `json:"key_origin,omitempty"`
	KeyStorage             string                `json:"key_storage,omitempty"`
	KeyExportable          string                `json:"key_exportable,omitempty"`
	KeyGeneratedBy         string                `json:"key_generated_by,omitempty"`
	EnrollmentProtocol     string                `json:"enrollment_protocol,omitempty"`
	IssuanceProfile        string                `json:"issuance_profile,omitempty"`
}

type privacyCertificateObservedV5 struct {
	privacyCertificateRecordedV1
	ObservationOnly bool `json:"observation_only"`
	Imported        bool `json:"imported,omitempty"`
}

type privacySubjectErasedV1 struct {
	SubjectRef     string                        `json:"subject_ref"`
	RequestedByRef string                        `json:"requested_by_ref,omitempty"`
	Reason         string                        `json:"reason,omitempty"`
	Selectors      store.PrivacyErasureSelectors `json:"selectors"`
	Counts         map[string]int                `json:"counts,omitempty"`
}

type privacySubjectErasedV2 struct {
	OperationID    string                        `json:"operation_id"`
	RequestBinding string                        `json:"request_binding"`
	SubjectRef     string                        `json:"subject_ref"`
	RequestedByRef string                        `json:"requested_by_ref,omitempty"`
	Reason         string                        `json:"reason,omitempty"`
	Selectors      store.PrivacyErasureSelectors `json:"selectors"`
	Counts         map[string]int                `json:"counts,omitempty"`
}

type privacySubjectErasedV3 struct {
	OperationID           string                                           `json:"operation_id"`
	RequestBinding        string                                           `json:"request_binding"`
	SubjectRef            string                                           `json:"subject_ref"`
	RequestedByRef        string                                           `json:"requested_by_ref,omitempty"`
	Reason                string                                           `json:"reason,omitempty"`
	Selectors             store.PrivacyErasureSelectors                    `json:"selectors"`
	Counts                map[string]int                                   `json:"counts,omitempty"`
	RecoveryFences        []store.PrivacyRecoveryFenceDisposition          `json:"recovery_fences"`
	SchedulerDispositions []store.SecretRotationSchedulePrivacyDisposition `json:"scheduler_dispositions"`
	PersonColumnRows      *int                                             `json:"person_column_rows,omitempty"`
}

type privacyIdentityTransitionV1 struct {
	IdentityID string `json:"identity_id"`
	From       string `json:"from"`
	To         string `json:"to"`
	Reason     string `json:"reason,omitempty"`
}

// V1 owner events predate the application ownership model. Keeping their
// closed shape separate prevents an old schema number from smuggling new PII.
type privacyOwnerV1 struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

type privacyIdentityTransitionV2 struct {
	privacyIdentityTransitionV1
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type privacyIdentityTransitionV3 struct {
	privacyIdentityTransitionV2
	SubjectCSRPEM string                             `json:"subject_csr_pem,omitempty"`
	SideEffect    *privacyIdentityTransitionEffectV3 `json:"side_effect,omitempty"`
}

type privacyIdentityTransitionEffectV3 struct {
	Destination       string `json:"destination"`
	IdempotencyKey    string `json:"idempotency_key"`
	Payload           []byte `json:"payload,omitempty"`
	RequiredAgentRole string `json:"required_agent_role,omitempty"`
}

type privacyIdentityTransitionV4 struct {
	privacyIdentityTransitionV3
	Approval          *store.OperationApprovalUse `json:"approval"`
	ApprovalCoveredBy *store.ApprovalCover        `json:"approval_covered_by,omitempty"`
}

type privacySelectedRenewal struct {
	privacyIdentityTransitionV3
	Approval *store.OperationApprovalUse       `json:"approval,omitempty"`
	Origin   *store.ReviewedCertificateRenewal `json:"origin"`
}

type privacyIdentityTransitionV5 struct {
	privacyIdentityTransitionV3
	Issuance *store.OperationApprovalIssuanceBinding `json:"issuance"`
}

type privacyIdentityTransitionV6 struct {
	privacyIdentityTransitionV3
	OwnershipReadiness *store.OwnershipReadinessEvidence `json:"ownership_readiness"`
}

type privacyIdentityTransitionV7 struct {
	privacyIdentityTransitionV2
	SubjectCSRPEM      string                            `json:"subject_csr_pem,omitempty"`
	SideEffect         *identityTransitionEffect         `json:"side_effect"`
	OwnershipReadiness *store.OwnershipReadinessEvidence `json:"ownership_readiness,omitempty"`
}

type privacyIdentityTransitionV8 struct {
	privacyIdentityTransitionV3
	Approval              *store.OperationApprovalUse    `json:"approval,omitempty"`
	CompromiseContainment *identityCompromiseContainment `json:"compromise_containment"`
}

// Legacy CA hierarchy events were audit breadcrumbs with event-specific wire
// labels. They deliberately do not reuse CAAuthorityCreated: that v2 snapshot is
// a different schema even where a few coordinate names overlap.
type privacyLegacyCARootCreated struct {
	CAID       string `json:"ca_id"`
	CommonName string `json:"common_name"`
	CeremonyID string `json:"ceremony_id"`
}

type privacyLegacyCARootCreatedWithSigner struct {
	CAID         string `json:"ca_id"`
	CommonName   string `json:"common_name"`
	CeremonyID   string `json:"ceremony_id"`
	SignerHandle string `json:"signer_handle"`
}

type privacyLegacyOfflineCARootCreated struct {
	CAID       string `json:"ca_id"`
	CommonName string `json:"common_name"`
	CeremonyID string `json:"ceremony_id"`
	Offline    bool   `json:"offline_root"`
}

type privacyLegacyCAAuthorityImported struct {
	CAID         string `json:"ca_id"`
	CommonName   string `json:"common_name"`
	CeremonyID   string `json:"ceremony_id"`
	SignerHandle string `json:"signer_handle"`
	Kind         string `json:"kind"`
	ChainSHA256  string `json:"chain_sha256"`
}

type privacyLegacyCAIntermediateCreated struct {
	CAID       string `json:"ca_id"`
	ParentID   string `json:"parent_id"`
	CeremonyID string `json:"ceremony_id"`
}

type privacyLegacyCAIntermediateCreatedWithSigner struct {
	CAID         string `json:"ca_id"`
	ParentID     string `json:"parent_id"`
	CeremonyID   string `json:"ceremony_id"`
	SignerHandle string `json:"signer_handle"`
}

type privacyLegacyOfflineCAIntermediateCreated struct {
	CAID         string `json:"ca_id"`
	ParentID     string `json:"parent_id"`
	CeremonyID   string `json:"ceremony_id"`
	SignerHandle string `json:"signer_handle"`
	Offline      bool   `json:"offline_root"`
}

type privacyManagedKeyCommandV1 struct {
	OperationID    string `json:"operation_id"`
	Provider       string `json:"provider"`
	Action         string `json:"action"`
	KeyID          string `json:"key_id,omitempty"`
	Algorithm      string `json:"algorithm"`
	RequestBinding string `json:"request_binding"`
}

type privacyManagedKeyCommandV2 struct {
	OperationID          string                     `json:"operation_id"`
	Provider             string                     `json:"provider"`
	Action               string                     `json:"action"`
	KeyID                string                     `json:"key_id"`
	Algorithm            string                     `json:"algorithm"`
	RequestBinding       string                     `json:"request_binding"`
	Requester            string                     `json:"requester"`
	FromState            string                     `json:"from_state"`
	ToState              string                     `json:"to_state"`
	TargetVersion        uint64                     `json:"target_version"`
	IdempotencyKeyDigest string                     `json:"idempotency_key_digest"`
	ApprovalEvidenceRefs []string                   `json:"approval_evidence_refs"`
	Approval             store.OperationApprovalUse `json:"approval"`
}

type privacyManagedKeyCommandCompletedV1 struct {
	privacyManagedKeyCommandV1
	ResultKeyID string `json:"result_key_id"`
	PublicDER   []byte `json:"public_der"`
	State       string `json:"state"`
	// A168-L3: the provider's own key dates.
	ProviderCreatedAt  *time.Time `json:"provider_created_at,omitempty"`
	ProviderDeletionAt *time.Time `json:"provider_deletion_at,omitempty"`
}

type privacyManagedKeyCommandCompletedV2 struct {
	privacyManagedKeyCommandV2
	ResultKeyID string `json:"result_key_id"`
	PublicDER   []byte `json:"public_der"`
	State       string `json:"state"`
	// A168-L3: the provider's own key dates.
	ProviderCreatedAt  *time.Time `json:"provider_created_at,omitempty"`
	ProviderDeletionAt *time.Time `json:"provider_deletion_at,omitempty"`
}

type privacySecretSyncQueuedV1 struct {
	ID             string `json:"id"`
	SecretName     string `json:"secret_name"`
	SecretVersion  int64  `json:"secret_version"`
	Target         string `json:"target"`
	RemoteKey      string `json:"remote_key"`
	ValueDigest    string `json:"value_digest"`
	IdempotencyKey string `json:"idempotency_key"`
	RequestBinding string `json:"request_binding,omitempty"`
	Sealed         []byte `json:"sealed"`
}

type privacySecretSyncQueuedV2 struct {
	TenantEpoch    string `json:"tenant_epoch"`
	ID             string `json:"id"`
	SecretName     string `json:"secret_name"`
	SecretVersion  int64  `json:"secret_version"`
	Target         string `json:"target"`
	RemoteKey      string `json:"remote_key"`
	ValueDigest    string `json:"value_digest"`
	IdempotencyKey string `json:"idempotency_key"`
	RequestBinding string `json:"request_binding,omitempty"`
	Sealed         []byte `json:"sealed"`
	ReadFirst      bool   `json:"read_first,omitempty"`
}

type privacySecretSyncDeliveredV1 struct {
	ID            string `json:"id"`
	Attempts      int    `json:"attempts"`
	RemoteVersion string `json:"remote_version,omitempty"`
}

type privacySecretSyncDeliveredV2 struct {
	ID            string `json:"id"`
	TenantEpoch   string `json:"tenant_epoch"`
	Attempts      int    `json:"attempts"`
	RemoteVersion string `json:"remote_version,omitempty"`
}

type privacySecretSyncFailedV1 struct {
	ID       string `json:"id"`
	Attempts int    `json:"attempts"`
	Error    string `json:"error"`
}

type privacySecretSyncFailedV2 struct {
	ID          string `json:"id"`
	TenantEpoch string `json:"tenant_epoch"`
	Attempts    int    `json:"attempts"`
	Error       string `json:"error"`
}

func privacyPayloadShape[T any]() events.PrivacyPayloadShape {
	return events.PrivacyPayloadShapeOf[T]()
}

func exactProjectorPrivacyPayloadShapes() map[privacyEventPolicyKey]events.PrivacyPayloadShape {
	shapes := map[privacyEventPolicyKey]events.PrivacyPayloadShape{
		{EventRestoreDrillRecorded, 1}:                                                       privacyPayloadShape[RestoreDrillRecorded](),
		{EventSCIMWritebackRecorded, 1}:                                                      privacyPayloadShape[SCIMWritebackRecorded](),
		{EventLDAPWritebackRecorded, 1}:                                                      privacyPayloadShape[LDAPWritebackRecorded](),
		{EventOwnerCreated, 1}:                                                               privacyPayloadShape[privacyOwnerV1](),
		{EventOwnerUpdated, 1}:                                                               privacyPayloadShape[privacyOwnerV1](),
		{EventOwnerCreated, OwnerDepthEventSchemaVersion}:                                    privacyPayloadShape[OwnerCreated](),
		{EventOwnerUpdated, OwnerDepthEventSchemaVersion}:                                    privacyPayloadShape[OwnerUpdated](),
		{EventOwnerDeleted, 1}:                                                               privacyPayloadShape[OwnerDeleted](),
		{EventOwnershipAttested, 1}:                                                          privacyPayloadShape[OwnershipAttested](),
		{EventOwnershipAssigned, 1}:                                                          privacyPayloadShape[OwnershipAssigned](),
		{EventOwnerReattestationRequested, 1}:                                                privacyPayloadShape[OwnerReattestationRequested](),
		{EventOwnershipExceptionGranted, 1}:                                                  privacyPayloadShape[OwnershipExceptionGranted](),
		{EventOwnershipExceptionRevoked, 1}:                                                  privacyPayloadShape[OwnershipExceptionRevoked](),
		{EventIdentityProfileChanged, 1}:                                                     privacyPayloadShape[IdentityProfileChanged](),
		{EventOwnershipRoleAsked, 1}:                                                         privacyPayloadShape[OwnershipRoleAsked](),
		{EventOwnershipRoleAnswered, 1}:                                                      privacyPayloadShape[OwnershipRoleAnswered](),
		{EventApprovalRequested, 1}:                                                          privacyPayloadShape[ApprovalRequested](),
		{EventPAMCommandApprovalRequested, 1}:                                                privacyPayloadShape[ApprovalRequested](),
		{EventApprovalDecisionRecorded, 1}:                                                   privacyPayloadShape[ApprovalDecisionRecorded](),
		{EventApprovalStatusChanged, 1}:                                                      privacyPayloadShape[ApprovalStatusChanged](),
		{EventApprovalCSRAttached, 1}:                                                        privacyPayloadShape[ApprovalCSRAttached](),
		{EventApprovalSelfRefused, 1}:                                                        privacyPayloadShape[ApprovalSelfRefused](),
		{EventIssuanceRequestOpened, 1}:                                                      privacyPayloadShape[IssuanceRequestOpened](),
		{EventIssuanceRequestDecided, 1}:                                                     privacyPayloadShape[IssuanceRequestDecided](),
		{EventIssuanceRequestPrepared, 1}:                                                    privacyPayloadShape[IssuanceRequestPrepared](),
		{EventIssuanceRequestIssued, 1}:                                                      privacyPayloadShape[IssuanceRequestIssued](),
		{EventFirstIssuanceRetryRequested, 1}:                                                privacyPayloadShape[store.FirstIssuanceRetryReceipt](),
		{EventIdentityCreated, 1}:                                                            privacyPayloadShape[IdentityCreated](),
		{EventTenantMemberUpserted, TenantMemberSCIMSchemaVersion}:                           privacyPayloadShape[TenantMemberUpserted](),
		{EventTenantMemberOffboarded, TenantMemberSCIMSchemaVersion}:                         privacyPayloadShape[TenantMemberOffboarded](),
		{EventTenantMemberLoginSourceBound, 1}:                                               privacyPayloadShape[TenantMemberLoginSourceBound](),
		{EventTenantMemberUpserted, 1}:                                                       privacyPayloadShape[privacyTenantMemberUpsertedV1](),
		{EventProviderAccessPolicySet, 1}:                                                    privacyPayloadShape[ProviderAccessPolicySet](),
		{EventProviderAccessConsented, 1}:                                                    privacyPayloadShape[ProviderAccessConsented](),
		{EventControlPlaneKeygenSet, 1}:                                                      privacyPayloadShape[ControlPlaneKeygenSet](),
		{EventPersonalKeysSet, 1}:                                                            privacyPayloadShape[PersonalKeysSet](),
		{EventACMECAAPolicySet, 1}:                                                           privacyPayloadShape[ACMECAAPolicySet](),
		{EventSingleOperatorSet, 1}:                                                          privacyPayloadShape[SingleOperatorSet](),
		{EventProviderPermissionsSet, 1}:                                                     privacyPayloadShape[ProviderPermissionsSet](),
		{EventProviderWorkOpened, 1}:                                                         privacyPayloadShape[ProviderWorkChanged](),
		{EventProviderWorkEnded, 1}:                                                          privacyPayloadShape[ProviderWorkChanged](),
		{EventProviderWorkAction, 1}:                                                         privacyPayloadShape[ProviderWorkChanged](),
		{EventProviderHostAction, 1}:                                                         privacyPayloadShape[ProviderHostAction](),
		{EventTenantMemberOffboarded, 1}:                                                     privacyPayloadShape[privacyTenantMemberOffboardedV1](),
		{EventAPITokenCreated, 1}:                                                            privacyPayloadShape[APITokenCreated](),
		{EventAPITokenRevoked, 1}:                                                            privacyPayloadShape[APITokenRevoked](),
		{EventMachineAuthMethodDisabled, 1}:                                                  privacyPayloadShape[MachineAuthMethodOverride](),
		{EventMachineAuthMethodEnabled, 1}:                                                   privacyPayloadShape[MachineAuthMethodOverride](),
		{EventHoneyTokenCreated, 1}:                                                          privacyPayloadShape[HoneyTokenCreated](),
		{EventHoneyTokenTriggered, 1}:                                                        privacyPayloadShape[HoneyTokenTriggered](),
		{EventHoneyTokenRevoked, 1}:                                                          privacyPayloadShape[HoneyTokenRevoked](),
		{EventHoneyTokenWatchGapOpened, 1}:                                                   privacyPayloadShape[HoneyTokenWatchGapOpened](),
		{EventHoneyTokenWatchGapClosed, 1}:                                                   privacyPayloadShape[HoneyTokenWatchGapClosed](),
		{EventAWSHoneyTokenCreated, 1}:                                                       privacyPayloadShape[AWSHoneyTokenCreated](),
		{EventAWSHoneyScanPage, 1}:                                                           privacyPayloadShape[store.AWSHoneyScanPage](),
		{EventAWSHoneyTrailObjectScanned, 1}:                                                 privacyPayloadShape[store.AWSHoneyTrailObjectScan](),
		{EventAWSHoneyTokenRearmed, 1}:                                                       privacyPayloadShape[AWSHoneyTokenRearmed](),
		{EventPAMSessionStarted, 1}:                                                          privacyPayloadShape[privacyPAMSessionStartedV1](),
		{EventPAMSessionStarted, PAMCommandRulesEventSchemaVersion}:                          privacyPayloadShape[PAMSessionStarted](),
		{EventPAMSessionStarted, PAMDatabaseGatewayStartSchemaVersion}:                       privacyPayloadShape[PAMDatabaseGatewayStarted](),
		{EventPAMTargetRegistered, 1}:                                                        privacyPayloadShape[PAMTargetRegistered](),
		{EventPAMTargetUpdated, 1}:                                                           privacyPayloadShape[PAMTargetUpdated](),
		{EventPAMTargetDisabled, 1}:                                                          privacyPayloadShape[PAMTargetDisabled](),
		{EventPAMRecordingChunkStored, 1}:                                                    privacyPayloadShape[PAMRecordingChunkStored](),
		{EventPAMRecordingChunkRewrapped, 1}:                                                 privacyPayloadShape[PAMRecordingChunkRewrapped](),
		{EventPAMRecordingSealed, 1}:                                                         privacyPayloadShape[PAMRecordingSealed](),
		{EventPAMSessionGatewayEnded, 1}:                                                     privacyPayloadShape[PAMSessionGatewayEnded](),
		{EventPAMSessionAccountRotationQueued, 1}:                                            privacyPayloadShape[PAMSessionAccountRotationQueued](),
		{EventPAMRecordingLegalHold, 1}:                                                      privacyPayloadShape[PAMRecordingLegalHold](),
		{EventPAMRecordingDeleted, 1}:                                                        privacyPayloadShape[PAMRecordingDeleted](),
		{EventPAMRecordingHoldAdded, 1}:                                                      privacyPayloadShape[PAMRecordingHoldAdded](),
		{EventPAMRecordingHoldRemoved, 1}:                                                    privacyPayloadShape[PAMRecordingHoldRemoved](),
		{EventPAMRecordingRead, 1}:                                                           privacyPayloadShape[PAMRecordingRead](),
		{EventPAMRecordingSearched, 1}:                                                       privacyPayloadShape[PAMRecordingSearched](),
		{EventPAMAccountFlagged, 1}:                                                          privacyPayloadShape[PAMAccountFlagged](),
		{EventPAMAccountFlagCleared, 1}:                                                      privacyPayloadShape[PAMAccountFlagCleared](),
		{EventPAMAccountFlagActioned, 1}:                                                     privacyPayloadShape[PAMAccountFlagActioned](),
		{EventPAMAccountHealthChecked, 1}:                                                    privacyPayloadShape[PAMAccountHealthChecked](),
		{EventPAMSignInsCollected, 1}:                                                        privacyPayloadShape[PAMSignInsCollected](),
		{EventPAMSignInsPurged, 1}:                                                           privacyPayloadShape[PAMSignInsPurged](),
		{EventPAMTemplateSaved, 1}:                                                           privacyPayloadShape[privacyPAMTemplateSavedV1](),
		{EventPAMCommandBlocked, 1}:                                                          privacyPayloadShape[PAMCommandBlocked](),
		{EventPAMCommandAlerted, 1}:                                                          privacyPayloadShape[PAMCommandAlerted](),
		{EventPAMCommandReviewRequested, 1}:                                                  privacyPayloadShape[PAMCommandReviewRequested](),
		{EventPAMCommandReviewDecided, 1}:                                                    privacyPayloadShape[PAMCommandReviewDecided](),
		{EventPAMTemplateSaved, PAMCommandRulesEventSchemaVersion}:                           privacyPayloadShape[PAMTemplateSaved](),
		{EventPAMTemplateDeleted, 1}:                                                         privacyPayloadShape[PAMTemplateDeleted](),
		{EventPAMAutoApprovalRuleSaved, 1}:                                                   privacyPayloadShape[PAMAutoApprovalRuleSaved](),
		{EventCloudMachineChangeProposed, 1}:                                                 privacyPayloadShape[CloudMachineChangeProposed](),
		{EventCloudMachineChangeProgressed, 1}:                                               privacyPayloadShape[CloudMachineChangeProgressed](),
		{EventPAMAutoApprovalRuleDeleted, 1}:                                                 privacyPayloadShape[PAMAutoApprovalRuleDeleted](),
		{EventPAMAutoApprovalEvaluated, 1}:                                                   privacyPayloadShape[PAMAutoApprovalEvaluated](),
		{EventPAMAutoApprovalApplied, 1}:                                                     privacyPayloadShape[PAMAutoApprovalApplied](),
		{EventPAMFolderSaved, 1}:                                                             privacyPayloadShape[PAMFolderSaved](),
		{EventPAMGatewayPoolSaved, 1}:                                                        privacyPayloadShape[PAMGatewayPoolSaved](),
		{EventPAMGatewayPoolDeleted, 1}:                                                      privacyPayloadShape[PAMGatewayPoolDeleted](),
		{EventPAMFolderDeleted, 1}:                                                           privacyPayloadShape[PAMFolderDeleted](),
		{EventPAMTargetFolderSet, 1}:                                                         privacyPayloadShape[PAMTargetFolderSet](),
		{EventPAMEmergencyRespondersSet, 1}:                                                  privacyPayloadShape[PAMEmergencyRespondersSet](),
		{EventPAMEmergencyResponderRemoved, 1}:                                               privacyPayloadShape[PAMEmergencyResponderRemoved](),
		{EventPAMEmergencyFailed, 1}:                                                         privacyPayloadShape[PAMEmergencyFailed](),
		{EventPAMEmergencyOpened, 1}:                                                         privacyPayloadShape[PAMEmergencyOpened](),
		{EventPAMEmergencyReviewed, 1}:                                                       privacyPayloadShape[PAMEmergencyReviewed](),
		{EventPAMDiscoverySourceSaved, 1}:                                                    privacyPayloadShape[PAMDiscoverySourceSaved](),
		{EventPAMDiscoverySourceDeleted, 1}:                                                  privacyPayloadShape[PAMDiscoverySourceDeleted](),
		{EventPAMDiscoveryRunCompleted, 1}:                                                   privacyPayloadShape[PAMDiscoveryRunCompleted](),
		{EventPAMDiscoveryImported, 1}:                                                       privacyPayloadShape[PAMDiscoveryImported](),
		{EventPAMDiscoveryDismissed, 1}:                                                      privacyPayloadShape[PAMDiscoveryDismissed](),
		{EventPAMCheckoutRevealed, 1}:                                                        privacyPayloadShape[PAMCheckoutRevealed](),
		{EventPAMCheckoutEnded, 1}:                                                           privacyPayloadShape[PAMCheckoutEnded](),
		{EventPAMCheckoutEmergencyReleased, 1}:                                               privacyPayloadShape[PAMCheckoutEmergencyReleased](),
		{EventPAMSessionActivationRequested, 1}:                                              privacyPayloadShape[PAMSessionActivationRequested](),
		{EventPAMSessionActivationRepeated, 1}:                                               privacyPayloadShape[PAMSessionActivationRequested](),
		{EventPAMSSHSigningRecoveryRequested, 1}:                                             privacyPayloadShape[PAMSSHSigningRecoveryRequested](),
		{EventPAMSSHSigningRecovered, 1}:                                                     privacyPayloadShape[PAMSSHSigningRecovered](),
		{EventPAMSessionActivationReleased, 1}:                                               privacyPayloadShape[PAMSessionActivationReleased](),
		{EventPAMSessionTargetCleanup, 1}:                                                    privacyPayloadShape[PAMSessionTargetCleanup](),
		{EventPAMSessionExpired, 1}:                                                          privacyPayloadShape[PAMSessionExpired](),
		{EventPAMSessionRevocationRequested, 1}:                                              privacyPayloadShape[PAMSessionRevocationRequested](),
		{EventPAMSessionRevocationFailed, 1}:                                                 privacyPayloadShape[PAMSessionRevocationFailed](),
		{EventPAMSessionRevoked, 1}:                                                          privacyPayloadShape[PAMSessionRevoked](),
		{EventAgentHeartbeat, 1}:                                                             privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentHeartbeat, AgentHeartbeatPluginCensusSchemaVersion}:                       privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentHeartbeat, AgentHeartbeatRevocationCacheSchemaVersion}:                    privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentHeartbeat, AgentHeartbeatExecutorCensusSchemaVersion}:                     privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentHeartbeat, AgentHeartbeatSSHKRLSchemaVersion}:                             privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentHeartbeat, AgentHeartbeatClockSchemaVersion}:                              privacyPayloadShape[agentHeartbeatBeforeSSHTrust](),
		{EventAgentCertEnrolled, 1}:                                                          privacyPayloadShape[AgentCertEnrolled](),
		{EventAgentCertEnrolled, AgentCertEnrolledPublicIDsSchemaVersion}:                    privacyPayloadShape[AgentCertEnrolled](),
		{EventAgentCertLegacyBound, 1}:                                                       privacyPayloadShape[AgentCertEnrolled](),
		{EventAgentCertRenewed, 1}:                                                           privacyPayloadShape[privacyAgentCertRenewedV1](),
		{EventAgentCertRenewed, AgentCertRenewedRolesSchemaVersion}:                          privacyPayloadShape[privacyAgentCertRenewedV2](),
		{EventAgentCertRenewed, AgentCertRenewedBindingSchemaVersion}:                        privacyPayloadShape[AgentCertRenewed](),
		{EventAgentRolesGranted, 1}:                                                          privacyPayloadShape[AgentRolesGranted](),
		{EventKMIPClientRegistered, 1}:                                                       privacyPayloadShape[KMIPClientRegistered](),
		{EventKMIPClientEnrollmentIssued, 1}:                                                 privacyPayloadShape[KMIPClientEnrollmentIssued](),
		{EventKMIPClientEnrolled, 1}:                                                         privacyPayloadShape[KMIPClientEnrolled](),
		{EventKMIPClientRemoved, 1}:                                                          privacyPayloadShape[KMIPClientRemoved](),
		{EventAgentCertRevoked, 1}:                                                           privacyPayloadShape[AgentCertRevoked](),
		{EventAgentOffboarded, 1}:                                                            privacyPayloadShape[AgentOffboarded](),
		{EventProfileCreated, 1}:                                                             privacyPayloadShape[privacyProfileV1](),
		{EventProfileUpdated, 1}:                                                             privacyPayloadShape[privacyProfileV1](),
		{EventProfileCreated, ProfileEventSchemaVersion}:                                     privacyPayloadShape[ProfileVersioned](),
		{EventProfileUpdated, ProfileEventSchemaVersion}:                                     privacyPayloadShape[ProfileVersioned](),
		{EventDiscoverySegmentUpserted, 1}:                                                   privacyPayloadShape[DiscoverySegmentUpserted](),
		{EventDiscoverySourceUpserted, 1}:                                                    privacyPayloadShape[DiscoverySourceUpserted](),
		{EventInspectionDiscoveryQueued, 1}:                                                  privacyPayloadShape[inspectiondiscovery.Command](),
		{EventSSHTrustCollectionQueued, 1}:                                                   privacyPayloadShape[sshcollection.Command](),
		{EventDiscoveryRunQueued, 1}:                                                         privacyPayloadShape[privacyDiscoveryRunQueued](),
		{EventDiscoveryRunQueued, DiscoveryEnrollmentGroupsQueuedSchemaVersion}:              privacyPayloadShape[privacyDiscoveryEnrollmentGroupsQueued](),
		{EventDiscoveryRunQueued, DiscoveryEndpointProbeQueuedSchemaVersion}:                 privacyPayloadShape[privacyDiscoveryEndpointProbeQueued](),
		{EventDiscoveryRunQueued, DiscoveryDirectoryTLSQueuedSchemaVersion}:                  privacyPayloadShape[privacyDiscoveryDirectoryTLSQueued](),
		{EventRevocationProbeQueued, 1}:                                                      privacyPayloadShape[privacyRevocationProbeV1](),
		{EventRevocationProbeQueued, RevocationDirectoryTLSQueuedSchemaVersion}:              privacyPayloadShape[revocationhealth.Intent](),
		{EventRevocationHealthObserved, 1}:                                                   privacyPayloadShape[revocationhealth.Observed](),
		{EventMigrationRunRecorded, 1}:                                                       privacyPayloadShape[MigrationRunRecorded](),
		{EventMigrationLedRunStarted, 1}:                                                     privacyPayloadShape[MigrationRunRecorded](),
		{EventMigrationLedRunAdvanced, 1}:                                                    privacyPayloadShape[MigrationRunRecorded](),
		{EventDiscoveryFindingRecorded, 1}:                                                   privacyPayloadShape[DiscoveryFindingRecorded](),
		{EventDiscoveryFindingRecorded, DiscoveryAttackPathFindingSchemaVersion}:             privacyPayloadShape[DiscoveryAttackPathFindingRecorded](),
		{EventDiscoveryRunCompleted, DiscoveryDiagnosticsSchemaVersion}:                      privacyPayloadShape[DiscoveryRunCompleted](),
		{EventDiscoveryFindingTriageChanged, 1}:                                              privacyPayloadShape[DiscoveryFindingTriageChanged](),
		{EventDiscoveryFindingProviderAction, 1}:                                             privacyPayloadShape[DiscoveryFindingProviderAction](),
		{EventComplianceReportScheduleUpserted, 1}:                                           privacyPayloadShape[ComplianceReportScheduleUpserted](),
		{EventComplianceReportRunRecorded, 1}:                                                privacyPayloadShape[ComplianceReportRunRecorded](),
		{EventSecretRotationScheduleRan, 1}:                                                  privacyPayloadShape[privacySecretRotationRunV1](),
		{EventSecretRotationScheduleRan, 2}:                                                  privacyPayloadShape[privacySecretRotationRunV2](),
		{EventSecretRotationScheduleRan, 3}:                                                  privacyPayloadShape[SecretRotationScheduleRan](),
		{EventNotificationRoutingPolicyUpserted, 1}:                                          privacyPayloadShape[NotificationRoutingPolicyUpserted](),
		{EventNotificationThresholdDelivered, 1}:                                             privacyPayloadShape[NotificationThresholdDelivered](),
		{EventIncidentExecutionRecorded, 1}:                                                  privacyPayloadShape[IncidentExecutionRecorded](),
		{EventIncidentFleetReissuanceRecorded, 1}:                                            privacyPayloadShape[IncidentFleetReissuanceRecorded](),
		{EventRemediationPlaybookRunRecorded, 1}:                                             privacyPayloadShape[RemediationPlaybookRunRecorded](),
		{EventNHIAccessReviewCampaignStarted, 1}:                                             privacyPayloadShape[NHIAccessReviewCampaignStarted](),
		{EventNHIAccessReviewItemDecided, 1}:                                                 privacyPayloadShape[NHIAccessReviewItemDecided](),
		{EventNHIAccessReviewItemRevocationRecorded, 1}:                                      privacyPayloadShape[NHIAccessReviewItemRevocationRecorded](),
		{EventNHIAccessReviewItemClosed, 1}:                                                  privacyPayloadShape[NHIAccessReviewItemClosed](),
		{EventAccessChangeRequestCreated, 1}:                                                 privacyPayloadShape[AccessChangeRequestCreated](),
		{EventAccessChangeRequestDecided, 1}:                                                 privacyPayloadShape[AccessChangeRequestDecided](),
		{EventCertificateRevoked, 1}:                                                         privacyPayloadShape[CertificateRevoked](),
		{EventCertificateSubjectKeyCompromised, 1}:                                           privacyPayloadShape[CertificateSubjectKeyCompromised](),
		{EventKeyCompromiseCAEffectCompleted, 1}:                                             privacyPayloadShape[KeyCompromiseCAEffectCompleted](),
		{EventKeyCompromiseEffectRetried, 1}:                                                 privacyPayloadShape[KeyCompromiseEffectRetried](),
		{EventCertificateRevocationBatchApplied, 1}:                                          privacyPayloadShape[CertificateRevocationBatchApplied](),
		{EventCertificateRevocationBatchApplied, CertificateExternalRevocationSchemaVersion}: privacyPayloadShape[CertificateRevocationBatchApplied](),
		{EventCertificateRecorded, 1}:                                                        privacyPayloadShape[privacyCertificateRecordedV1](),
		{EventCAEndEntityIssued, CAEndEntityInventorySchemaVersion}:                          privacyPayloadShape[privacyHierarchyInventoriedLeafV3](),
		{EventCAEndEntityIssued, CAEndEntityApprovedInventorySchemaVersion}:                  privacyPayloadShape[privacyHierarchyInventoriedLeafV4](),
		{EventCertificateRecorded, CertificateApprovalEventSchemaVersion}:                    privacyPayloadShape[privacyCertificateRecordedV3](),
		{EventCertificateRecorded, CertificateValidityEventSchemaVersion}:                    privacyPayloadShape[privacyCertificateRecordedV4](),
		{EventCertificateRecorded, CertificateObservationEventSchemaVersion}:                 privacyPayloadShape[privacyCertificateObservedV5](),
		{EventCertificateCustodyAttested, 1}:                                                 privacyPayloadShape[CertificateCustodyAttested](),
		{EventCertificateCustodyDeviceAttested, 1}:                                           privacyPayloadShape[CertificateCustodyDeviceAttested](),
		{EventPrivacySubjectErased, 1}:                                                       privacyPayloadShape[privacySubjectErasedV1](),
		{EventPrivacySubjectErased, PrivacySubjectErasedOperationEventSchemaVersion}:         privacyPayloadShape[privacySubjectErasedV2](),
		{EventPrivacySubjectErased, PrivacySubjectErasedEventSchemaVersion}:                  privacyPayloadShape[privacySubjectErasedV3](),
		{EventPrivacyRetentionEnforced, 1}:                                                   privacyPayloadShape[PrivacyRetentionEnforced](),
		{EventPrivacyArchiveErasureAttested, 1}:                                              privacyPayloadShape[PrivacyArchiveErasureAttested](),
	}
	for _, eventType := range []string{
		EventIdentityIssued, EventIdentityDeployed, EventIdentityRevoked,
		EventIdentityRenewing, EventIdentityRenewed, EventIdentityRetired, EventIdentityHandedOver,
		EventIdentityRenewalFailed, EventIdentityRenewalRecovered,
	} {
		shapes[privacyEventPolicyKey{EventType: eventType, Version: 1}] = privacyPayloadShape[privacyIdentityTransitionV1]()
		shapes[privacyEventPolicyKey{EventType: eventType, Version: LifecycleEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV2]()
		shapes[privacyEventPolicyKey{EventType: eventType, Version: LifecycleSideEffectEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV3]()
		shapes[privacyEventPolicyKey{EventType: eventType, Version: LifecycleApprovalEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV4]()
	}
	shapes[privacyEventPolicyKey{EventType: EventIdentityTakenBack, Version: 1}] = privacyPayloadShape[privacyIdentityTransitionV1]()
	shapes[privacyEventPolicyKey{EventType: EventIdentityRenewing, Version: LifecycleSelectedRenewalEventSchemaVersion}] = privacyPayloadShape[privacySelectedRenewal]()
	shapes[privacyEventPolicyKey{EventType: EventIdentityIssued, Version: LifecycleIssuanceEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV5]()
	shapes[privacyEventPolicyKey{EventType: EventIdentityRevoked, Version: LifecycleKeyCompromiseEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV8]()
	for _, eventType := range []string{EventIdentityDeployed, EventIdentityRenewed, EventIdentityRenewalRecovered} {
		shapes[privacyEventPolicyKey{EventType: eventType, Version: LifecycleOwnershipReadinessEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV6]()
	}
	for _, eventType := range []string{EventIdentityIssued, EventIdentityDeployed, EventIdentityRenewed, EventIdentityUndeployed} {
		shapes[privacyEventPolicyKey{EventType: eventType, Version: LifecycleCompletedSideEffectEventSchemaVersion}] = privacyPayloadShape[privacyIdentityTransitionV7]()
	}
	addCACeremonyPrivacyShapes(shapes)
	addEventProtectionPrivacyShapes(shapes)
	addSSHTrustFleetPrivacyShapes(shapes)
	addSSHKRLAdoptionPrivacyShapes(shapes)
	addHostFilePrivacyShapes(shapes)
	addUncertainDeliveryPrivacyShapes(shapes)
	shapes[privacyEventPolicyKey{EventMCPToolAuthorized, 1}] = privacyPayloadShape[MCPToolAuthorized]()
	shapes[privacyEventPolicyKey{EventPKIEngineRequestAuthorized, 1}] = privacyPayloadShape[PKIEngineRequestAuthorized]()
	shapes[privacyEventPolicyKey{EventGovernanceChangeAuthorized, 1}] = privacyPayloadShape[GovernanceChangeAuthorized]()
	addServiceDependentPrivacyShapes(shapes)
	addWindowsLocalAccountPrivacyShapes(shapes)
	addWindowsLocalRotationPrivacyShapes(shapes)
	addPAMDiscoveryOutboxPrivacyShapes(shapes)
	addADCSDecisionPrivacyShapes(shapes)
	addListenerSessionsPrivacyShapes(shapes)
	// N1-L2: the CA database read carries its pending requests' requested
	// names and requesters, so it has an exact policy, not a closed shape.
	shapes[privacyEventPolicyKey{EventADCSDatabaseIngested, 1}] = privacyPayloadShape[ADCSDatabaseIngested]()
	addExternalCAHeldPrivacyShapes(shapes)
	addExternalCAAnswerPrivacyShapes(shapes)
	addDestinationCertificatePrivacyShapes(shapes)
	addKeyStoragePrivacyShapes(shapes)
	addInstallationRetryPrivacyShapes(shapes)
	addMDMCheckInPrivacyShapes(shapes)
	addMDMCheckInWavePrivacyShapes(shapes)
	addFactoryPrivacyShapes(shapes)
	addExpiryResponsePrivacyShapes(shapes)
	shapes[privacyEventPolicyKey{EventNotificationRetryRequested, 1}] = privacyPayloadShape[store.NotificationRetry]()
	addIncidentClosedPrivacyShapes(shapes)
	addIncidentDeclarationPrivacyShapes(shapes)
	addOrderedRolloutPrivacyShapes(shapes)
	addBreakglassOfflinePrivacyShapes(shapes)
	addKeyVaultDisablePrivacyShapes(shapes)
	addCertificatePresencePrivacyShapes(shapes)
	addSlackAppPrivacyShapes(shapes)
	addCredentialActivityPrivacyShapes(shapes)
	addInstallSetupPrivacyShapes(shapes)
	addLocalSignInPrivacyShapes(shapes)
	addSecretProjectPrivacyShapes(shapes)
	addRehearsalPrivacyShapes(shapes)
	addAccessBundlePrivacyShapes(shapes)
	addSwitchingImportPrivacyShapes(shapes)
	addSwitchingWavePrivacyShapes(shapes)
	addIssuerMovePrivacyShapes(shapes)
	addITSMTicketPrivacyShapes(shapes)
	addBrokerAgentPrivacyShapes(shapes)
	addWorkloadIdentityPrivacyShapes(shapes)
	shapes[privacyEventPolicyKey{EventApplicationCatalogReviewed, 1}] = privacyPayloadShape[ApplicationCatalogReviewed]()
	shapes[privacyEventPolicyKey{EventApplicationRecheckRequested, 1}] = privacyPayloadShape[store.ApplicationRecheck]()
	shapes[privacyEventPolicyKey{EventApplicationBackendsReviewed, 1}] = privacyPayloadShape[ApplicationBackendsReviewed]()
	shapes[privacyEventPolicyKey{EventAgentHeartbeat, AgentHeartbeatSSHTrustSchemaVersion}] = privacyPayloadShape[agentHeartbeatBeforeRelayEgress]()
	shapes[privacyEventPolicyKey{EventAgentHeartbeat, AgentHeartbeatRelayEgressSchemaVersion}] = privacyPayloadShape[AgentHeartbeat]()
	copyOutboxRefPolicies(shapes)
	copyCertificateAgentCSRPolicies(shapes)
	copyCertificateReprotectionCutoverPolicies(shapes)
	copyStreamRefPolicies(shapes)
	return shapes
}

// projectorPrivacyPayloadShapes closes schemas whose current privacy posture is
// explicit refusal rather than a field rewrite. The concrete payload type still
// matters: required append/import mode must reject a new field under the same
// version even when the existing schema was designed to carry no personal data.
func projectorPrivacyPayloadShapes() map[privacyEventPolicyKey]events.PrivacyPayloadShape {
	shapes := map[privacyEventPolicyKey]events.PrivacyPayloadShape{
		{EventSecretStaticRotationQueued, 1}:                                 privacyPayloadShape[SecretStaticRotationQueued](),
		{EventSecretStaticRotationAdvanced, 1}:                               privacyPayloadShape[privacySecretStaticRotationAdvancedV1](),
		{EventSecretStaticRotationAdvanced, 2}:                               privacyPayloadShape[SecretStaticRotationAdvanced](),
		{EventCAIssuedCertificate, CAIssuedCertificateEvidenceSchemaVersion}: privacyPayloadShape[privacyCAIssuedEvidenceV2](),
		{EventCAIssuedCertificate, CASecretInventorySchemaVersion}:           privacyPayloadShape[CASecretCertificateInventoried](),
		{EventCAEndEntityIssued, CAIssuedCertificateEvidenceSchemaVersion}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyCAIssuedEvidenceV2](),
			privacyPayloadShape[privacyHierarchyLeafIssuedV2](),
			privacyPayloadShape[privacyHierarchyMigrationLeafIssuedV2](),
			privacyPayloadShape[privacyHierarchyRoutedLeafIssuedV2](),
		),
		{audit.EventTypeArchived, audit.ArchivedEventSchemaVersion}: privacyPayloadShape[audit.ArchivedEvent](),
		// A234: a released segment's opaque ID, digest and record range only.
		{audit.EventTypeArchiveDownloaded, audit.ArchiveDownloadedSchemaVersion}: privacyPayloadShape[audit.ArchiveDownloaded](),
		// A timestamp over a chain head: public certificates and hashes only.
		{auditanchor.EventTypeAnchored, auditanchor.AnchoredEventSchemaVersion}: privacyPayloadShape[auditanchor.AnchoredEvent](),
		// The TSA's own certificate and its revocation: public PKI material.
		{EventTSACertificateRegistered, 1}: privacyPayloadShape[TSACertificateRegistered](),
		{EventTSACertificateRevoked, 1}:    privacyPayloadShape[TSACertificateRevoked](),
		// A180: an observer's configuration (a name, an https URL, a secret://
		// reference) and what it saw at an endpoint: certificate fingerprints
		// and endpoint names, no personal data.
		{EventObserverRegistered, 1}:  privacyPayloadShape[ObserverRegistered](),
		{EventObserverUpdated, 1}:     privacyPayloadShape[ObserverRegistered](),
		{EventObservationRecorded, 1}: privacyPayloadShape[ObservationRecorded](),
		// A205: a SPIRE server's JWT signing key: a key ID, a public key and
		// an expiry, no personal data.
		{EventSPIFFEUpstreamJWTKeyPublished, 1}: privacyPayloadShape[SPIFFEUpstreamJWTKeyPublished](),
		// N0025: a revocation names a key ID and the administrator's reason.
		{EventSPIFFEUpstreamJWTKeyRevoked, 1}: privacyPayloadShape[SPIFFEUpstreamJWTKeyRevoked](),
		// OD-8: a SPIRE server's standing approval: the authority, the
		// plugin's token subject, a trust domain, a CA spec and identifiers;
		// a revocation reason is the administrator's own words.
		{EventCAUpstreamStandingApprovalGranted, 1}: privacyPayloadShape[CAUpstreamStandingApprovalGranted](),
		{EventCAUpstreamStandingApprovalRevoked, 1}: privacyPayloadShape[CAUpstreamStandingApprovalRevoked](),
		{EventCAUpstreamStandingApprovalSigned, 1}:  privacyPayloadShape[CAUpstreamStandingApprovalSigned](),
		// OD-9: an access bundle's standing approval: the bundle, one
		// account and role, the administrators' subjects and their own
		// reasons; a use names the run, its principal and the request.
		{EventAccessBundleStandingApprovalGranted, 1}: privacyPayloadShape[AccessBundleStandingApprovalGranted](),
		{EventAccessBundleStandingApprovalRevoked, 1}: privacyPayloadShape[AccessBundleStandingApprovalRevoked](),
		{EventAccessBundleStandingApprovalUsed, 1}:    privacyPayloadShape[AccessBundleStandingApprovalUsed](),
		// MSP-2: a customer's usage period pushed to a billing target: the
		// target, the period, the company identifier in the operator's own
		// billing system, metered counts, the signed evidence and its digest,
		// and a machine reason or response status; no personal data.
		{EventBillingSyncQueued, 1}:        privacyPayloadShape[BillingSyncPushEvent](),
		{EventBillingSyncHeld, 1}:          privacyPayloadShape[BillingSyncPushEvent](),
		{EventBillingSyncDelivered, 1}:     privacyPayloadShape[BillingSyncPushEvent](),
		{EventBillingSyncFailed, 1}:        privacyPayloadShape[BillingSyncPushEvent](),
		{EventPSATicketRequested, 1}:       privacyPayloadShape[PSATicketEvent](),
		{EventPSATicketRecorded, 1}:        privacyPayloadShape[PSATicketEvent](),
		{EventRMMDeviceObserved, 1}:        privacyPayloadShape[RMMDeviceEvent](),
		{EventRMMDeviceActionRequested, 1}: privacyPayloadShape[RMMDeviceEvent](),
		{EventRMMDeviceActionRecorded, 1}:  privacyPayloadShape[RMMDeviceEvent](),
		{EventDocRecordRecorded, 1}:        privacyPayloadShape[DocRecordEvent](),
		{EventWorkloadJWTKeyRotated, 1}:    privacyPayloadShape[WorkloadJWTKeyRotated](),
		// A211: issuer certificates a scan saw served with a leaf: public PKI
		// material and digests.
		{EventScannedCertificateChainObserved, 1}: privacyPayloadShape[ScannedCertificateChainObserved](),
		// Both producers already emit v1. The required managed_offering field
		// distinguishes the managed variant; each alternative remains closed.
		{EventTenantRegistered, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[tenantRegistered](),
			privacyPayloadShape[ManagedTenantRegistered](),
		),
		{EventTenantOffboarded, 1}:                                                   privacyPayloadShape[tenantOffboarded](),
		{EventOwnershipReconciled, 1}:                                                privacyPayloadShape[OwnershipReconciled](),
		{EventCMDBScheduleConfigured, 1}:                                             privacyPayloadShape[CMDBScheduleConfigured](),
		{EventCMDBSweepDispatched, 1}:                                                privacyPayloadShape[CMDBSweepDispatched](),
		{EventCMDBSweepPageObserved, 1}:                                              privacyPayloadShape[CMDBSweepPageObserved](),
		{EventCMDBSweepFailed, 1}:                                                    privacyPayloadShape[CMDBSweepFailed](),
		{EventTicketIntakeConfigured, 1}:                                             privacyPayloadShape[privacyTicketIntakeConfiguredV1](),
		{EventTicketIntakeConfigured, 2}:                                             privacyPayloadShape[TicketIntakeConfigured](),
		{EventTicketIntakeDeleted, 1}:                                                privacyPayloadShape[TicketIntakeDeleted](),
		{EventTicketIntakeSweepDispatched, 1}:                                        privacyPayloadShape[privacyTicketIntakeSweepDispatchedV1](),
		{EventTicketIntakeSweepDispatched, 2}:                                        privacyPayloadShape[TicketIntakeSweepDispatched](),
		{EventTicketIntakeSweepPageObserved, 1}:                                      privacyPayloadShape[privacyTicketIntakeSweepPageObservedV1](),
		{EventTicketIntakeSweepPageObserved, 2}:                                      privacyPayloadShape[TicketIntakeSweepPageObserved](),
		{EventTicketIntakeSweepFailed, 1}:                                            privacyPayloadShape[privacyTicketIntakeSweepFailedV1](),
		{EventTicketIntakeSweepFailed, 2}:                                            privacyPayloadShape[TicketIntakeSweepFailed](),
		{EventEnrollmentDiagnosticObserved, 1}:                                       privacyPayloadShape[enrollmentDiagnosticObservedV1](),
		{EventEnrollmentDiagnosticObserved, EnrollmentDiagnosticEventSchemaVersion}:  privacyPayloadShape[EnrollmentDiagnosticObserved](),
		{EventEnrollmentDiagnosticVerificationQueued, 1}:                             privacyPayloadShape[EnrollmentDiagnosticVerificationQueued](),
		{EventMDMDeviceCorrelated, 1}:                                                privacyPayloadShape[MDMDeviceCorrelated](),
		{EventMDMPollConfigured, 1}:                                                  privacyPayloadShape[MDMPollConfigured](),
		{EventEdgeSegmentPolicySet, 1}:                                               privacyPayloadShape[edgeSegmentPolicySetV1](),
		{EventEdgeSegmentPolicySet, EdgeCustodyEventSchemaVersion}:                   privacyPayloadShape[EdgeSegmentPolicySet](),
		{EventEdgeDelegationIssued, 1}:                                               privacyPayloadShape[edgeDelegationIssuedV1](),
		{EventEdgeDelegationIssued, EdgeCustodyEventSchemaVersion}:                   privacyPayloadShape[EdgeDelegationIssued](),
		{EventEdgeDelegationRevoked, 1}:                                              privacyPayloadShape[EdgeDelegationRevoked](),
		{EventEdgeIssuanceReconciled, 1}:                                             privacyPayloadShape[EdgeIssuanceReconciled](),
		{EventADCSDatabaseCollectionRequested, 1}:                                    privacyPayloadShape[ADCSDatabaseCollectionRequested](),
		{EventRogueCertificateRevocationRequested, 1}:                                privacyPayloadShape[RogueCertificateRevocationRequested](),
		{EventRogueCertificateRevokedAtIssuer, 1}:                                    privacyPayloadShape[RogueCertificateRevokedAtIssuer](),
		{EventADCSInventoryObserved, 1}:                                              privacyPayloadShape[adcsdiscovery.InventoryObservedV1](),
		{EventADCSInventoryObserved, 2}:                                              privacyPayloadShape[adcsdiscovery.InventoryObservedV2](),
		{EventADCSInventoryObserved, adcsdiscovery.InventoryMembershipSchemaVersion}: privacyPayloadShape[adcsdiscovery.InventoryObservedV3](),
		{EventADCSInventoryObserved, adcsdiscovery.InventoryEventSchemaVersion}:      privacyPayloadShape[adcsdiscovery.InventoryObserved](),
		{EventADCSTemplateDriftObserved, 1}:                                          privacyPayloadShape[privacyADCSTemplateDriftV1](),
		{EventADCSTemplateDriftWorsened, 1}:                                          privacyPayloadShape[privacyADCSTemplateDriftV1](),
		{EventADCSTemplateDriftObserved, ADCSTemplateDriftEventSchemaVersion}:        privacyPayloadShape[ADCSTemplateDriftObserved](),
		{EventADCSTemplateDriftWorsened, ADCSTemplateDriftEventSchemaVersion}:        privacyPayloadShape[ADCSTemplateDriftObserved](),
		{EventOwnershipConflictResolved, 1}:                                          privacyPayloadShape[OwnershipConflictResolved](),
		{EventAgentUpgradeCampaignOpened, 1}:                                         privacyPayloadShape[AgentUpgradeCampaignOpened](),
		{EventAgentUpgradeCampaignAdvanced, 1}:                                       privacyPayloadShape[AgentUpgradeCampaignAdvanced](),
		{EventAgentUpgradeRingAssigned, 1}:                                           privacyPayloadShape[AgentUpgradeRingAssigned](),
		{EventAgentUpgradeReported, 1}:                                               privacyPayloadShape[AgentUpgradeReported](),
		{EventIdentityRenewalPaused, 1}:                                              privacyPayloadShape[IdentityRenewalPaused](),
		{EventIdentityRenewalResumed, 1}:                                             privacyPayloadShape[IdentityRenewalResumed](),
		{EventIdentityReplacementEnded, 1}:                                           privacyPayloadShape[IdentityReplacementEnded](),
		{EventAgentUpgradeRingDispatched, 1}:                                         privacyPayloadShape[AgentUpgradeRingDispatched](),
		{EventIssuerCreated, 1}:                                                      privacyPayloadShape[IssuerCreated](),
		{EventCertificateSuperseded, 1}:                                              privacyPayloadShape[CertificateSuperseded](),
		{EventCertificateReprotectionCutover, 1}:                                     privacyPayloadShape[CertificateReprotectionCutover](),
		{EventCAIssuedCertificate, 1}:                                                privacyPayloadShape[privacyCAIssuedSerialV1](),
		{EventCACertificateInventoryRecovered, 1}:                                    privacyPayloadShape[CACertificateInventoryRecovered](),
		{EventCACertificateTakenBack, 1}:                                             privacyPayloadShape[CACertificateTakenBack](),
		{EventCACertificateRevoked, 1}:                                               privacyPayloadShape[CACertificateRevoked](),
		{EventCARootCreated, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyLegacyCARootCreated](),
			privacyPayloadShape[privacyLegacyCARootCreatedWithSigner](),
			privacyPayloadShape[privacyLegacyOfflineCARootCreated](),
		),
		{EventCARootCreated, CAAuthorityCreatedEventSchemaVersion}:       privacyPayloadShape[CAAuthorityCreated](),
		{EventCAAuthorityImported, 1}:                                    privacyPayloadShape[privacyLegacyCAAuthorityImported](),
		{EventCAAuthorityImported, CAAuthorityCreatedEventSchemaVersion}: privacyPayloadShape[CAAuthorityCreated](),
		{EventCAIntermediateCreated, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyLegacyCAIntermediateCreated](),
			privacyPayloadShape[privacyLegacyCAIntermediateCreatedWithSigner](),
			privacyPayloadShape[privacyLegacyOfflineCAIntermediateCreated](),
		),
		{EventCAIntermediateCreated, CAAuthorityCreatedEventSchemaVersion}: privacyPayloadShape[CAAuthorityCreated](),
		{EventCAEndEntityIssued, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyCAIssuedSerialV1](),
			privacyPayloadShape[privacyHierarchySerialIssuedV1](),
			privacyPayloadShape[privacyHierarchyLeafIssuedV1](),
			privacyPayloadShape[privacyHierarchyMigrationLeafIssuedV1](),
			privacyPayloadShape[privacyHierarchyRoutedLeafIssuedV1](),
		),
		{EventCAAuthorityRotated, 1}:          privacyPayloadShape[CAAuthorityRotated](),
		{EventCAAuthorityLastCRLPublished, 1}: privacyPayloadShape[CAAuthorityLastCRLPublished](),
		{EventCAAuthorityRekeyed, 1}:          privacyPayloadShape[CAAuthorityRekeyed](),
		{EventCAAuthorityRevoked, 1}:          privacyPayloadShape[CAAuthorityRevoked](),
		{EventCACrossSigned, 1}:               caCrossSignedPrivacyShape(),
		{EventBreakglassIssued, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyBreakglassIssuedOffline](),
			privacyPayloadShape[privacyBreakglassIssuedOnline](),
		),
		{EventBreakglassIssued, BreakglassReconcileEventSchemaVersion}:       privacyPayloadShape[privacyBreakglassIssuedReconciledV2](),
		{EventBreakglassIssued, BreakglassOfflineEvidenceEventSchemaVersion}: privacyPayloadShape[privacyBreakglassIssuedReconciledV3](),
		{EventBreakglassCARotated, 1}:                                        privacyPayloadShape[privacyBreakglassCARotated](),
		{EventBreakglassCACrossSigned, 1}:                                    privacyPayloadShape[privacyBreakglassCACrossSigned](),
		{EventCRLPublished, 1}:                                               privacyPayloadShape[privacyLegacyCRLPublishedV1](),
		{EventCRLPublished, 2}:                                               privacyPayloadShape[privacyLegacyCRLPublishedV2](),
		{EventCRLPublished, CRLPublishedEventSchemaVersion}:                  privacyPayloadShape[CRLPublished](),
		{EventOCSPResponderRotated, 1}:                                       privacyPayloadShape[OCSPResponderRotated](),
		{EventKubernetesControllerPostureReported, 1}:                        privacyPayloadShape[KubernetesControllerPostureReported](),
		{EventKubernetesControllerPostureObserved, 1}:                        privacyPayloadShape[KubernetesControllerPostureReported](),

		{EventKubernetesTrustRolloutStarted, 1}:                                    privacyPayloadShape[KubernetesTrustRolloutStarted](),
		{EventKubernetesTrustRolloutStarted, 2}:                                    privacyPayloadShape[KubernetesTrustRolloutStarted](),
		{EventKubernetesTrustRolloutPaused, 1}:                                     privacyPayloadShape[KubernetesTrustRolloutControlled](),
		{EventKubernetesTrustRolloutResumed, 1}:                                    privacyPayloadShape[KubernetesTrustRolloutControlled](),
		{EventProfileCreated, 1}:                                                   privacyPayloadShape[ProfileVersioned](),
		{EventProfileUpdated, 1}:                                                   privacyPayloadShape[ProfileVersioned](),
		{EventDiscoveryScheduleUpserted, 1}:                                        privacyPayloadShape[DiscoveryScheduleUpserted](),
		{EventDiscoverySchedulePaused, 1}:                                          privacyPayloadShape[privacyDiscoveryScheduleControlledV1](),
		{EventDiscoveryScheduleResumed, 1}:                                         privacyPayloadShape[privacyDiscoveryScheduleControlledV1](),
		{EventDiscoveryScheduleRetired, 1}:                                         privacyPayloadShape[privacyDiscoveryScheduleControlledV1](),
		{EventDiscoverySchedulePaused, 2}:                                          privacyPayloadShape[DiscoveryScheduleControlledV2](),
		{EventDiscoveryScheduleResumed, 2}:                                         privacyPayloadShape[DiscoveryScheduleControlledV2](),
		{EventDiscoveryScheduleRetired, 2}:                                         privacyPayloadShape[DiscoveryScheduleControlledV2](),
		{EventDiscoveryRunStarted, 1}:                                              privacyPayloadShape[DiscoveryRunStarted](),
		{EventDiscoveryRunCompleted, 1}:                                            privacyPayloadShape[privacyDiscoveryRunCompletedV1](),
		{EventDiscoveryRunCompleted, DiscoveryTargetResultsEventSchemaVersion}:     privacyPayloadShape[DiscoveryRunCompleted](),
		{EventACMEDNS01ProviderConfigUpserted, 1}:                                  privacyPayloadShape[ACMEDNS01ProviderConfigUpserted](),
		{EventACMEDNS01ProviderConfigDeleted, 1}:                                   privacyPayloadShape[ACMEDNS01ProviderConfigDeleted](),
		{EventACMEDNS01Preflighted, 1}:                                             privacyPayloadShape[ACMEDNS01Preflighted](),
		{EventACMEDNS01RecordPresented, 1}:                                         privacyPayloadShape[ACMEDNS01RecordChanged](),
		{EventACMEDNS01RecordCleaned, 1}:                                           privacyPayloadShape[ACMEDNS01RecordChanged](),
		{EventACMEUpstreamAuthorizationObserved, 1}:                                privacyPayloadShape[ACMEUpstreamAuthorizationObserved](),
		{EventACMEUpstreamARIRequested, 1}:                                         privacyPayloadShape[ACMEUpstreamARIRequested](),
		{EventACMEUpstreamARIObserved, 1}:                                          privacyPayloadShape[ACMEUpstreamARIObserved](),
		{EventEndpointVerified, 1}:                                                 privacyPayloadShape[EndpointVerificationObserved](),
		{EventEndpointTrafficObserved, 1}:                                          privacyPayloadShape[EndpointTrafficObserved](),
		{EventEndpointTrafficUnobserved, 1}:                                        privacyPayloadShape[EndpointTrafficUnobserved](),
		{EventEndpointVerified, endpointVerificationAlertEventSchemaVersionV2}:     privacyPayloadShape[endpointVerificationObservedWithAlertV2](),
		{EventEndpointVerified, EndpointVerificationAlertEventSchemaVersion}:       privacyPayloadShape[EndpointVerificationObservedWithAlert](),
		{EventMDMSCEPPolicyUpserted, 1}:                                            privacyPayloadShape[MDMSCEPPolicyUpserted](),
		{EventMDMSCEPPolicyDeleted, 1}:                                             privacyPayloadShape[MDMSCEPPolicyDeleted](),
		{EventMDMSCEPChallengeRotated, 1}:                                          privacyPayloadShape[MDMSCEPChallengeRotated](),
		{EventWorkloadAttesterTrustSourceUpserted, 1}:                              privacyPayloadShape[WorkloadAttesterTrustSourceUpserted](),
		{EventWorkloadAttesterTrustSourceUpserted, 2}:                              privacyPayloadShape[WorkloadAttesterTrustSourceUpserted](),
		{EventWorkloadAttesterTrustSourceRotated, 1}:                               privacyPayloadShape[WorkloadAttesterTrustSourceRotated](),
		{EventWorkloadAttesterTrustSourceRevoked, 1}:                               privacyPayloadShape[WorkloadAttesterTrustSourceRevoked](),
		{EventWorkloadAttesterTrustSourceDeleted, 1}:                               privacyPayloadShape[WorkloadAttesterTrustSourceDeleted](),
		{EventSecretRotationScheduleUpserted, 1}:                                   privacyPayloadShape[SecretRotationScheduleUpserted](),
		{EventSecretRotationSchedulePaused, 1}:                                     privacyPayloadShape[SecretRotationScheduleControlled](),
		{EventSecretRotationSchedulePaused, 2}:                                     privacyPayloadShape[SecretRotationScheduleControlledV2](),
		{EventSecretRotationScheduleResumed, 1}:                                    privacyPayloadShape[SecretRotationScheduleControlled](),
		{EventSecretRotationScheduleResumed, 2}:                                    privacyPayloadShape[SecretRotationScheduleControlledV2](),
		{EventSecretRotationScheduleRetired, 1}:                                    privacyPayloadShape[SecretRotationScheduleControlled](),
		{EventSecretRotationScheduleRetired, 2}:                                    privacyPayloadShape[SecretRotationScheduleControlledV2](),
		{EventSecretRotationScheduleRan, 1}:                                        privacyPayloadShape[SecretRotationScheduleRan](),
		{EventNotificationRead, 1}:                                                 privacyPayloadShape[NotificationRead](),
		{EventNotificationChannelUpserted, 1}:                                      privacyPayloadShape[NotificationChannelUpserted](),
		{EventNotificationChannelDeleted, 1}:                                       privacyPayloadShape[NotificationChannelDeleted](),
		{EventNotificationRoutingPolicyDeleted, 1}:                                 privacyPayloadShape[NotificationRoutingPolicyDeleted](),
		{EventNotificationTestQueued, 1}:                                           privacyPayloadShape[NotificationTestQueued](),
		{EventNotificationDeliveryRecorded, 1}:                                     privacyPayloadShape[privacyNotificationDeliveryRecordedV1](),
		{EventNotificationDeliveryRecorded, 2}:                                     privacyPayloadShape[NotificationDeliveryRecorded](),
		{EventCBOMAssetObserved, 1}:                                                privacyPayloadShape[CBOMAssetObserved](),
		{EventCBOMAssetsObserved, 1}:                                               privacyPayloadShape[CBOMAssetsObserved](),
		{EventCBOMTLSAssessed, 1}:                                                  privacyPayloadShape[store.CBOMTLSAssessment](),
		{EventCBOMSourceReconciled, 1}:                                             privacyPayloadShape[CBOMSourceReconciled](),
		{EventCBOMImportReconciled, 1}:                                             privacyPayloadShape[CBOMImportReconciled](),
		{EventDeploymentTargetUpserted, 1}:                                         privacyPayloadShape[DeploymentTargetUpserted](),
		{EventDeploymentTargetDeleted, 1}:                                          privacyPayloadShape[DeploymentTargetDeleted](),
		{EventIdentityConnectorTargetBound, 1}:                                     privacyPayloadShape[privacyIdentityConnectorTargetBoundV1](),
		{EventIdentityConnectorTargetBound, 2}:                                     privacyPayloadShape[IdentityConnectorTargetBound](),
		{EventConnectorDeliveryRecorded, 1}:                                        privacyPayloadShape[privacyConnectorDeliveryRecordedV1](),
		{EventConnectorDeliveryRecorded, ConnectorReceiverCompletionSchemaVersion}: privacyPayloadShape[ConnectorDeliveryRecorded](),
		{EventConnectorDeliveryRecorded, ConnectorDeliveryTargetSchemaVersion}:     privacyPayloadShape[ConnectorDeliveryAtTarget](),
		{EventLifecycleRotationRecorded, 1}:                                        privacyPayloadShape[LifecycleRotationRecorded](),
		{EventOutboxReconciliationConflictRecorded, 1}:                             privacyPayloadShape[OutboxReconciliationConflictRecorded](),
		{EventResponseIntegrationDispatched, 1}:                                    privacyPayloadShape[ResponseIntegrationDispatched](),
		{EventAuditFeedDestinationConfigured, 1}:                                   privacyPayloadShape[AuditFeedDestinationConfigured](),
		{EventAuditFeedScheduleChecked, 1}:                                         privacyPayloadShape[AuditFeedScheduleChecked](),
		{EventAuditFeedBatchQueued, 1}:                                             privacyPayloadShape[AuditFeedBatchQueued](),
		{EventAuditFeedBatchDelivered, 1}:                                          privacyPayloadShape[AuditFeedBatchDelivered](),
		{EventAuditFeedBatchFailed, 1}:                                             privacyPayloadShape[AuditFeedBatchFailed](),
		{EventMachineSessionStarted, 1}:                                            privacyPayloadShape[MachineSessionStarted](),
		{EventMachineSessionRevoked, 1}:                                            privacyPayloadShape[MachineSessionRevoked](),
		{EventPQCMigrationCampaignStarted, 1}:                                      privacyPayloadShape[PQCMigrationCampaignStarted](),
		{EventPQCMigrationCampaignUpdated, 1}:                                      privacyPayloadShape[PQCMigrationCampaignUpdated](),
		{EventPQCMigrationCampaignFindingDispositioned, 1}:                         privacyPayloadShape[PQCMigrationCampaignFindingDispositioned](),
		{EventPQCPilotStarted, 1}:                                                  privacyPayloadShape[PQCPilotStarted](),
		{EventPQCPilotWaveDispatched, 1}:                                           privacyPayloadShape[PQCPilotWaveDispatched](),
		{EventPQCPilotWaveAssessed, 1}:                                             privacyPayloadShape[PQCPilotWaveAssessed](),
		{EventPQCPilotReportSigned, 1}:                                             privacyPayloadShape[PQCPilotReportSigned](),
		{EventPQCPilotWaveTrafficChecked, 1}:                                       privacyPayloadShape[PQCPilotWaveTrafficChecked](),
		{EventPQCMigrationCampaignClosed, 1}:                                       privacyPayloadShape[PQCMigrationCampaignClosed](),
		{EventTenantKeyDomainMigrationStarted, 1}:                                  privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainMigrationProgressed, 1}:                               privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainMigrationCompleted, 1}:                                privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainMigrationFailed, 1}:                                   privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainSealRequested, 1}:                                     privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainSealFailed, 1}:                                        privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainSealed, 1}:                                            privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainUnsealRequested, 1}:                                   privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainUnsealed, 1}:                                          privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainRotationStarted, 1}:                                   privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainRotationProgressed, 1}:                                privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainRotationCompleted, 1}:                                 privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventTenantKeyDomainRotationFailed, 1}:                                    privacyPayloadShape[TenantKeyDomainSnapshot](),
		{EventDeploymentKEKRotationStarted, 1}:                                     privacyPayloadShape[DeploymentKEKSnapshot](),
		{EventDeploymentKEKRotationProgressed, 1}:                                  privacyPayloadShape[DeploymentKEKSnapshot](),
		{EventDeploymentKEKRotationCompleted, 1}:                                   privacyPayloadShape[DeploymentKEKSnapshot](),
		{EventDeploymentKEKRotationFailed, 1}:                                      privacyPayloadShape[DeploymentKEKSnapshot](),
		{EventLicensedCryptoMigrationStarted, 1}:                                   privacyPayloadShape[LicensedCryptoMigrationStarted](),
		{EventLicensedCryptoMigrationAssetCompleted, 1}:                            privacyPayloadShape[LicensedCryptoMigrationAssetCompleted](),
		{EventLicensedCryptoMigrationRollbackCompleted, 1}:                         privacyPayloadShape[LicensedCryptoMigrationRollbackCompleted](),
		{EventCodeSigningCompleted, 1}:                                             privacyPayloadShape[CodeSigningCompleted](),
		{EventCodeSigningCompletedNotLogged, 1}:                                    privacyPayloadShape[CodeSigningCompleted](),
		{EventCodeSigningFailed, 1}:                                                privacyPayloadShape[CodeSigningFailed](),
		{EventCodeSigningEphemeralDestroyed, 1}:                                    privacyPayloadShape[CodeSigningCommandReference](),
		{EventCodeSigningCertificateAttached, 1}:                                   privacyPayloadShape[CodeSigningCertificateAttached](),
		{EventCodeSigningCertificateDetached, 1}:                                   privacyPayloadShape[CodeSigningCertificateDetached](),
		{EventCodeSigningCSRAuthorized, 1}:                                         privacyPayloadShape[CodeSigningCSRAuthorized](),
		{EventCodeSigningCertificateRequestAuthorized, 1}:                          privacyPayloadShape[CodeSigningCSRAuthorized](),
		{EventIdentityRevocationBatchAuthorized, 1}:                                privacyPayloadShape[IdentityRevocationBatchAuthorized](),
		{EventIdentityHandOverBatchAuthorized, 1}:                                  privacyPayloadShape[IdentityRevocationBatchAuthorized](),
		{EventCodeSigningKeyDisabled, 1}:                                           privacyPayloadShape[CodeSigningKeyStateChanged](),
		{EventCodeSigningKeyEnabled, 1}:                                            privacyPayloadShape[CodeSigningKeyStateChanged](),
		{EventCodeSigningKeyCreated, 1}:                                            privacyPayloadShape[CodeSigningKeyCreated](),
		{EventCodeSigningKeyRetired, 1}:                                            privacyPayloadShape[CodeSigningKeyRetired](),
		{EventCodeSigningTransparencyRecorded, 1}:                                  privacyPayloadShape[CodeSigningTransparencyRecorded](),
		{EventManagedKeyCommandRequested, 1}:                                       privacyPayloadShape[privacyManagedKeyCommandV1](),
		{EventManagedKeyCommandRequested, ManagedKeyApprovalLegacySchemaVersion}:   privacyPayloadShape[privacyManagedKeyCommandV2](),
		{EventManagedKeyCommandRequested, ManagedKeyApprovalEventSchemaVersion}:    privacyPayloadShape[privacyManagedKeyCommandV2](),
		{EventManagedKeyCommandCompleted, 1}:                                       privacyPayloadShape[privacyManagedKeyCommandCompletedV1](),
		{EventManagedKeyCommandCompleted, ManagedKeyApprovalLegacySchemaVersion}:   privacyPayloadShape[privacyManagedKeyCommandCompletedV2](),
		{EventManagedKeyCommandCompleted, ManagedKeyApprovalEventSchemaVersion}:    privacyPayloadShape[privacyManagedKeyCommandCompletedV2](),
		{EventManagedKeyCommandFailed, 1}:                                          privacyPayloadShape[managedKeyCommandFailedV1](),
		{EventManagedKeyCommandFailed, ManagedKeyFailureEventSchemaVersion}:        privacyPayloadShape[ManagedKeyCommandFailed](),
		{EventDynamicSecretLeasePending, 1}:                                        privacyPayloadShape[privacyDynamicSecretLeasePendingV1](),
		{EventDynamicSecretLeasePending, DynamicSecretEventSchemaVersion}:          privacyPayloadShape[privacyDynamicSecretLeasePendingV2](),
		{EventDynamicSecretLeasePrepared, 1}:                                       privacyPayloadShape[privacyDynamicSecretLeasePreparedV1](),
		{EventDynamicSecretLeasePrepared, DynamicSecretEventSchemaVersion}:         privacyPayloadShape[privacyDynamicSecretLeasePreparedV2](),
		{EventDynamicSecretLeaseIssued, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyDynamicSecretLegacyLeaseAudit](),
			privacyPayloadShape[privacyDynamicSecretLeaseIssuedV1](),
		),
		{EventDynamicSecretLeaseIssued, DynamicSecretEventSchemaVersion}:         privacyPayloadShape[privacyDynamicSecretLeaseIssuedV2](),
		{EventDynamicSecretLeaseIssuanceFailed, 1}:                               privacyPayloadShape[privacyDynamicSecretLeaseFailureV1](),
		{EventDynamicSecretLeaseIssuanceFailed, DynamicSecretEventSchemaVersion}: privacyPayloadShape[privacyDynamicSecretLeaseFailureV2](),
		{EventDynamicSecretLeaseRenewed, 1}: events.PrivacyPayloadShapeOneOf(
			privacyPayloadShape[privacyDynamicSecretLegacyLeaseAudit](),
			privacyPayloadShape[privacyDynamicSecretLeaseRenewedV1](),
		),
		{EventDynamicSecretLeaseRenewed, DynamicSecretEventSchemaVersion}:                  privacyPayloadShape[privacyDynamicSecretLeaseRenewedV2](),
		{EventDynamicSecretLeaseRevocationRequested, 1}:                                    privacyPayloadShape[privacyDynamicSecretLeaseRevocationRequestedV1](),
		{EventDynamicSecretLeaseRevocationRequested, DynamicSecretEventSchemaVersion}:      privacyPayloadShape[privacyDynamicSecretLeaseRevocationRequestedV2](),
		{EventDynamicSecretLeaseRevocationRetryRequested, DynamicSecretEventSchemaVersion}: privacyPayloadShape[privacyDynamicSecretLeaseRevocationRetryRequestedV2](),
		{EventDynamicSecretLeaseRevocationCompleted, 1}:                                    privacyPayloadShape[privacyDynamicSecretLeaseRevocationCompletedV1](),
		{EventDynamicSecretLeaseRevocationCompleted, DynamicSecretEventSchemaVersion}:      privacyPayloadShape[privacyDynamicSecretLeaseRevocationCompletedV2](),
		{EventDynamicSecretLeaseRevocationFailed, 1}:                                       privacyPayloadShape[privacyDynamicSecretLeaseFailureV1](),
		{EventDynamicSecretLeaseRevocationFailed, DynamicSecretEventSchemaVersion}:         privacyPayloadShape[privacyDynamicSecretLeaseFailureV2](),
		{EventDynamicSecretOperationRequested, 1}:                                          privacyPayloadShape[privacyDynamicSecretOperationRequestedV1](),
		{EventDynamicSecretOperationRequested, DynamicSecretEventSchemaVersion}:            privacyPayloadShape[privacyDynamicSecretOperationRequestedV2](),
		{EventDynamicSecretOperationCompleted, 1}:                                          privacyPayloadShape[privacyDynamicSecretOperationCompletedV1](),
		{EventDynamicSecretOperationCompleted, DynamicSecretEventSchemaVersion}:            privacyPayloadShape[privacyDynamicSecretOperationCompletedV2](),
		{EventDynamicSecretRenewalUnconfirmed, DynamicSecretEventSchemaVersion}:            privacyPayloadShape[privacyDynamicSecretOperationCompletedV2](),
		{EventDynamicSecretLeaseAccessObserved, 1}:                                         privacyPayloadShape[DynamicSecretLeaseAccessObserved](),
		{EventCredentialUsageGap, 1}:                                                       privacyPayloadShape[CredentialUsageGap](),
		{EventSecretSyncQueued, 1}:                                                         privacyPayloadShape[privacySecretSyncQueuedV1](),
		{EventSecretSyncQueued, SecretSyncEventSchemaVersion}:                              privacyPayloadShape[privacySecretSyncQueuedV2](),
		{EventSecretSyncDelivered, 1}:                                                      privacyPayloadShape[privacySecretSyncDeliveredV1](),
		{EventSecretSyncDelivered, SecretSyncEventSchemaVersion}:                           privacyPayloadShape[privacySecretSyncDeliveredV2](),
		{EventSecretSyncFailed, 1}:                                                         privacyPayloadShape[privacySecretSyncFailedV1](),
		{EventSecretSyncFailed, SecretSyncEventSchemaVersion}:                              privacyPayloadShape[privacySecretSyncFailedV2](),
		{EventSecretSyncReceiverSettled, 1}:                                                privacyPayloadShape[SecretSyncReceiverSettled](),
		{EventSecretSyncWorkloadIdentityUpserted, 1}:                                       privacyPayloadShape[SecretSyncWorkloadIdentitySourceUpserted](),
		{EventSecretSyncWorkloadIdentityStatus, 1}:                                         privacyPayloadShape[SecretSyncWorkloadIdentitySourceStatus](),
		{EventSecretSyncWorkloadIdentityDeleted, 1}:                                        privacyPayloadShape[SecretSyncWorkloadIdentitySourceDeleted](),
	}
	addOperatorRecordPrivacyShapes(shapes)
	addTransparencyPrivacyShapes(shapes)
	shapes[privacyEventPolicyKey{EventSecretStaticRotationQueued, SecretStaticRotationReferenceQueueSchemaVersion}] = privacyPayloadShape[SecretStaticRotationReferenceQueued]()
	shapes[privacyEventPolicyKey{EventSecretStaticRotationQueued, SecretStaticRotationBoundQueueSchemaVersion}] = privacyPayloadShape[SecretStaticRotationBoundQueued]()
	shapes[privacyEventPolicyKey{EventSecretStaticRotationAdvanced, SecretStaticRotationHostedStageSchemaVersion}] = privacyPayloadShape[SecretStaticRotationHostedStaged]()
	shapes[privacyEventPolicyKey{EventSecretRotationScheduleUpserted, SecretRotationScheduleReferenceSchemaVersion}] = privacyPayloadShape[SecretRotationScheduleReferenceUpserted]()
	shapes[privacyEventPolicyKey{EventSecretRotationSchedulePaused, SecretRotationScheduleControlViewSchemaVersion}] = privacyPayloadShape[SecretRotationScheduleControlledV2]()
	shapes[privacyEventPolicyKey{EventSecretRotationScheduleResumed, SecretRotationScheduleControlViewSchemaVersion}] = privacyPayloadShape[SecretRotationScheduleControlledV2]()
	shapes[privacyEventPolicyKey{EventSecretRotationScheduleRetired, SecretRotationScheduleControlViewSchemaVersion}] = privacyPayloadShape[SecretRotationScheduleControlledV2]()
	shapes[privacyEventPolicyKey{EventDynamicSecretLeaseIssued, DynamicSecretHostedIssuedSchemaVersion}] = privacyPayloadShape[privacyDynamicSecretLeaseIssuedV3]()
	shapes[privacyEventPolicyKey{EventDynamicSecretLeaseRevocationRequested, DynamicSecretRevocationReferenceSchemaVersion}] = privacyPayloadShape[DynamicSecretLeaseRevocationRequestedV3]()
	shapes[privacyEventPolicyKey{EventDynamicSecretLeaseRevocationRetryRequested, DynamicSecretRevocationReferenceSchemaVersion}] = privacyPayloadShape[DynamicSecretLeaseRevocationRetryRequestedV3]()
	copyOutboxRefPolicies(shapes)
	copyCertificateAgentCSRPolicies(shapes)
	copyCertificateReprotectionCutoverPolicies(shapes)
	copyStreamRefPolicies(shapes)
	return shapes
}

// privacyDiscoveryRunCompletedV1 freezes the aggregate-only historical shape.
// AUD-70 target_results is schema v2, so privacy rewrites may never manufacture
// that new field inside a v1 event.
type privacyDiscoveryRunCompletedV1 struct {
	ID                string `json:"id"`
	Status            string `json:"status"`
	Targets           int    `json:"targets"`
	Discovered        int    `json:"discovered"`
	Failed            int    `json:"failed"`
	Rejected          int    `json:"rejected"`
	Blocked           int    `json:"blocked,omitempty"`
	Error             string `json:"error,omitempty"`
	Segment           string `json:"segment,omitempty"`
	ExecutedByAgentID string `json:"executed_by_agent_id,omitempty"`
}

// projectorRejectPrivacyRules closes the deliberately dynamic fields inside a
// typed reject policy. RejectSubjectData still makes erasure stop if the raw
// subject appears anywhere in these schemas; these rules only tell the
// subject-independent append/import validator that the named subtree is an
// intentional protocol blob rather than an undeclared same-version field.
func projectorRejectPrivacyRules() map[string][]events.PrivacyFieldRule {
	const (
		jsonID = events.PrivacyFieldJSONIdentityValues
		opaque = events.PrivacyFieldOpaqueExact
	)
	return map[string][]events.PrivacyFieldRule{
		EventACMEDNS01ProviderConfigUpserted: {
			privacyRule("/credential_refs", opaque),
			privacyRule("/config", jsonID),
		},
		EventMDMSCEPPolicyUpserted: {
			privacyRule("/trust_anchor_refs", opaque),
			privacyRule("/profile_guidance", opaque),
			privacyRule("/challenge_credential_ref", opaque),
		},
		EventWorkloadAttesterTrustSourceUpserted: {
			privacyRule("/jwks", opaque),
			privacyRule("/allowed_owners/*", opaque),
			privacyRule("/allowed_owner_ids/*", opaque),
			privacyRule("/allowed_repository_ids/*", opaque),
			privacyRule("/allowed_accounts/*", opaque),
			privacyRule("/allowed_namespaces/*", opaque),
			privacyRule("/allowed_service_accounts/*", opaque),
		},
		EventWorkloadAttesterTrustSourceRotated: {
			privacyRule("/jwks", opaque),
		},
		EventNotificationTestQueued: {
			privacyRule("/payload", opaque),
		},
		EventDeploymentTargetUpserted: {
			privacyRule("/config", jsonID),
		},
		EventPQCMigrationCampaignClosed: {
			privacyRule("/public_jwks", opaque),
		},
		EventLicensedCryptoMigrationStarted: {
			privacyRule("/tls_postures/*/target_config", opaque),
			privacyRule("/tls_postures/*/sealed_outbox_payload", opaque),
			privacyRule("/approval", opaque),
		},
		EventCodeSigningCompleted: {
			privacyRule("/response", opaque),
			privacyRule("/rekor_payload", opaque),
		},
		EventCodeSigningCompletedNotLogged: {
			privacyRule("/response", opaque),
			privacyRule("/rekor_payload", opaque),
		},
		EventCodeSigningCertificateAttached: {
			privacyRule("/chain_der/*", opaque),
			privacyRule("/approval", opaque),
		},
		EventCodeSigningCertificateDetached: {
			privacyRule("/approval", opaque),
		},
		EventCodeSigningCSRAuthorized: {
			privacyRule("/approval", opaque),
		},
		EventCodeSigningCertificateRequestAuthorized: {
			privacyRule("/approval", opaque),
		},
		EventIdentityRevocationBatchAuthorized: {
			privacyRule("/approval", opaque),
		},
		EventIdentityHandOverBatchAuthorized: {
			privacyRule("/approval", opaque),
		},
		EventCodeSigningKeyDisabled: {
			privacyRule("/approval", opaque),
		},
		EventCodeSigningKeyEnabled: {
			privacyRule("/approval", opaque),
		},
		EventCodeSigningKeyCreated: {
			privacyRule("/public_key_der", opaque),
			privacyRule("/approval", opaque),
		},
		EventCodeSigningTransparencyRecorded: {
			privacyRule("/body", opaque),
			privacyRule("/signed_entry_timestamp", opaque),
		},
		EventDynamicSecretOperationRequested: {
			privacyRule("/response", opaque),
		},
	}
}

func init() {
	registerProjectorPrivacyPolicies()
}
